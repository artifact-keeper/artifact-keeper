//! VS Code Extensions (VSIX Marketplace) API handlers.
//!
//! Implements a VS Code Marketplace-compatible API for extension hosting.
//!
//! Routes are mounted at `/vscode/{repo_key}/...`:
//!   GET  /vscode/{repo_key}/api/extensionquery                              - Query extensions
//!   GET  /vscode/{repo_key}/extensions/{publisher}/{name}/{version}/download - Download VSIX
//!   POST /vscode/{repo_key}/api/extensions                                  - Publish extension
//!   GET  /vscode/{repo_key}/api/extensions/{publisher}/{name}/latest         - Latest version info
//!
//! The `/gallery/...` routes are an Open VSX gateway for public Remote
//! repositories. Hosted gallery package links use the download route above.
//! An explicit `targetPlatform` selects that build or, if absent, the universal build.
//! Links without a target prefer universal and can still install a lone build.

use crate::api::handlers::upload_body::UploadBody;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::{self, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::borrow::Cow;
use tracing::{info, warn};

use crate::api::extractors::{request_base_url_from_host_header, RequestBaseUrl};
use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::validation::validate_outbound_url;
use crate::api::SharedState;
use crate::formats::vscode_extensions::{self, VsixMetadata};
use crate::models::repository::{RepositoryFormat, RepositoryType, RepositoryVisibility};
use crate::util::bounded_archive;

// ---------------------------------------------------------------------------
// Gallery CORS
// ---------------------------------------------------------------------------

const VSCODE_CORS_MAX_AGE_SECS: u64 = 600;
const VSCODE_CORS_ALLOW_METHODS_HEADER: &str = "GET, POST, OPTIONS";
const VSCODE_CORS_ALLOW_HEADERS_HEADER: &str = "content-type, authorization, accept, \
    x-market-client-id, x-market-user-id, vscode-sessionid, x-market-search-activity-id, \
    x-client-commit, x-client-name, x-client-version, x-machine-id";

/// Response extension attached by [`download_vsix`] only when the visibility
/// `repo_visibility_middleware` admitted the request under allows anonymous
/// reads (`public`). [`vscode_gallery_cors`] emits
/// `Access-Control-Allow-Origin: *` on `/extensions/.../download` only when
/// this marker is present, keeping private and internal downloads (including
/// IP-restricted anonymous read rules, #1849) fail-closed.
#[derive(Clone, Copy, Debug)]
struct PublicVsixDownload;

/// Whether `path` is a public VS Code gallery or asset route guarded by
/// [`gallery_gate`], which desktop Electron clients
/// (`Origin: vscode-file://vscode-app`) and browser editors fetch cross-origin
/// without credentials.
///
/// Write routes (`POST /vscode/{repo_key}/api/extensions`) and download routes
/// (`/vscode/{repo_key}/extensions/.../download`, which also serve private and
/// internal repositories) are excluded here; public hosted downloads opt in
/// via [`PublicVsixDownload`].
pub fn is_vscode_gallery_cors_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/vscode/") else {
        return false;
    };
    let Some((repo_key, tail)) = rest.split_once('/') else {
        return false;
    };
    if repo_key.is_empty() {
        return false;
    }
    tail.starts_with("gallery/") || tail.starts_with("asset/")
}

/// A CORS preflight (`OPTIONS` + `Access-Control-Request-Method`) targeting a
/// public VS Code gallery or asset route.
pub fn is_vscode_gallery_preflight(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    method == Method::OPTIONS
        && is_vscode_gallery_cors_path(path)
        && headers
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|m| {
                m.eq_ignore_ascii_case("GET")
                    || m.eq_ignore_ascii_case("HEAD")
                    || m.eq_ignore_ascii_case("POST")
                    || m.eq_ignore_ascii_case("OPTIONS")
            })
}

/// Answer CORS preflights and enforce `Access-Control-Allow-Origin: *` (with
/// no credentials) on `2xx`/`3xx` responses from public VS Code gallery and
/// asset routes, and on `/vscode/{repo}/extensions/.../download` responses
/// marked with [`PublicVsixDownload`].
///
/// Refusal and error responses (`4xx`/`5xx`) on gallery/asset paths do not
/// receive `Access-Control-Allow-Origin: *` so cross-origin pages cannot read
/// refusal bodies naming non-public repositories.
///
/// Mounted outside the instance-wide `CorsLayer` in `main.rs` so preflights
/// from desktop origins such as `vscode-file://vscode-app` are not answered
/// without `Access-Control-Allow-Origin`, and development mode's
/// `allow_credentials(true)` never leaks onto wildcard gallery responses.
pub async fn vscode_gallery_cors(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    if is_vscode_gallery_preflight(&method, &path, request.headers()) {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .header(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                VSCODE_CORS_ALLOW_METHODS_HEADER,
            )
            .header(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                VSCODE_CORS_ALLOW_HEADERS_HEADER,
            )
            .header(
                header::ACCESS_CONTROL_MAX_AGE,
                VSCODE_CORS_MAX_AGE_SECS.to_string(),
            )
            .body(Body::empty())
            .unwrap();
    }
    let on_gallery_path = is_vscode_gallery_cors_path(&path)
        && matches!(method, Method::GET | Method::HEAD | Method::POST);
    let mut resp = next.run(request).await;
    let public_vsix_download = matches!(method, Method::GET | Method::HEAD)
        && resp
            .extensions_mut()
            .remove::<PublicVsixDownload>()
            .is_some();
    let gallery_ok =
        on_gallery_path && (resp.status().is_success() || resp.status().is_redirection());
    if gallery_ok || public_vsix_download {
        let h = resp.headers_mut();
        h.remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    resp
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Open VSX gallery gateway. Keep these separate from the legacy
        // `/api/...` surface below for backwards compatibility.
        .route("/:repo_key/gallery/manifest", get(gallery_manifest))
        .route(
            "/:repo_key/gallery/extensionquery",
            // The application router disables Axum's global default limit for
            // artifact uploads. Gallery queries are small JSON metadata, so
            // retain a tight route-local ceiling before `Bytes` buffers them.
            post(gallery_extension_query)
                .layer(DefaultBodyLimit::max(GALLERY_QUERY_BODY_MAX_BYTES)),
        )
        .route(
            "/:repo_key/gallery/:publisher/:name/latest",
            get(gallery_latest_version),
        )
        // code-server derives this from serviceUrl. Keep the direct VSCodium
        // template above too; both are gallery-protocol latest lookups.
        .route(
            "/:repo_key/gallery/vscode/:publisher/:name/latest",
            get(gallery_latest_version),
        )
        .route(
            "/:repo_key/gallery/publishers/:publisher/vsextensions/:name/:version/vspackage",
            get(gallery_vspackage),
        )
        .route(
            "/:repo_key/asset/:publisher/:name/:version/:target_platform/:asset_type",
            get(gallery_asset),
        )
        .route("/:repo_key/item", get(gallery_item))
        // Query extensions (marketplace API)
        .route("/:repo_key/api/extensionquery", get(query_extensions))
        // Download VSIX
        .route(
            "/:repo_key/extensions/:publisher/:name/:version/download",
            get(download_vsix),
        )
        // Publish extension
        .route("/:repo_key/api/extensions", post(publish_extension))
        // Latest version info
        .route(
            "/:repo_key/api/extensions/:publisher/:name/latest",
            get(latest_version),
        )
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_vscode_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["vscode"], "a VS Code").await
}

// ---------------------------------------------------------------------------
// Open VSX gallery gateway (public Remote repositories only)
// ---------------------------------------------------------------------------

/// Gallery metadata is forwarded, parsed for URL rewriting, and serialized
/// again, so it needs a deliberately smaller cap than the large package-index
/// formats. Every document buffered under this cap is a bounded shape: a
/// per-extension detail query measures ~25 KiB and a client search page
/// ~1.2 MiB. A whole version history is never buffered here — that document is
/// projected through the skeleton path below, under its own cap.
const GALLERY_METADATA_MAX_BYTES: usize = 2 * 1024 * 1024;
/// One gallery query can simultaneously retain wire bytes, a parsed JSON tree,
/// and serialized output, so it charges a multiple of the wire cap against the
/// metadata budget rather than the cap alone.
///
/// The multiple is MEASURED (#3914), not estimated. Real Open VSX
/// `extensionquery` responses (2026-10, open-vsx.org), parsed into a
/// `serde_json::Value` and re-serialized under a counting allocator with this
/// crate's serde_json features, peak at this many times their wire size,
/// counting the wire buffer itself:
///
/// | query                                   | wire     | peak / wire |
/// |-----------------------------------------|----------|-------------|
/// | detail, one extension, flags 914        | 25.7 KiB | 8.63×       |
/// | search page of 50, flags 950            | 201 KiB  | 8.58×       |
/// | search page of 100, flags 950           | 569 KiB  | 9.11×       |
/// | full version history, flags 511         | 8.6 MiB  | 9.24×       |
///
/// The parsed tree alone is a steady ~6.3× of the wire bytes across shapes,
/// and the serialized output plus its growth slack adds ~1.3-1.9×. 10× covers
/// the largest measured peak with headroom for the URL rewrite lengthening
/// the output. The previous 6× (1 + an assumed 4× tree + 1) undercounted the
/// tree by half; the 32× before that assumed a document of one-byte values the
/// protocol cannot produce (#3255).
const GALLERY_METADATA_BUDGET_MULTIPLE: usize = 10;
const GALLERY_METADATA_BUDGET_RESERVATION_BYTES: usize =
    GALLERY_METADATA_MAX_BYTES * GALLERY_METADATA_BUDGET_MULTIPLE;
/// Every gallery reservation is charged against this family's sub-budget as
/// well as the shared budget (#3914), so a burst of anonymous gallery reads
/// queues against the gallery's own share and can never hold more of the
/// shared budget than that share.
const GALLERY_METADATA_BUDGET_FAMILY: proxy_helpers::MetadataBudgetFamily =
    proxy_helpers::MetadataBudgetFamily::VscodeGallery;
/// Longest a gallery request queues for its share of the
/// buffered-metadata budget before shedding.
///
/// [`proxy_helpers::ProxyMetadataBudget::reserve`] otherwise waits without a
/// bound, and the gallery routes are reachable anonymously on a public Remote
/// and are not behind the rate-limit middleware — so an unbounded wait makes
/// them a queueing surface for every other format sharing the budget. Shedding
/// with 503 + `Retry-After` keeps the bound a capacity limit rather than a
/// latency amplifier (#3255).
const GALLERY_BUDGET_RESERVATION_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const GALLERY_QUERY_BODY_MAX_BYTES: usize = 1024 * 1024;
/// The version skeleton is the only gallery document whose size scales with an
/// extension's release history rather than with the client's page size. The
/// worst known case, rust-analyzer's 12,592 versions, measures 9.95 MiB at
/// [`GALLERY_SKELETON_QUERY_FLAGS`] (~790 B/version). 16 MiB admits it with
/// headroom while still refusing an unbounded document.
const GALLERY_SKELETON_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Skeleton bytes are deserialized into [`GallerySkeletonVersion`] rather than
/// into a `serde_json::Value` tree, so the parsed-tree allowance behind
/// [`GALLERY_METADATA_BUDGET_RESERVATION_BYTES`] does not apply. The honest
/// peak is still three things resident at once: the wire buffer (up to the
/// cap), serde's full materialization of every version's `properties` into
/// owned `String`s before this module discards all but two of them, and the
/// retained projection. For the measured 12,592-version worst case that is
/// ~10 MiB + ~11 MiB + ~2 MiB, so charge 4× the cap rather than pretending the
/// discarded properties are free.
const GALLERY_SKELETON_BUDGET_MULTIPLE: usize = 4;
const GALLERY_SKELETON_BUDGET_RESERVATION_BYTES: usize =
    GALLERY_SKELETON_MAX_BYTES * GALLERY_SKELETON_BUDGET_MULTIPLE;
/// `IncludeVersions`: the flag that makes Open VSX attach an extension's whole
/// version history to a result.
const GALLERY_INCLUDE_VERSIONS_FLAG: u32 = 1;
/// `IncludeFiles`: VS Code resolves an asset by filtering `versions[].files`
/// FIRST, so a version served without it is not installable.
const GALLERY_INCLUDE_FILES_FLAG: u32 = 2;
/// `IncludeCategoryAndTags`.
const GALLERY_INCLUDE_CATEGORIES_FLAG: u32 = 4;
/// `IncludeVersionProperties`: carries the `PreRelease` and `Engine` properties
/// that decide channel and engine compatibility.
const GALLERY_VERSION_PROPERTIES_FLAG: u32 = 16;
/// `IncludeAssetUri`: without it Open VSX emits explicit `null` asset URIs, and
/// a synthesized version must match that shape rather than invent one.
const GALLERY_INCLUDE_ASSET_URI_FLAG: u32 = 128;
/// `IncludeLatestVersionOnly`. Open VSX honours it for single-ID queries
/// (`filterType` 4 or 7) and ignores it for every other query shape, which is
/// why bounding a multi-ID or search query means composing per identity rather
/// than rewriting the client's flags in place.
const GALLERY_LATEST_VERSION_ONLY_FLAG: u32 = 512;
/// The smallest query that still carries every version's `lastUpdated` and its
/// `PreRelease`/`Engine` properties. Files, asset URIs, statistics, and
/// categories are deliberately not requested: AK derives every asset reference
/// from repository configuration, so per-version upstream delivery metadata is
/// never needed and only inflates the buffered document.
const GALLERY_SKELETON_QUERY_FLAGS: u32 =
    GALLERY_INCLUDE_VERSIONS_FLAG | GALLERY_VERSION_PROPERTIES_FLAG;
/// Exact-version age-gate resolution reads only `version`, `targetPlatform`,
/// and `lastUpdated`, so it asks for nothing else: this runs on every gated
/// asset request — every icon on a search results page — and is never cached.
/// Dropping the properties measures 2.12 MiB against 9.95 MiB for the worst
/// known history. It still travels the skeleton path rather than the gallery
/// metadata path, because 2.12 MiB does not fit under the 2 MiB metadata cap.
const GALLERY_EXACT_VERSION_QUERY_FLAGS: u32 = GALLERY_INCLUDE_VERSIONS_FLAG;
/// The latest-version route serves one extension record with the same
/// client-visible metadata the previous 511 query returned;
/// `IncludeLatestVersionOnly` keeps Open VSX from attaching the whole version
/// history to it. This route addresses a single extension by name, which is a
/// shape Open VSX honours the flag for.
const GALLERY_LATEST_VERSION_QUERY_FLAGS: u32 = 511 | GALLERY_LATEST_VERSION_ONLY_FLAG;
/// `ExtensionId` and `ExtensionName`: the two criteria that address exactly one
/// extension, and therefore the two Open VSX honours
/// [`GALLERY_LATEST_VERSION_ONLY_FLAG`] for.
const GALLERY_EXTENSION_ID_FILTER: u64 = 4;
const GALLERY_EXTENSION_NAME_FILTER: u64 = 7;
/// `Target` and `ExcludeWithFlags` do not select extensions, they qualify the
/// selection — VS Code sends both alongside its identity criteria on a normal
/// update check. They neither prevent composition nor address an extension, so
/// they are repeated verbatim on every per-identity sub-query instead.
const GALLERY_TARGET_FILTER: u64 = 8;
const GALLERY_EXCLUDE_WITH_FLAGS_FILTER: u64 = 12;
/// Versions retained per (target platform, release channel) when a version
/// history is projected into a response. Upstream returns newest-first, so the
/// first K of each bucket are its newest; bucketing by platform AND channel is
/// what keeps the newest *stable* build reachable for an extension that
/// publishes mostly pre-releases (rust-analyzer's newest stable sits at index
/// 10,970 of 12,592, so any positional truncation loses the stable channel).
/// K = 30 bounds one extension's output to roughly 10 platforms × 2 channels ×
/// 30 × ~350 B ≈ 210 KiB.
const GALLERY_VERSIONS_PER_CHANNEL: usize = 30;
/// Composition issues two upstream queries per requested extension. Bound how
/// many extensions are in flight so a client query cannot fan out into
/// simultaneous upstream requests and budget reservations without limit.
const GALLERY_COMPOSITION_CONCURRENCY: usize = 4;
/// Peak gallery-family reservation held at once by ONE request: a full-width
/// composition's concurrent skeleton fetches. The gallery sub-budget's default
/// is floored here so a lone composed response never sheds against itself on
/// a small shared budget (#3914).
pub(crate) const GALLERY_PEAK_REQUEST_RESERVATION_BYTES: usize =
    GALLERY_COMPOSITION_CONCURRENCY * GALLERY_SKELETON_BUDGET_RESERVATION_BYTES;
/// Composed responses admitted at once.
///
/// A composed page accumulates during the fan-out, before it can be charged
/// against the shared byte budget (see [`serve_composed_gallery_response`] for
/// why that charge cannot wrap the fan-out). This bounds how many such
/// accumulations exist at once, capping their total at
/// `GALLERY_COMPOSITION_ADMISSION × GALLERY_COMPOSED_IDENTITY_CAP ×
/// GALLERY_COMPOSED_EXTENSION_BYTES`.
///
/// It is deliberately a DIFFERENT resource from the byte budget, acquired in a
/// strict order — admission, then per-sub-query byte reservations, then the
/// composed byte reservation — and nothing that holds a byte reservation ever
/// waits for admission. A cycle, and therefore a deadlock, cannot form.
const GALLERY_COMPOSITION_ADMISSION: usize = 20;
/// Qualifier criteria one composed query may carry.
///
/// Every qualifier is replayed verbatim on every per-identity sub-query, so an
/// unbounded list multiplies into the outbound bodies: a full
/// [`GALLERY_QUERY_BODY_MAX_BYTES`] of qualifiers over a full identity page is
/// ~50 MiB of upstream requests. A body carrying more than this is NOT
/// composed with a truncated list — a qualifier changes which versions
/// upstream resolves, so composing without one answers a different question
/// than the client asked. It falls back to passthrough instead. VS Code sends
/// at most two.
const GALLERY_COMPOSED_QUALIFIER_CAP: usize = 8;
/// Ceiling on how many extensions one composed response may carry.
///
/// Concurrency bounds simultaneity, not total work: a
/// [`GALLERY_QUERY_BODY_MAX_BYTES`] body admits roughly 36,000 identity
/// criteria, which composition would turn into ~72,000 upstream round-trips,
/// as many repository lookups, and an unbounded composed document. The gallery
/// protocol is paged, so truncating to a page is the protocol-shaped answer
/// rather than an error; 50 is the largest `pageSize` VS Code sends.
const GALLERY_COMPOSED_IDENTITY_CAP: usize = 50;
/// Bounded serialized output for one composed extension: roughly 10 target
/// platforms × 2 release channels × [`GALLERY_VERSIONS_PER_CHANNEL`] entries ×
/// ~750 B per entry (coordinate, timestamp, two properties, and the four
/// synthesized file references) ≈ 450 KiB. Rounded up to 512 KiB.
const GALLERY_COMPOSED_EXTENSION_BYTES: usize = 512 * 1024;
/// The composed page is held as a `serde_json::Value` tree AND as the
/// serialized response body at the same time, so charge twice the bounded
/// output of a full page. At the default 1 GiB budget this admits 20
/// concurrent composed responses.
const GALLERY_COMPOSITION_BUDGET_RESERVATION_BYTES: usize =
    GALLERY_COMPOSED_IDENTITY_CAP * GALLERY_COMPOSED_EXTENSION_BYTES * 2;
/// The two version properties VS Code reads to resolve release channel and
/// engine compatibility, and therefore the only two the skeleton retains.
const GALLERY_PRERELEASE_PROPERTY: &str = "Microsoft.VisualStudio.Code.PreRelease";
const GALLERY_ENGINE_PROPERTY: &str = "Microsoft.VisualStudio.Code.Engine";
/// Asset types a synthesized version advertises in its `files` list.
///
/// VS Code's asset resolution filters `versions[].files` BEFORE it looks at
/// `assetUri`, so a version served without a file list is not installable no
/// matter how correct its asset URI is. Every entry is derived from the same
/// AK asset base the rewrite pass builds, so a synthesized list is
/// byte-identical in shape to a rewritten one and resolves through the same
/// [`gallery_asset`] route.
const GALLERY_SYNTHESIZED_ASSET_TYPES: [&str; 4] = [
    "Microsoft.VisualStudio.Services.VSIXPackage",
    "Microsoft.VisualStudio.Code.Manifest",
    "Microsoft.VisualStudio.Services.Content.Details",
    "Microsoft.VisualStudio.Services.Icons.Default",
];

/// The one asset type in [`GALLERY_SYNTHESIZED_ASSET_TYPES`] that is the
/// extension PACKAGE. The others (manifest, details, icon) are gallery
/// metadata the client fetches while rendering, so only this one is a
/// download (#3649) — the same "one count per fetched artifact, not per
/// protocol round-trip" rule goproxy applies to `.zip` over `.mod`/`.info`.
const GALLERY_VSIX_ASSET_TYPE: &str = "Microsoft.VisualStudio.Services.VSIXPackage";

/// The gallery asset types that are display metadata (#4365 item 4): what
/// VS Code and Open VSX fetch while rendering a listing or verifying a
/// download, never code the editor runs. Only these stream unscanned on a
/// repository that scans on proxy. The signature archive is listed because a
/// client checks the package against it; it is not executable either.
const GALLERY_DISPLAY_ASSET_TYPES: [&str; 8] = [
    "Microsoft.VisualStudio.Code.Manifest",
    "Microsoft.VisualStudio.Services.Content.Details",
    "Microsoft.VisualStudio.Services.Content.Changelog",
    "Microsoft.VisualStudio.Services.Content.License",
    "Microsoft.VisualStudio.Services.Icons.Default",
    "Microsoft.VisualStudio.Services.Icons.Small",
    "Microsoft.VisualStudio.Services.VsixManifest",
    "Microsoft.VisualStudio.Services.VsixSignature",
];

/// Prefix of a language pack's per-language translation asset type
/// (`Microsoft.VisualStudio.Code.Translation.de`), display metadata
/// (#4365 item 4).
const GALLERY_TRANSLATION_ASSET_PREFIX: &str = "Microsoft.VisualStudio.Code.Translation.";

/// What a requested gallery asset is served as (#4365 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GalleryAssetKind {
    /// The extension package: scanned when the repository scans on proxy,
    /// and counted as a download.
    Package,
    /// One of [`GALLERY_DISPLAY_ASSET_TYPES`]: streamed.
    Display,
    /// Anything else: refused (404) when the repository scans on proxy,
    /// because it cannot be told apart from the package by name alone.
    Other,
}

/// The canonical `(cache_key, scannable)` decision for a gallery asset
/// (#4365 item 1): cached under `gallery/{publisher}/{name}/{version}/{platform}/{leaf}`
/// (each segment percent-encoded), scannable exactly when it is the package.
/// The decision is the asset type's, not the file name's, so it is passed in
/// as `kind` from [`classify_gallery_asset_type`].
fn gallery_asset_serve_key(
    (publisher, name, version, target_platform): (&str, &str, &str, &str),
    leaf: &str,
    kind: GalleryAssetKind,
) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::proxy_serve_key(
        &format!(
            "gallery/{}/{}/{}/{}/{leaf}",
            urlencoding::encode(publisher),
            urlencoding::encode(name),
            urlencoding::encode(version),
            urlencoding::encode(target_platform),
        ),
        |_| kind == GalleryAssetKind::Package,
    )
}

/// Classify a requested gallery asset type and return the spelling it is
/// fetched and cached under (#4365 item 4).
///
/// Open VSX and the Marketplace match asset types case-insensitively, so an
/// exact-case comparison let `microsoft.visualstudio.services.vsixpackage`
/// stream the package unscanned as a "display" asset. A known type is matched
/// ignoring ASCII case and mapped to its canonical spelling, so every
/// capitalisation shares one upstream URL, one cache entry and one decision.
/// An unknown type keeps the requested spelling and is [`GalleryAssetKind::Other`].
///
/// Language-pack translations (`Microsoft.VisualStudio.Code.Translation.<lang>`,
/// JSON strings VS Code renders) are display metadata too; the prefix is
/// canonicalized and the language id kept as requested.
fn classify_gallery_asset_type(asset_type: &str) -> (Cow<'_, str>, GalleryAssetKind) {
    if asset_type.eq_ignore_ascii_case(GALLERY_VSIX_ASSET_TYPE) {
        return (
            Cow::Borrowed(GALLERY_VSIX_ASSET_TYPE),
            GalleryAssetKind::Package,
        );
    }
    if let Some(known) = GALLERY_DISPLAY_ASSET_TYPES
        .iter()
        .find(|known| asset_type.eq_ignore_ascii_case(known))
    {
        return (Cow::Borrowed(known), GalleryAssetKind::Display);
    }
    let prefix_len = GALLERY_TRANSLATION_ASSET_PREFIX.len();
    if asset_type.len() > prefix_len
        && asset_type.is_char_boundary(prefix_len)
        && asset_type[..prefix_len].eq_ignore_ascii_case(GALLERY_TRANSLATION_ASSET_PREFIX)
    {
        return (
            Cow::Owned(format!(
                "{GALLERY_TRANSLATION_ASSET_PREFIX}{}",
                &asset_type[prefix_len..]
            )),
            GalleryAssetKind::Display,
        );
    }
    (Cow::Borrowed(asset_type), GalleryAssetKind::Other)
}

const DEFAULT_TARGET_PLATFORM: &str = "universal";

#[derive(serde::Deserialize)]
struct GalleryAssetQuery {
    #[serde(rename = "targetPlatform")]
    target_platform: Option<String>,
}

struct GalleryAssetCoordinate<'a> {
    repo_key: &'a str,
    publisher: &'a str,
    name: &'a str,
    version: &'a str,
    target_platform: &'a str,
}

struct GalleryAssetSource<'a> {
    upstream_url: &'a str,
    cache_path: &'a str,
    default_content_type: &'a str,
    /// The repository's gallery root, for the exact-version metadata query the
    /// age gate makes. Resolved once by the handler so
    /// [`proxy_gallery_asset`] does not re-run [`gallery_upstream`]'s
    /// `SELECT is_public` on the way to it (#3255).
    gallery_url: &'a str,
    /// What these bytes are (#4365 item 4): the extension PACKAGE (a
    /// `.vsix`), an allowlisted display asset, or an unknown asset type.
    ///
    /// Selects the scan-on-proxy gate in [`proxy_gallery_asset`]. Only the
    /// package is code that runs in the developer's editor; the allowlisted
    /// assets (icon, manifest, details/README, changelog, license) are display
    /// metadata the client renders, and an unknown type is refused while the
    /// repository scans on proxy.
    kind: GalleryAssetKind,
    /// The shared helper's scan decision for this asset's cache key (#4365
    /// item 1): what the gate is chosen on. `kind` only separates display
    /// metadata (no policy read) from an unknown type (404 while scanning).
    scannable: bool,
}

/// Parsed gallery metadata plus the reservation that covers the simultaneous
/// wire buffer, parsed JSON, and serialized AK response. Keep the permit until
/// the handler has rewritten and serialized the response, not merely until the
/// upstream read completes.
struct BufferedGalleryQuery {
    value: serde_json::Value,
    _budget_permit: proxy_helpers::MetadataBudgetPermit,
}

fn unsupported_gallery_repo_type(repo: &RepoInfo) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        format!(
            "VS Code gallery routes require a Remote or Hosted repository ({} is {})",
            repo.key, repo.repo_type
        ),
    )
        .into_response()
}

/// The gallery routes are anonymous-only, so any repository that is not
/// `public` is refused here. The message names the repository's ACTUAL
/// visibility rather than calling everything "private": an `internal`
/// repository told it is private sends the operator looking for a grant to
/// add, when the real reason is that a gallery client cannot present a
/// credential at all and no grant would help.
fn non_public_gallery_forbidden(repo: &RepoInfo, visibility: RepositoryVisibility) -> Response {
    let message = match visibility {
        // Byte-for-byte the long-standing private refusal: only `internal`
        // gets the new wording.
        RepositoryVisibility::Private => format!(
            "VS Code gallery routes are public-only: repository {} is private. Gallery clients cannot present a credential, so private galleries are not supported. Make the repository public or use the /vscode/{}/extensions/... routes.",
            repo.key, repo.key
        ),
        _ => format!(
            "VS Code gallery routes are public-only: repository {} is {}. Gallery clients cannot present a credential, so only an anonymously readable repository can serve them — `internal` is not enough, because there is no principal to resolve. Make the repository public or use the /vscode/{}/extensions/... routes.",
            repo.key,
            visibility.as_str(),
            repo.key
        ),
    };
    (StatusCode::FORBIDDEN, message).into_response()
}

/// The gate every gallery route shares: a servable repository type, and public.
///
/// The visibility middleware permits authenticated reads from private
/// repositories, but a gallery client cannot configure that auth, so this
/// capability is public-only even for an authenticated caller (#3257). Keeping
/// the check here stops the six routes from drifting apart. The routes that
/// deliver bytes are narrower — see [`unsupported_gallery_repo_type`]'s callers.
#[allow(clippy::result_large_err)]
async fn gallery_gate(db: &PgPool, repo: &RepoInfo) -> Result<(), Response> {
    if repo.repo_type != RepositoryType::Remote
        && repo.repo_type != RepositoryType::Local
        && repo.repo_type != RepositoryType::Virtual
    {
        return Err(unsupported_gallery_repo_type(repo));
    }
    // The predicate is `allows_anonymous_read`, which is the same decision the
    // `is_public` mirror produced — `internal` is refused here exactly as
    // `private` is. Reading `visibility` rather than the boolean is what lets
    // the refusal say which state the repository is actually in.
    let visibility = sqlx::query_scalar::<_, RepositoryVisibility>(
        "SELECT visibility FROM repositories WHERE id = $1",
    )
    .bind(repo.id)
    .fetch_optional(db)
    .await
    .map_err(crate::api::handlers::db_err)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Repository not found").into_response())?;
    if !visibility.allows_anonymous_read() {
        return Err(non_public_gallery_forbidden(repo, visibility));
    }
    Ok(())
}

/// The gate plus the Open VSX upstream a Remote repository proxies.
#[allow(clippy::result_large_err)]
async fn gallery_upstream<'a>(db: &PgPool, repo: &'a RepoInfo) -> Result<&'a str, Response> {
    gallery_gate(db, repo).await?;
    if repo.repo_type != RepositoryType::Remote {
        return Err(unsupported_gallery_repo_type(repo));
    }
    gallery_upstream_url(repo)
}

/// The gallery root a Remote repository proxies, with no gate: the aggregation
/// reads it per member, whose access it has already resolved.
#[allow(clippy::result_large_err)]
fn gallery_upstream_url(repo: &RepoInfo) -> Result<&str, Response> {
    let upstream_url = repo.upstream_url.as_deref().ok_or_else(|| {
        (
            StatusCode::BAD_GATEWAY,
            "Remote VS Code repository is missing its Open VSX gallery upstream URL",
        )
            .into_response()
    })?;
    if !upstream_url
        .trim_end_matches('/')
        .ends_with("/vscode/gallery")
    {
        return Err((
            StatusCode::BAD_GATEWAY,
            "Remote VS Code upstream URL must end in /vscode/gallery",
        )
            .into_response());
    }
    Ok(upstream_url)
}

fn json_response(value: &serde_json::Value) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(value).expect("JSON value serializes"),
        ))
        .expect("valid JSON response")
}

fn gallery_base_url(base_url: &RequestBaseUrl, repo_key: &str) -> String {
    format!(
        "{}/vscode/{}/gallery",
        base_url.as_str().trim_end_matches('/'),
        urlencoding::encode(repo_key)
    )
}

fn gallery_asset_base_url(
    base_url: &RequestBaseUrl,
    repo_key: &str,
    publisher: &str,
    name: &str,
    version: &str,
    target_platform: &str,
) -> String {
    format!(
        "{}/vscode/{}/asset/{}/{}/{}/{}",
        base_url.as_str().trim_end_matches('/'),
        urlencoding::encode(repo_key),
        urlencoding::encode(publisher),
        urlencoding::encode(name),
        urlencoding::encode(version),
        urlencoding::encode(target_platform),
    )
}

/// Validate one upstream version coordinate and return the AK asset base URL it
/// maps to. Both the rewrite pass over an upstream document and the synthesis
/// of a version entry AK builds itself go through this, so a synthesized
/// `assetUri` cannot drift from a rewritten one — a drift would send clients to
/// a URL shape [`gallery_asset`] does not route. `target_platform` must already
/// be normalized by [`normal_target_platform`]; the coordinate reaches both a
/// client-visible URL and a proxy cache key, so it is validated as untrusted
/// upstream input regardless of which caller supplied it.
#[allow(clippy::result_large_err)]
fn gallery_version_asset_base(
    base_url: &RequestBaseUrl,
    repo_key: &str,
    publisher: &str,
    name: &str,
    version: &str,
    target_platform: &str,
) -> Result<String, Response> {
    validate_gallery_response_segment(version)?;
    validate_target_platform(target_platform, true)?;
    Ok(gallery_asset_base_url(
        base_url,
        repo_key,
        publisher,
        name,
        version,
        target_platform,
    ))
}

fn normal_target_platform(platform: Option<&str>) -> Cow<'_, str> {
    let value = platform
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_TARGET_PLATFORM);
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

// PostgreSQL BTRIM defaults to spaces. Match str::trim in
// normal_target_platform using Unicode White_Space, independent of locale.
const PLATFORM_WHITESPACE: &str = concat!(
    "\t\n\u{b}\u{c}\r \u{85}\u{a0}\u{1680}",
    "\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}",
    "\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}",
    "\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}",
);

/// Identity used by the shared age-gate policy. Gallery publisher and
/// extension names are case-insensitive, while Open VSX platform variants are
/// independently immutable coordinates. Keep the platform in the version
/// field because that is the shared review/first-seen key shape.
fn vscode_age_gate_package(publisher: &str, name: &str) -> String {
    format!("{}.{}", publisher, name).to_ascii_lowercase()
}

fn vscode_age_gate_version(version: &str, target_platform: Option<&str>) -> String {
    format!("{}@{}", version, normal_target_platform(target_platform))
}

/// `lastUpdated` is Open VSX gallery's publish-time evidence. Deliberately
/// return `None` for absent or malformed values: upstream-publish-time mode
/// treats no evidence as ineligible, while first-seen ignores it and uses the
/// positive existence evidence supplied by the containing gallery document.
fn gallery_last_updated(version: &serde_json::Value) -> Option<DateTime<Utc>> {
    version
        .get("lastUpdated")
        .and_then(serde_json::Value::as_str)
        .and_then(gallery_parse_last_updated)
}

fn gallery_parse_last_updated(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

/// Gallery coordinates become both upstream URL components and cache-key
/// components. Route matching already excludes literal slashes, but retain an
/// explicit boundary for decoded paths and for values supplied by upstream
/// metadata before we rewrite them into AK URLs.
fn is_safe_gallery_segment(value: &str) -> bool {
    // Coordinates also become filesystem path components under the proxy cache
    // root, where a component over 255 bytes is ENAMETOOLONG on ext4 and xfs.
    // Refuse them here rather than surfacing a storage error later.
    !value.is_empty()
        && value.len() <= 255
        && value != "."
        && value != ".."
        && !value.contains(['/', '\\', '?', '#'])
        && !value.chars().any(char::is_control)
}

/// A gallery coordinate a CLIENT sent (#4365 item 3): [`is_safe_gallery_segment`]
/// plus the shared client-path rule
/// ([`reject_ambiguous_client_path`](crate::services::proxy_service::reject_ambiguous_client_path)),
/// so a `;`, a `%` that is not a valid `%XX` escape or a raw space is refused
/// like a `?` or `#`. Each of these used to be percent-encoded into the
/// upstream URL and cache key, giving one more spelling of a coordinate. No
/// publisher id, extension name, version, platform or asset type contains
/// them. Values read from upstream metadata keep the narrower
/// [`is_safe_gallery_segment`] rule, so an odd upstream listing is not
/// refused wholesale.
fn is_safe_gallery_request_segment(value: &str) -> bool {
    is_safe_gallery_segment(value)
        && crate::services::proxy_service::reject_ambiguous_client_path(value, false).is_ok()
}

#[allow(clippy::result_large_err)]
fn validate_gallery_request_segment(value: &str) -> Result<(), Response> {
    if is_safe_gallery_request_segment(value) {
        Ok(())
    } else {
        Err((StatusCode::BAD_REQUEST, "Invalid VS Code gallery path").into_response())
    }
}

fn is_safe_target_platform(value: &str) -> bool {
    value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
}

/// VS Code's own `TargetPlatform` set, plus the two deprecated 32-bit values
/// older clients still send. This is a CLOSED set for a value arriving in a
/// REQUEST, because a request coordinate becomes a proxy-cache path that
/// `classify_vscode_gallery_asset` marks `Mutability::Immutable`: an
/// unconstrained platform segment is an unbounded family of permanently
/// retained cache entries for one artifact (#3256).
const GALLERY_TARGET_PLATFORMS: [&str; 15] = [
    "universal",
    "web",
    "unknown",
    "undefined",
    "win32-x64",
    "win32-arm64",
    "win32-ia32",
    "linux-x64",
    "linux-arm64",
    "linux-armhf",
    "linux-ia32",
    "alpine-x64",
    "alpine-arm64",
    "darwin-x64",
    "darwin-arm64",
];

fn is_known_target_platform(value: &str) -> bool {
    GALLERY_TARGET_PLATFORMS.contains(&value)
}

/// Validate one normalized `targetPlatform`.
///
/// The two directions are deliberately asymmetric. A value from a REQUEST must
/// also be one this gateway recognizes ([`is_known_target_platform`]) — that is
/// what bounds the immutable cache-key family. A value read out of an UPSTREAM
/// document is only charset-checked: Open VSX can legitimately introduce a
/// platform before this constant learns about it, and 502-ing a whole query
/// over an unrecognized-but-well-formed platform would be exactly the
/// strict-parsing failure mode #3256 is closing elsewhere. The consequence is
/// that a brand-new platform is listed but not yet fetchable through AK, which
/// is a one-line constant update rather than an outage.
#[allow(clippy::result_large_err)]
fn validate_target_platform(value: &str, upstream_response: bool) -> Result<(), Response> {
    if upstream_response {
        return if is_safe_target_platform(value) {
            Ok(())
        } else {
            Err(invalid_gallery_response())
        };
    }
    if is_safe_target_platform(value) && is_known_target_platform(value) {
        Ok(())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            "Invalid VS Code target platform".to_string(),
        )
            .into_response())
    }
}

#[allow(clippy::result_large_err)]
fn validate_gallery_response_segment(value: &str) -> Result<(), Response> {
    if is_safe_gallery_segment(value) {
        Ok(())
    } else {
        Err(invalid_gallery_response())
    }
}

fn invalid_gallery_response() -> Response {
    (
        StatusCode::BAD_GATEWAY,
        "Open VSX gallery returned an invalid extensionquery response",
    )
        .into_response()
}

/// Rewrite every gallery **asset-delivery** reference to AK — `assetUri`,
/// `fallbackAssetUri`, and each `files[].source`. Those are the fields VS Code
/// composes install and update fetches from, and none of them retains an
/// upstream absolute URL afterwards: Open VSX's gallery adapter has stable
/// sibling `/vscode/asset/...` endpoints, so delivery reconstructs the upstream
/// target from repository configuration instead of treating metadata as an
/// arbitrary fetch capability.
///
/// Non-asset URLs the gallery carries elsewhere — `versions[].properties[]`
/// entries such as `Microsoft.VisualStudio.Services.Links.Source` or
/// `Microsoft.VisualStudio.Code.SponsorLink`, and `publisher.domain` — are
/// passed through unchanged. They are display/navigation links the client
/// opens in a browser, not part of the install path, so they are out of scope
/// for egress control here. Do not read this function as "no upstream URL
/// survives anywhere in the document".
#[allow(clippy::result_large_err)]
fn rewrite_gallery_asset_urls(
    response: &mut serde_json::Value,
    base_url: &RequestBaseUrl,
    repo_key: &str,
) -> Result<(), Response> {
    let results = response
        .get_mut("results")
        .and_then(|v| v.as_array_mut())
        .ok_or_else(invalid_gallery_response)?;

    for result in results {
        let extensions = result
            .get_mut("extensions")
            .and_then(|v| v.as_array_mut())
            .ok_or_else(invalid_gallery_response)?;
        for extension in extensions {
            let publisher = extension
                .get("publisher")
                .and_then(|publisher| publisher.get("publisherName"))
                .and_then(|value| value.as_str())
                .map(str::to_owned);
            let name = extension
                .get("extensionName")
                .and_then(|value| value.as_str())
                .map(str::to_owned);
            let (Some(publisher), Some(name)) = (publisher, name) else {
                return Err(invalid_gallery_response());
            };
            validate_gallery_response_segment(&publisher)?;
            validate_gallery_response_segment(&name)?;
            // `versions` is flag-conditional in the gallery protocol: a query
            // that does not ask for `IncludeVersions` legitimately returns
            // extensions without it, and AK's own manifest advertises flag
            // combinations (`None`, `IncludeCategoryAndTags`,
            // `IncludeNameConflictInfo`) that produce exactly that shape. An
            // ABSENT array is not malformed — the same stance the sibling
            // optional fields below already take. A PRESENT non-array still is.
            let Some(versions) = extension.get_mut("versions") else {
                continue;
            };
            let versions = versions
                .as_array_mut()
                .ok_or_else(invalid_gallery_response)?;

            for version in versions {
                let version_name = version
                    .get("version")
                    .and_then(|value| value.as_str())
                    .map(str::to_owned)
                    .ok_or_else(invalid_gallery_response)?;
                let target_platform = normal_target_platform(
                    version
                        .get("targetPlatform")
                        .and_then(|value| value.as_str()),
                );
                let asset_base = gallery_version_asset_base(
                    base_url,
                    repo_key,
                    &publisher,
                    &name,
                    &version_name,
                    target_platform.as_ref(),
                )?;

                for field in ["assetUri", "fallbackAssetUri"] {
                    if let Some(value) = version.get(field) {
                        // Open VSX emits explicit nulls when a client omits
                        // IncludeAssetUri. A null carries no fetch capability,
                        // so preserve it; rewrite only real asset references.
                        if value.is_null() {
                            continue;
                        }
                        if !value.is_string() {
                            return Err(invalid_gallery_response());
                        }
                        version[field] = serde_json::Value::String(asset_base.clone());
                    }
                }

                if let Some(files_value) = version.get_mut("files") {
                    let files = files_value
                        .as_array_mut()
                        .ok_or_else(invalid_gallery_response)?;
                    for file in files {
                        let Some(source_value) = file.get("source") else {
                            continue;
                        };
                        let source = source_value.as_str().ok_or_else(invalid_gallery_response)?;
                        // `assetType` is the gallery protocol's stable name.
                        // A few adapters omit it; use the source's final path
                        // component so the reference still remains on AK.
                        let asset_type = file
                            .get("assetType")
                            .and_then(|value| value.as_str())
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned)
                            .or_else(|| {
                                source
                                    .split('?')
                                    .next()
                                    .and_then(|path| path.rsplit('/').next())
                                    .filter(|value| !value.is_empty())
                                    .map(str::to_owned)
                            });
                        let asset_type = asset_type.ok_or_else(invalid_gallery_response)?;
                        validate_gallery_response_segment(&asset_type)?;
                        file["source"] = serde_json::Value::String(format!(
                            "{}/{}",
                            asset_base,
                            urlencoding::encode(&asset_type)
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn gallery_response_too_large() -> Response {
    (
        StatusCode::BAD_GATEWAY,
        "Open VSX gallery response exceeded the gateway's buffered-metadata ceiling",
    )
        .into_response()
}

fn malformed_gallery_json() -> Response {
    (
        StatusCode::BAD_GATEWAY,
        "Open VSX gallery returned malformed JSON",
    )
        .into_response()
}

/// POST one `extensionquery` and buffer its response under `limits`.
///
/// `Ok(None)` reports the byte-ceiling abort specifically, so callers that can
/// re-ask upstream for a bounded projection of the same query act on the wire
/// shape rather than on a rendered error. Every other upstream failure keeps
/// its own status.
async fn post_gallery_query(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    body: Bytes,
    limits: proxy_helpers::MetadataWorkingSetLimits,
) -> Result<Option<(Bytes, proxy_helpers::MetadataBudgetPermit)>, Response> {
    // Validate client input before it is eligible to reach an upstream. This
    // also makes the contract explicit: the gateway forwards JSON semantics,
    // not arbitrary POST bytes.
    serde_json::from_slice::<serde_json::Value>(&body).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid VS Code gallery query JSON",
        )
            .into_response()
    })?;

    let proxy = state.proxy_service.as_deref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Proxy service is unavailable",
        )
            .into_response()
    })?;
    match proxy_helpers::proxy_post_json_uncached_capped_budgeted(
        proxy,
        repo.id,
        repo_key,
        upstream_url,
        "extensionquery",
        body,
        limits,
    )
    .await?
    {
        proxy_helpers::CappedMetadataPost::Buffered {
            content,
            budget_permit,
            ..
        } => Ok(Some((content, budget_permit))),
        proxy_helpers::CappedMetadataPost::OverCap => Ok(None),
    }
}

/// Buffer and parse one gallery query under the shared metadata cap.
/// `Ok(None)` is the byte-ceiling abort; see [`post_gallery_query`].
async fn fetch_gallery_query_bounded(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    body: Bytes,
) -> Result<Option<BufferedGalleryQuery>, Response> {
    let Some((content, budget_permit)) = post_gallery_query(
        state,
        repo,
        repo_key,
        upstream_url,
        body,
        proxy_helpers::MetadataWorkingSetLimits {
            max_bytes: GALLERY_METADATA_MAX_BYTES,
            reservation_bytes: GALLERY_METADATA_BUDGET_RESERVATION_BYTES,
            reservation_wait: Some(GALLERY_BUDGET_RESERVATION_WAIT),
            family: Some(GALLERY_METADATA_BUDGET_FAMILY),
        },
    )
    .await?
    else {
        return Ok(None);
    };
    let response: serde_json::Value =
        serde_json::from_slice(&content).map_err(|_| malformed_gallery_json())?;
    if !response
        .get("results")
        .is_some_and(serde_json::Value::is_array)
    {
        return Err(invalid_gallery_response());
    }
    Ok(Some(BufferedGalleryQuery {
        value: response,
        _budget_permit: budget_permit,
    }))
}

/// [`fetch_gallery_query_bounded`] for the AK-generated queries whose shape is
/// already bounded by construction (single identity, `IncludeLatestVersionOnly`
/// or versions-only). Hitting the ceiling there is an upstream fault, not a
/// query the gateway can narrow further.
async fn fetch_gallery_query(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    body: Bytes,
) -> Result<BufferedGalleryQuery, Response> {
    fetch_gallery_query_bounded(state, repo, repo_key, upstream_url, body)
        .await?
        .ok_or_else(gallery_response_too_large)
}

/// Build the one-identity `extensionquery` AK issues on a client's behalf.
///
/// Open VSX requires the paging fields on every filter, including a one-result
/// lookup; VS Code clients normally include them, so AK-generated queries must
/// supply them too. `qualifiers` are the client's own non-selecting criteria
/// (`Target`, `ExcludeWithFlags`) repeated verbatim, so a sub-query resolves
/// the same version set the client's original query would have.
fn gallery_single_id_query(
    identity: &GalleryCriterion,
    qualifiers: &[GalleryCriterion],
    flags: u32,
) -> serde_json::Value {
    let mut criteria = vec![gallery_criterion_json(identity)];
    criteria.extend(qualifiers.iter().map(gallery_criterion_json));
    let mut query = serde_json::json!({
        "filters": [{
            "criteria": [],
            "pageNumber": 1,
            "pageSize": 1,
            "sortBy": 0,
            "sortOrder": 0,
        }],
        "flags": flags,
    });
    query["filters"][0]["criteria"] = serde_json::Value::Array(criteria);
    query
}

fn gallery_criterion_json(criterion: &GalleryCriterion) -> serde_json::Value {
    serde_json::json!({
        "filterType": criterion.filter_type,
        "value": criterion.value,
    })
}

fn gallery_query_body(query: &serde_json::Value) -> Bytes {
    Bytes::from(serde_json::to_vec(query).expect("gallery query serializes"))
}

/// Read `flags` off a client body without depending on the whole typed
/// projection parsing.
fn gallery_query_flags(body: &Bytes) -> Option<u32> {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()?
        .get("flags")
        .and_then(serde_json::Value::as_u64)
        .and_then(|flags| u32::try_from(flags).ok())
}

/// Re-issue a client's own query under different flags, preserving every other
/// field it carried (paging, sorting, asset types) so the extensions it matches
/// stay the ones the original query would have matched.
fn gallery_query_with_flags(body: &Bytes, flags: u32) -> Option<Bytes> {
    let mut query: serde_json::Value = serde_json::from_slice(body).ok()?;
    query
        .as_object_mut()?
        .insert("flags".to_string(), serde_json::json!(flags));
    serde_json::to_vec(&query).ok().map(Bytes::from)
}

/// One `extensionquery` filter criterion, in the protocol's own wire shape.
struct GalleryCriterion {
    filter_type: u64,
    value: String,
}

/// The plan for answering a pure-identity query by composition: which
/// extensions to compose, in the client's order, and the qualifier criteria
/// every per-identity sub-query must repeat.
struct GalleryComposition {
    identities: Vec<GalleryCriterion>,
    qualifiers: Vec<GalleryCriterion>,
}

/// The subset of an `extensionquery` body this gateway reasons about. Unknown
/// fields are ignored: a query is only ever re-shaped by rewriting `flags` on
/// the client's own JSON, never by reserializing this projection.
#[derive(serde::Deserialize)]
struct GalleryQueryRequest {
    #[serde(default)]
    filters: Vec<GalleryQueryFilter>,
    #[serde(default)]
    flags: u32,
}

#[derive(serde::Deserialize)]
struct GalleryQueryFilter {
    #[serde(default)]
    criteria: Vec<GalleryQueryCriterion>,
    #[serde(rename = "pageSize", default)]
    page_size: Option<u64>,
    #[serde(rename = "pageNumber", default)]
    page_number: Option<u64>,
}

#[derive(serde::Deserialize)]
struct GalleryQueryCriterion {
    #[serde(rename = "filterType", default)]
    filter_type: u64,
    #[serde(default)]
    value: Option<String>,
}

/// How many extensions a composed answer to `request` may carry: the client's
/// own page size, clamped into `1..=GALLERY_COMPOSED_IDENTITY_CAP`.
///
/// Honouring `pageSize` here is protocol-consistent rather than a liberty:
/// upstream applies it to the same query, so a client that asks for a page and
/// receives one is getting what the gallery protocol promises. It is also what
/// makes the identity bound a truncation instead of an error.
fn gallery_composed_identity_limit(request: &GalleryQueryRequest) -> usize {
    request
        .filters
        .first()
        .and_then(|filter| filter.page_size)
        .and_then(|page_size| usize::try_from(page_size).ok())
        .unwrap_or(GALLERY_COMPOSED_IDENTITY_CAP)
        .clamp(1, GALLERY_COMPOSED_IDENTITY_CAP)
}

/// The composition plan for a pure-identity query.
///
/// `None` means the query is not one this gateway composes: it mixes in a
/// selecting criterion this gateway cannot address one extension at a time
/// (search text, category, featured), does not ask for versions, or already
/// asked for latest-only — Open VSX bounds that last shape itself for a
/// single-identity query, so composing it would change what the client receives
/// for no benefit.
///
/// Identities beyond the page limit are truncated rather than refused, matching
/// the paging semantics the protocol already has.
fn gallery_composable_criteria(request: &GalleryQueryRequest) -> Option<GalleryComposition> {
    if request.flags & GALLERY_INCLUDE_VERSIONS_FLAG == 0
        || request.flags & GALLERY_LATEST_VERSION_ONLY_FLAG != 0
    {
        return None;
    }
    let limit = gallery_composed_identity_limit(request);
    let mut identities: Vec<GalleryCriterion> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for filter in &request.filters {
        for criterion in &filter.criteria {
            let selects = criterion.filter_type == GALLERY_EXTENSION_ID_FILTER
                || criterion.filter_type == GALLERY_EXTENSION_NAME_FILTER;
            let qualifies = criterion.filter_type == GALLERY_TARGET_FILTER
                || criterion.filter_type == GALLERY_EXCLUDE_WITH_FLAGS_FILTER;
            if !selects && !qualifies {
                return None;
            }
            let value = criterion.value.as_deref().unwrap_or_default();
            if value.is_empty() {
                return None;
            }
            if !selects || !seen.insert((criterion.filter_type, value.to_string())) {
                continue;
            }
            // Identities beyond the page are dropped, not refused: the protocol
            // already pages, so a client can ask for the rest.
            if identities.len() < limit {
                identities.push(GalleryCriterion {
                    filter_type: criterion.filter_type,
                    value: value.to_string(),
                });
            }
        }
    }
    if identities.is_empty() {
        return None;
    }
    Some(GalleryComposition {
        identities,
        qualifiers: gallery_query_qualifiers(request)?,
    })
}

/// The client's non-selecting criteria — the ones that qualify a selection
/// rather than making one — deduplicated and in the client's order.
///
/// Both composition paths need these: every per-identity sub-query repeats them
/// verbatim, so a sub-query issued without them resolves a different version
/// set than the client's original query would have. `None` means there are more
/// than [`GALLERY_COMPOSED_QUALIFIER_CAP`] of them, which callers must treat as
/// "do not compose" rather than "compose unqualified" — dropping a qualifier
/// answers a different question, where dropping an identity merely answers a
/// shorter page of the same one.
fn gallery_query_qualifiers(request: &GalleryQueryRequest) -> Option<Vec<GalleryCriterion>> {
    let mut qualifiers: Vec<GalleryCriterion> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for filter in &request.filters {
        for criterion in &filter.criteria {
            if criterion.filter_type != GALLERY_TARGET_FILTER
                && criterion.filter_type != GALLERY_EXCLUDE_WITH_FLAGS_FILTER
            {
                continue;
            }
            let value = criterion.value.as_deref().unwrap_or_default();
            if value.is_empty() || !seen.insert((criterion.filter_type, value.to_string())) {
                continue;
            }
            if qualifiers.len() >= GALLERY_COMPOSED_QUALIFIER_CAP {
                return None;
            }
            qualifiers.push(GalleryCriterion {
                filter_type: criterion.filter_type,
                value: value.to_string(),
            });
        }
    }
    Some(qualifiers)
}

/// The identities an upstream result page names, as single-extension criteria,
/// deduplicated and bounded by the same page cap composition applies to a
/// client's own identity list.
#[allow(clippy::result_large_err)]
fn gallery_response_identities(
    response: &serde_json::Value,
    limit: usize,
) -> Result<Vec<GalleryCriterion>, Response> {
    let results = response
        .get("results")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(invalid_gallery_response)?;
    let mut criteria = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for result in results {
        let extensions = result
            .get("extensions")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(invalid_gallery_response)?;
        for extension in extensions {
            if criteria.len() >= limit {
                return Ok(criteria);
            }
            let (publisher, name, _) =
                gallery_extension_identity(extension).ok_or_else(invalid_gallery_response)?;
            let value = format!("{publisher}.{name}");
            if !seen.insert(value.clone()) {
                continue;
            }
            criteria.push(GalleryCriterion {
                filter_type: GALLERY_EXTENSION_NAME_FILTER,
                value,
            });
        }
    }
    Ok(criteria)
}

/// One version as [`GALLERY_SKELETON_QUERY_FLAGS`] returns it. Everything this
/// gateway does not need is dropped at deserialize time; that is what keeps a
/// 12,592-version history a bounded typed working set instead of a
/// `serde_json::Value` tree carrying a node per JSON key.
#[derive(serde::Deserialize)]
struct GallerySkeletonWireVersion {
    /// Optional on the wire, not because the protocol makes it so, but because
    /// this struct deserializes a WHOLE upstream page: a required field here
    /// makes one nonconforming sibling entry fail the entire document, and the
    /// caller turns that into a 502 for a legitimate, correctly-aged extension
    /// (#3256). Entries without a version are skipped instead.
    #[serde(default)]
    version: Option<String>,
    #[serde(rename = "targetPlatform", default)]
    target_platform: Option<String>,
    #[serde(rename = "lastUpdated", default)]
    last_updated: Option<String>,
    #[serde(default)]
    properties: Option<Vec<GallerySkeletonWireProperty>>,
}

#[derive(serde::Deserialize)]
struct GallerySkeletonWireProperty {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

#[derive(serde::Deserialize)]
struct GallerySkeletonWireExtension {
    #[serde(default)]
    publisher: Option<GallerySkeletonWirePublisher>,
    #[serde(rename = "extensionName", default)]
    extension_name: Option<String>,
    #[serde(default)]
    versions: Vec<GallerySkeletonWireVersion>,
}

#[derive(serde::Deserialize)]
struct GallerySkeletonWirePublisher {
    #[serde(rename = "publisherName", default)]
    publisher_name: Option<String>,
}

#[derive(serde::Deserialize)]
struct GallerySkeletonWireResult {
    #[serde(default)]
    extensions: Vec<GallerySkeletonWireExtension>,
}

#[derive(serde::Deserialize)]
struct GallerySkeletonWireDocument {
    #[serde(default)]
    results: Vec<GallerySkeletonWireResult>,
}

/// A validated skeleton entry. `target_platform` is already normalized, so
/// `universal` covers both an explicit value and an absent one — Open VSX omits
/// the field for platform-independent builds.
#[derive(Debug)]
struct GallerySkeletonVersion {
    version: String,
    target_platform: String,
    last_updated: Option<DateTime<Utc>>,
    prerelease: bool,
    engine: Option<String>,
}

/// Validate and normalize the version skeleton of ONE extension.
///
/// Every caller attributes these versions to `package` — as the publish-time
/// evidence behind a gated download, or as the version list spliced into that
/// extension's detail record. Open VSX is not obliged to answer a
/// single-identity lookup with exactly one extension, so a page that names
/// others must not contribute: without this guard a gated request for
/// `a.b@1.0.0` could take its publish time from a different extension that
/// happens to have published a `1.0.0`, which is an age-gate bypass.
///
/// Coordinates become AK URL and proxy cache-key components, so they are
/// checked here exactly as the rewrite pass checks an upstream document's own
/// version entries. An entry that fails is SKIPPED rather than failing the
/// document: one malformed coordinate anywhere in a 12,592-version history
/// would otherwise permanently 502 both search and `/latest` for that
/// extension, and every entry that does reach a client still passes through
/// [`gallery_version_asset_base`].
fn gallery_skeleton_versions(
    document: GallerySkeletonWireDocument,
    package: &str,
) -> Vec<GallerySkeletonVersion> {
    let mut versions = Vec::new();
    let mut other_extensions = 0usize;
    for result in document.results {
        for extension in result.extensions {
            let publisher = extension
                .publisher
                .and_then(|publisher| publisher.publisher_name)
                .unwrap_or_default();
            let name = extension.extension_name.unwrap_or_default();
            if vscode_age_gate_package(&publisher, &name) != package {
                other_extensions += 1;
                continue;
            }
            for wire in extension.versions {
                let Some(version) = wire.version else {
                    continue;
                };
                let target_platform =
                    normal_target_platform(wire.target_platform.as_deref()).into_owned();
                if validate_gallery_response_segment(&version).is_err()
                    || validate_target_platform(&target_platform, true).is_err()
                {
                    continue;
                }
                let mut prerelease = false;
                let mut engine = None;
                for property in wire.properties.unwrap_or_default() {
                    let GallerySkeletonWireProperty { key, value } = property;
                    if key.as_deref() == Some(GALLERY_PRERELEASE_PROPERTY) {
                        prerelease = value.as_deref() == Some("true");
                    } else if key.as_deref() == Some(GALLERY_ENGINE_PROPERTY) {
                        engine = value;
                    }
                }
                versions.push(GallerySkeletonVersion {
                    version,
                    target_platform,
                    last_updated: wire
                        .last_updated
                        .as_deref()
                        .and_then(gallery_parse_last_updated),
                    prerelease,
                    engine,
                });
            }
        }
    }
    if versions.is_empty() && other_extensions > 0 {
        // Distinguishes "upstream has no such extension" from "the identity
        // guard rejected everything it did return", which otherwise look
        // identical downstream (a 404 on a gated fetch, an empty walk-back).
        tracing::debug!(
            "Open VSX version skeleton for {} named only other extensions ({} skipped)",
            package,
            other_extensions
        );
    }
    versions
}

/// Fetch and project `package`'s whole version history.
///
/// `flags` selects how much of each version upstream attaches: callers that
/// resolve channel and engine compatibility ask for
/// [`GALLERY_SKELETON_QUERY_FLAGS`], while the publish-time-only lookup asks
/// for [`GALLERY_EXACT_VERSION_QUERY_FLAGS`] and pays roughly a fifth of the
/// bytes. Both deserialize into the same typed projection — absent properties
/// are simply absent.
///
/// The wire document is buffered under [`GALLERY_SKELETON_MAX_BYTES`] and
/// deserialized straight into that projection; the wire buffer and its budget
/// reservation are released when this returns, so only the projection survives
/// into selection and composition.
#[allow(clippy::too_many_arguments)]
async fn fetch_gallery_skeleton(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    identity: &GalleryCriterion,
    qualifiers: &[GalleryCriterion],
    flags: u32,
    package: &str,
) -> Result<Vec<GallerySkeletonVersion>, Response> {
    let query = gallery_single_id_query(identity, qualifiers, flags);
    let Some((content, _budget_permit)) = post_gallery_query(
        state,
        repo,
        repo_key,
        upstream_url,
        gallery_query_body(&query),
        proxy_helpers::MetadataWorkingSetLimits {
            max_bytes: GALLERY_SKELETON_MAX_BYTES,
            reservation_bytes: GALLERY_SKELETON_BUDGET_RESERVATION_BYTES,
            reservation_wait: Some(GALLERY_BUDGET_RESERVATION_WAIT),
            family: Some(GALLERY_METADATA_BUDGET_FAMILY),
        },
    )
    .await?
    else {
        return Err(gallery_response_too_large());
    };
    let document: GallerySkeletonWireDocument =
        serde_json::from_slice(&content).map_err(|_| malformed_gallery_json())?;
    Ok(gallery_skeleton_versions(document, package))
}

/// Order gallery versions newest-first, entries without trustworthy
/// publish-time evidence last.
///
/// Open VSX normally returns a version history in this order already, but
/// nothing in the protocol guarantees it, and every bound in this module is
/// positional: a single non-monotonic page would silently make the bounded
/// selection keep the OLDEST entries of each bucket and make the `/latest`
/// walk-back serve the oldest allowed release. Undated entries sort last
/// because they are exactly the ones the age gate treats as ineligible.
fn sort_skeleton_newest_first(versions: &mut [GallerySkeletonVersion]) {
    versions.sort_by_key(|version| std::cmp::Reverse(version.last_updated));
}

/// [`sort_skeleton_newest_first`] for already-rendered gallery version entries.
/// This is also what gives a coordinate the detail query reported but the
/// skeleton did not — a publish that landed between the two round-trips — a
/// correct position instead of an arbitrary one.
fn sort_gallery_versions_newest_first(versions: &mut [serde_json::Value]) {
    versions.sort_by_key(|version| std::cmp::Reverse(gallery_last_updated(version)));
}

/// Keep the newest [`GALLERY_VERSIONS_PER_CHANNEL`] entries of every
/// (target platform, release channel) bucket.
fn select_bounded_gallery_versions(
    mut versions: Vec<GallerySkeletonVersion>,
) -> Vec<GallerySkeletonVersion> {
    sort_skeleton_newest_first(&mut versions);
    let mut per_bucket: std::collections::HashMap<(String, bool), usize> =
        std::collections::HashMap::new();
    let mut seen = std::collections::HashSet::new();
    let mut selected = Vec::new();
    for version in versions {
        // A platform variant is one coordinate. An upstream that lists it twice
        // must not spend two of that bucket's slots or emit two entries the
        // client would have to disambiguate.
        if !seen.insert(vscode_age_gate_version(
            &version.version,
            Some(&version.target_platform),
        )) {
            continue;
        }
        let kept = per_bucket
            .entry((version.target_platform.clone(), version.prerelease))
            .or_insert(0);
        if *kept >= GALLERY_VERSIONS_PER_CHANNEL {
            continue;
        }
        *kept += 1;
        selected.push(version);
    }
    selected
}

/// Build the gallery `versions[]` entry AK serves for a skeleton selection.
///
/// Asset delivery metadata mirrors what the client asked for, exactly as
/// upstream would have answered: `assetUri`/`fallbackAssetUri` only under
/// `IncludeAssetUri`, `files` only under `IncludeFiles`. The file list is not
/// optional decoration — VS Code filters `versions[].files` before it looks at
/// `assetUri`, so a synthesized version without it is not installable.
fn synthesize_gallery_version(
    version: &GallerySkeletonVersion,
    asset_base: &str,
    flags: u32,
) -> serde_json::Value {
    let mut properties = Vec::new();
    if version.prerelease {
        properties.push(serde_json::json!({
            "key": GALLERY_PRERELEASE_PROPERTY,
            "value": "true",
        }));
    }
    if let Some(engine) = version.engine.as_deref() {
        properties.push(serde_json::json!({
            "key": GALLERY_ENGINE_PROPERTY,
            "value": engine,
        }));
    }
    let mut synthesized = serde_json::json!({
        "version": version.version,
        "properties": properties,
    });
    // Upstream omits `targetPlatform` on a platform-independent build. Match
    // that shape so one coordinate never reaches a client in two encodings.
    if version.target_platform != DEFAULT_TARGET_PLATFORM {
        synthesized["targetPlatform"] = serde_json::json!(version.target_platform);
    }
    if let Some(last_updated) = version.last_updated {
        synthesized["lastUpdated"] = serde_json::json!(last_updated.to_rfc3339());
    }
    if flags & GALLERY_INCLUDE_ASSET_URI_FLAG != 0 {
        synthesized["assetUri"] = serde_json::json!(asset_base);
        synthesized["fallbackAssetUri"] = serde_json::json!(asset_base);
    }
    if flags & GALLERY_INCLUDE_FILES_FLAG != 0 {
        let files = GALLERY_SYNTHESIZED_ASSET_TYPES
            .iter()
            .copied()
            .map(|asset_type| {
                serde_json::json!({
                    "assetType": asset_type,
                    // Byte-identical to what `rewrite_gallery_asset_urls`
                    // produces for a detail-derived entry.
                    "source": format!("{}/{}", asset_base, urlencoding::encode(asset_type)),
                })
            })
            .collect::<Vec<_>>();
        synthesized["files"] = serde_json::Value::Array(files);
    }
    synthesized
}

/// Wrap composed extensions in the `results` envelope clients expect.
///
/// `result_metadata` carries an upstream page's own metadata forward when
/// composition answered a query upstream had already counted — its `TotalCount`
/// is the total across every page, which the composed page length would
/// silently replace with "this page is everything" and stop a paging client
/// early. Composition driven by the client's own identity list has no such
/// upstream count, so the composed length is the honest answer there.
/// [`reconcile_gallery_result_count`] adjusts either shape if the age gate
/// removes extensions.
fn gallery_results_envelope(
    extensions: Vec<serde_json::Value>,
    result_metadata: Option<serde_json::Value>,
) -> serde_json::Value {
    let total = extensions.len();
    // Assign the extensions rather than interpolating them: `json!` serializes
    // an interpolated value, which would deep-copy the whole composed payload
    // that the bounded selection exists to keep small.
    let mut envelope = serde_json::json!({
        "results": [{
            "extensions": [],
            "resultMetadata": [{
                "metadataType": "ResultCount",
                "metadataItems": [{ "name": "TotalCount", "count": total }],
            }],
        }],
    });
    envelope["results"][0]["extensions"] = serde_json::Value::Array(extensions);
    if let Some(result_metadata) = result_metadata {
        envelope["results"][0]["resultMetadata"] = result_metadata;
    }
    envelope
}

/// Compose one extension's bounded record from a detail query and a skeleton.
///
/// The detail query supplies the extension envelope and its fully detailed
/// latest-per-platform versions; the skeleton supplies the rest of the bounded
/// selection, and a detail entry wins wherever both describe the same
/// coordinate — it carries the files and statistics the synthesized entry
/// deliberately omits. `Ok(None)` means upstream knows no such extension.
#[allow(clippy::too_many_arguments)]
async fn compose_gallery_extension(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    base_url: &RequestBaseUrl,
    identity: &GalleryCriterion,
    qualifiers: &[GalleryCriterion],
    flags: u32,
) -> Result<Option<serde_json::Value>, Response> {
    let detail_query = gallery_single_id_query(
        identity,
        qualifiers,
        flags | GALLERY_LATEST_VERSION_ONLY_FLAG,
    );
    let detail = fetch_gallery_query(
        state,
        repo,
        repo_key,
        upstream_url,
        gallery_query_body(&detail_query),
    )
    .await?;
    let extension = detail.value.pointer("/results/0/extensions/0").cloned();
    // The detail document has served its purpose. Release its share of the
    // shared buffered-metadata budget before the skeleton fetch reserves its
    // own, rather than holding both across the second round-trip.
    drop(detail);
    let Some(mut extension) = extension else {
        return Ok(None);
    };
    let (publisher, name, package) =
        gallery_extension_identity(&extension).ok_or_else(invalid_gallery_response)?;
    // The skeleton is keyed on the identity the DETAIL response reported, not
    // on the criterion the client sent: a `filterType` 4 criterion is a GUID,
    // and either shape can match a page that also names other extensions.
    let skeleton = select_bounded_gallery_versions(
        fetch_gallery_skeleton(
            state,
            repo,
            repo_key,
            upstream_url,
            identity,
            qualifiers,
            GALLERY_SKELETON_QUERY_FLAGS,
            &package,
        )
        .await?,
    );

    let detailed = match extension
        .get_mut("versions")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(detailed) => std::mem::take(detailed),
        None => Vec::new(),
    };
    let mut detailed_by_coordinate = std::collections::HashMap::new();
    for version in detailed {
        let coordinate =
            gallery_version_coordinate(&version).ok_or_else(invalid_gallery_response)?;
        detailed_by_coordinate.insert(coordinate, version);
    }

    let mut versions = Vec::with_capacity(skeleton.len() + detailed_by_coordinate.len());
    for selected in &skeleton {
        let coordinate =
            vscode_age_gate_version(&selected.version, Some(&selected.target_platform));
        if let Some(detailed) = detailed_by_coordinate.remove(&coordinate) {
            versions.push(detailed);
            continue;
        }
        let asset_base = gallery_version_asset_base(
            base_url,
            repo_key,
            &publisher,
            &name,
            &selected.version,
            &selected.target_platform,
        )?;
        versions.push(synthesize_gallery_version(selected, &asset_base, flags));
    }
    // A version the detail query reported but the skeleton did not — a publish
    // that landed between the two round-trips — is the one a client is most
    // likely to install, so it must not be dropped by the merge. The sort below
    // is what puts it in the right place rather than at an arbitrary end.
    versions.extend(detailed_by_coordinate.into_values());
    sort_gallery_versions_newest_first(&mut versions);
    extension["versions"] = serde_json::Value::Array(versions);
    Ok(Some(extension))
}

/// Compose one bounded `results` envelope for a set of identities.
///
/// One identity that fails fails the whole response, deliberately: a partial
/// page is indistinguishable to a client from an authoritative "these are the
/// extensions", and silently dropping an extension a client asked about is a
/// worse failure than a visible one.
#[allow(clippy::too_many_arguments)]
async fn compose_gallery_query(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    base_url: &RequestBaseUrl,
    composition: &GalleryComposition,
    flags: u32,
    result_metadata: Option<serde_json::Value>,
) -> Result<serde_json::Value, Response> {
    let mut extensions = Vec::with_capacity(composition.identities.len());
    // Chunked joins keep at most GALLERY_COMPOSITION_CONCURRENCY extensions —
    // and therefore that many upstream requests and budget reservations — in
    // flight, while preserving the client's criteria order in the output. The
    // TOTAL is bounded separately, by GALLERY_COMPOSED_IDENTITY_CAP.
    for chunk in composition
        .identities
        .chunks(GALLERY_COMPOSITION_CONCURRENCY)
    {
        let composed = futures::future::join_all(chunk.iter().map(|identity| {
            compose_gallery_extension(
                state,
                repo,
                repo_key,
                upstream_url,
                base_url,
                identity,
                &composition.qualifiers,
                flags,
            )
        }))
        .await;
        for extension in composed {
            if let Some(extension) = extension? {
                extensions.push(extension);
            }
        }
    }
    Ok(gallery_results_envelope(extensions, result_metadata))
}

/// The passthrough seam: age-gate an upstream `results` envelope, then render
/// it. Composed responses run the same two steps with a budget reservation
/// between them — see [`serve_composed_gallery_response`].
async fn finish_gallery_response(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    base_url: &RequestBaseUrl,
    mut response: serde_json::Value,
) -> Result<Response, Response> {
    filter_gallery_response_age_gate(state, repo, &mut response).await?;
    render_gallery_response(&mut response, base_url, repo_key)
}

/// Rewrite every asset reference onto AK and serialize.
///
/// Nothing reaches a client except through here, and the age gate always runs
/// before it — for a composed document and a passed-through one alike — so a
/// synthesized version can never skip the gate or keep an upstream asset
/// reference. Split out from [`finish_gallery_response`] because this is the
/// only phase whose memory a composed page needs to reserve for: the parsed
/// tree and the serialized body are resident together here, and nowhere else.
#[allow(clippy::result_large_err)]
fn render_gallery_response(
    response: &mut serde_json::Value,
    base_url: &RequestBaseUrl,
    repo_key: &str,
) -> Result<Response, Response> {
    rewrite_gallery_asset_urls(response, base_url, repo_key)?;
    Ok(json_response(response))
}

/// Process-wide admission control for composed responses. Sized once and never
/// closed, mirroring [`proxy_helpers::proxy_metadata_budget`].
fn gallery_composition_admission() -> &'static tokio::sync::Semaphore {
    static ADMISSION: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    ADMISSION.get_or_init(|| tokio::sync::Semaphore::new(GALLERY_COMPOSITION_ADMISSION))
}

/// Compose a bounded page and serve it under two separate bounds.
///
/// [`GALLERY_COMPOSITION_ADMISSION`] is taken first and held throughout: the
/// composed page accumulates during the fan-out, and that accumulation needs a
/// bound of its own because the byte reservation below deliberately does not
/// cover it. Wrapping the fan-out in a byte reservation instead would turn a
/// strictly nested pattern into hold-and-wait — every sub-query reserves from
/// the same shared byte semaphore, so enough outer holders could leave less
/// free budget than one sub-query needs and none of them could ever proceed.
/// A counting admission semaphore has no such interaction: it is a different
/// resource, always acquired before any byte reservation and never after one.
///
/// The byte reservation then covers exactly the phase that holds the parsed
/// tree and the serialized body at the same time. The age gate runs BEFORE it,
/// because gate filtering is up to [`GALLERY_COMPOSED_IDENTITY_CAP`]
/// sequential database round-trips, and charging the shared memory budget for
/// that latency would shrink it for everyone without bounding any memory.
#[allow(clippy::too_many_arguments)]
async fn serve_composed_gallery_response(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    base_url: &RequestBaseUrl,
    composition: &GalleryComposition,
    flags: u32,
    result_metadata: Option<serde_json::Value>,
) -> Result<Response, Response> {
    let _admission = gallery_composition_admission()
        .acquire()
        .await
        .expect("gallery composition admission semaphore is never closed");
    let mut composed = compose_gallery_query(
        state,
        repo,
        repo_key,
        upstream_url,
        base_url,
        composition,
        flags,
        result_metadata,
    )
    .await?;
    filter_gallery_response_age_gate(state, repo, &mut composed).await?;
    let _budget_permit = proxy_helpers::reserve_metadata_budget_bounded(
        GALLERY_COMPOSITION_BUDGET_RESERVATION_BYTES,
        Some(GALLERY_BUDGET_RESERVATION_WAIT),
        Some(GALLERY_METADATA_BUDGET_FAMILY),
    )
    .await?;
    render_gallery_response(&mut composed, base_url, repo_key)
}

fn gallery_extension_identity(extension: &serde_json::Value) -> Option<(String, String, String)> {
    let publisher = extension
        .get("publisher")
        .and_then(|publisher| publisher.get("publisherName"))
        .and_then(serde_json::Value::as_str)?;
    let name = extension
        .get("extensionName")
        .and_then(serde_json::Value::as_str)?;
    validate_gallery_response_segment(publisher).ok()?;
    validate_gallery_response_segment(name).ok()?;
    Some((
        publisher.to_string(),
        name.to_string(),
        vscode_age_gate_package(publisher, name),
    ))
}

fn gallery_version_coordinate(version: &serde_json::Value) -> Option<String> {
    let name = version.get("version").and_then(serde_json::Value::as_str)?;
    let platform = normal_target_platform(
        version
            .get("targetPlatform")
            .and_then(serde_json::Value::as_str),
    );
    validate_gallery_response_segment(name).ok()?;
    validate_target_platform(platform.as_ref(), true).ok()?;
    Some(vscode_age_gate_version(name, Some(platform.as_ref())))
}

/// How long an ALLOWED exact-version age-gate decision stays memoised.
///
/// Short on purpose: the memo is a fan-out collapse, not a policy cache. Every
/// write that can change an outcome — an age-gate policy update, a review
/// approve/reject/reopen — invalidates this repository's entries through
/// [`invalidate_gallery_age_gate_memo`], so the TTL only bounds staleness for
/// edits made in ANOTHER process.
const GALLERY_AGE_GATE_MEMO_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Entry ceiling for [`gallery_age_gate_memo`]. Gallery reads are anonymous on
/// a public Remote, so the map needs a bound that does not depend on callers
/// being well behaved. Expired entries are swept on every store; hitting the
/// ceiling clears the map rather than growing it.
const GALLERY_AGE_GATE_MEMO_CAPACITY: usize = 4096;

/// `(repository, casefolded package, `version@targetPlatform`)` — the exact
/// coordinate [`enforce_gallery_age_gate`] evaluates.
type GalleryAgeGateMemoKey = (uuid::Uuid, String, String);

/// Process-local memo of exact-version age-gate decisions that ALLOWED a
/// delivery, mirroring the per-repo TTL cache
/// [`crate::services::quarantine_service`] keeps for its own hot-path lookup.
///
/// Only the ALLOW outcome is memoised. A withheld coordinate must keep
/// reaching the shared seam: that is what records the review request (its
/// `request_count` and `last_requested_at`) and what makes a reopened review
/// re-block on the very next pull. Caching a denial would trade a cheap
/// upstream round-trip for exactly the staleness the gate exists to prevent.
fn gallery_age_gate_memo(
) -> &'static std::sync::RwLock<std::collections::HashMap<GalleryAgeGateMemoKey, std::time::Instant>>
{
    static MEMO: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<GalleryAgeGateMemoKey, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    MEMO.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

/// Is this coordinate's ALLOW decision still fresh?
fn gallery_age_gate_memo_allows(key: &GalleryAgeGateMemoKey) -> bool {
    let Ok(memo) = gallery_age_gate_memo().read() else {
        // A poisoned lock means some writer panicked. Re-evaluating the gate is
        // always the safe answer, so read it as a miss rather than recovering.
        return false;
    };
    memo.get(key)
        .is_some_and(|stored| stored.elapsed() < GALLERY_AGE_GATE_MEMO_TTL)
}

/// Record an ALLOW decision, sweeping expired entries to bound memory. Not
/// kept when a decision was invalidated since `epoch` was noted: the ALLOW may
/// rest on the state from before it. The invalidation moves the epoch before
/// it takes this lock, so the check under the lock misses none.
fn gallery_age_gate_memo_allow(key: GalleryAgeGateMemoKey, epoch: u64) {
    let mut memo = match gallery_age_gate_memo().write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!("gallery age-gate memo lock poisoned, recovering to store");
            poisoned.into_inner()
        }
    };
    if crate::services::age_gate_service::decision_epoch() != epoch {
        return;
    }
    memo.retain(|_, stored| stored.elapsed() < GALLERY_AGE_GATE_MEMO_TTL);
    if memo.len() >= GALLERY_AGE_GATE_MEMO_CAPACITY {
        memo.clear();
    }
    memo.insert(key, std::time::Instant::now());
}

/// Drop every memoised ALLOW for a repository, or for all of them when `None`
/// (the cache-invalidation listener may have missed a decision).
///
/// Called from [`crate::services::age_gate_service`] on each write that can
/// change an exact-version outcome — the policy update and every review
/// decision. The memo lives here, beside the only reader, but the writes that
/// invalidate it belong to the service, so the service owns the call.
pub(crate) fn invalidate_gallery_age_gate_memo(repository_id: Option<uuid::Uuid>) {
    let mut memo = gallery_age_gate_memo()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match repository_id {
        Some(id) => memo.retain(|(repo, _, _), _| *repo != id),
        None => memo.clear(),
    }
}

/// Surfaces named in the shared fail-closed age-gate response. They identify
/// which capability was refused, so an operator can tell a withheld listing
/// apart from a withheld download.
const GALLERY_METADATA_GATE_SURFACE: &str = "VS Code gallery metadata";
const GALLERY_ASSET_GATE_SURFACE: &str = "VS Code gallery asset";

/// Resolve the age-gate policy seam for a gallery request.
///
/// `Ok(None)` means this repository never asked for gating. Every other
/// non-`Ok(Some)` outcome is terminal and fails closed: a gate that is enabled
/// but unenforceable for this (format, mode) pair, or an enabled gate with no
/// service behind it, must never degrade into serving ungated metadata.
#[allow(clippy::result_large_err)]
async fn gallery_age_gate_seam<'a>(
    state: &'a SharedState,
    repo: &RepoInfo,
    surface: &str,
) -> Result<
    Option<(
        crate::services::age_gate_service::AgeGateRepoParams,
        &'a crate::services::age_gate_service::AgeGateService,
    )>,
    Response,
> {
    use crate::services::age_gate_service::{resolve_repo_params, AgeGateService};

    let params = resolve_repo_params(&state.db, repo.id)
        .await
        .map_err(|error| error.into_response())?;
    if !AgeGateService::gating_requested(&params) {
        return Ok(None);
    }
    AgeGateService::require_enforceable(&params).map_err(|error| error.into_response())?;
    let service = state
        .age_gate_service
        .as_deref()
        .ok_or_else(|| proxy_helpers::age_gate_unavailable_response(&params.key, surface))?;
    Ok(Some((params, service)))
}

/// Apply the shared age-gate listing semantics to every returned extension
/// identity before asset URLs are rewritten. This is intentionally separate
/// from `fetch_gallery_query`: delivery must be able to fetch raw gallery
/// metadata as exact existence evidence without recursively filtering it.
// `Response` is the error type across this whole module's `Result`s, which is
// what every other fallible helper here already allows. Newer clippy also
// applies `result_large_err` to the inner `.map(|version| ...)` closure that
// collects into `Result<Vec<_>, Response>`, which is why this sits on the
// function rather than only on the module's `#[allow(clippy::result_large_err)]`
// helpers — without it `cargo clippy -- -D warnings` fails on stable 1.97.
#[allow(clippy::result_large_err)]
async fn filter_gallery_response_age_gate(
    state: &SharedState,
    repo: &RepoInfo,
    response: &mut serde_json::Value,
) -> Result<(), Response> {
    let Some((params, service)) =
        gallery_age_gate_seam(state, repo, GALLERY_METADATA_GATE_SURFACE).await?
    else {
        return Ok(());
    };

    let results = response
        .get_mut("results")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(invalid_gallery_response)?;
    let mut filtered_any = false;
    for result in results {
        let extensions = result
            .get_mut("extensions")
            .and_then(serde_json::Value::as_array_mut)
            .ok_or_else(invalid_gallery_response)?;
        // Whether each extension survives the filter. An extension is dropped
        // only when the gate emptied a versions array it ACTUALLY HAD; one
        // that carried no `versions` at all is a legitimate flag-conditional
        // shape and is kept untouched (#3256). A plain
        // `versions.is_some_and(|v| !v.is_empty())` retain cannot tell those
        // apart and would silently drop every versionless extension the moment
        // the array stopped being mandatory above.
        let mut keep = Vec::with_capacity(extensions.len());
        for extension in extensions.iter_mut() {
            let (_, _, package) =
                gallery_extension_identity(extension).ok_or_else(invalid_gallery_response)?;
            let Some(versions) = extension.get_mut("versions") else {
                keep.push(true);
                continue;
            };
            let versions = versions
                .as_array_mut()
                .ok_or_else(invalid_gallery_response)?;
            let candidates = versions
                .iter()
                .map(|version| {
                    Ok((
                        gallery_version_coordinate(version).ok_or_else(invalid_gallery_response)?,
                        gallery_last_updated(version),
                    ))
                })
                .collect::<Result<Vec<_>, Response>>()?;
            let blocked = service
                .evaluate_versions_batch(&params, &package, &candidates)
                .await
                .map_err(|error| error.into_response())?;
            if !blocked.is_empty() {
                filtered_any = true;
                let original = std::mem::take(versions);
                *versions = original
                    .into_iter()
                    .filter_map(|version| {
                        let coordinate = gallery_version_coordinate(&version)?;
                        (!blocked.contains(&coordinate)).then_some(version)
                    })
                    .collect();
            }
            keep.push(!versions.is_empty());
        }
        let mut keep = keep.into_iter();
        extensions.retain(|_| keep.next().unwrap_or(true));
        // `resultMetadata`'s `TotalCount` is deliberately left alone. It is a
        // CROSS-PAGE total, so subtracting a page-local removal count is an
        // approximation by construction, and `saturating_sub` silently turns it
        // into a wrong answer for the adapters that report the page length
        // there. A slightly-high total is how every filtered gallery behaves
        // and what clients already tolerate; an under-count is not (#3256).
    }
    if filtered_any {
        crate::services::metrics_service::record_age_gate_filtered_metadata(&params.key, "vscode");
    }
    Ok(())
}

/// Locate one platform-qualified version in an extension's version skeleton.
/// `Some(None)` means it exists but lacks trustworthy publish-time evidence;
/// callers must pass that through to the shared fail-closed seam.
///
/// Malformed siblings can never reach here: [`gallery_skeleton_versions`] skips
/// an entry whose coordinate does not validate rather than failing the
/// document, and [`GallerySkeletonWireVersion::version`] is optional for the
/// same reason. So `None` from this function means exactly "upstream does not
/// have this coordinate", which is the only thing the caller's 404 should
/// mean (#3256).
fn find_gallery_exact_version(
    skeleton: &[GallerySkeletonVersion],
    version: &str,
    target_platform: &str,
) -> Option<Option<DateTime<Utc>>> {
    let target = normal_target_platform(Some(target_platform));
    skeleton
        .iter()
        .find(|candidate| {
            // `*target` derefs the `Cow` to `str`: `typed_path` and `bstr` add
            // competing `AsRef`/`PartialEq` impls that make `target.as_ref()`
            // ambiguous (E0283) here.
            candidate.version == version && *candidate.target_platform == *target
        })
        .map(|candidate| candidate.last_updated)
}

/// Re-resolve exact gallery metadata before every cache lookup or upstream
/// byte fetch. The raw query is deliberately not passed through the listing
/// filter, which avoids recursive policy evaluation and gives first-seen mode
/// positive existence evidence for precisely the requested platform variant.
///
/// This check only needs `version`, `targetPlatform`, and `lastUpdated`, which
/// is exactly the version skeleton — and the skeleton is the only shape of that
/// evidence with a cap it actually fits under. rust-analyzer's history measures
/// 2,120,608 bytes as a plain `IncludeVersions` query, just over the 2 MiB
/// gallery metadata ceiling, so resolving it that way would have turned every
/// gated asset request for such an extension into a 502.
#[allow(clippy::too_many_arguments)]
async fn enforce_gallery_age_gate(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    publisher: &str,
    name: &str,
    version: &str,
    target_platform: &str,
) -> Result<(), Response> {
    // Before the policy and the gate state are read, see
    // `gallery_age_gate_memo_allow`.
    let epoch = crate::services::age_gate_service::decision_epoch();
    let Some((params, service)) =
        gallery_age_gate_seam(state, repo, GALLERY_ASSET_GATE_SURFACE).await?
    else {
        return Ok(());
    };
    let package = vscode_age_gate_package(publisher, name);
    let coordinate = vscode_age_gate_version(version, Some(target_platform));
    // #3255: VS Code fetches ~five assets while rendering one extension (icon,
    // manifest, README, changelog, VSIX), and every one of them lands here and
    // issues its own uncached `extensionquery` POST — so with the gate enabled
    // the proxy cache stopped protecting the upstream at all. Memoising the
    // ALLOW decision for this exact coordinate collapses that per-page fan-out
    // to one POST WITHOUT weakening the ordering invariant: the memo is
    // consulted before any cache read, in exactly the position the upstream
    // query occupied, and every policy write or review decision invalidates it.
    let memo_key = (repo.id, package.clone(), coordinate.clone());
    if gallery_age_gate_memo_allows(&memo_key) {
        return Ok(());
    }
    let identity = GalleryCriterion {
        filter_type: GALLERY_EXTENSION_NAME_FILTER,
        value: package.clone(),
    };
    let skeleton = fetch_gallery_skeleton(
        state,
        repo,
        repo_key,
        upstream_url,
        &identity,
        &[],
        GALLERY_EXACT_VERSION_QUERY_FLAGS,
        &package,
    )
    .await?;
    let published_at = find_gallery_exact_version(&skeleton, version, target_platform)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Extension version not found").into_response())?;
    // The projected history has served its purpose. Release it before the
    // age-gate DB round-trips below rather than holding it across them.
    drop(skeleton);
    let basis = service
        .download_basis(&params, &package, &coordinate, published_at, true)
        .await
        .map_err(|error| error.into_response())?;
    // The shared seam returns an LKG for protocols that can safely substitute
    // one. VS Code cannot: platform/engine/channel compatibility matters, so
    // convert that outcome back to the same structured terminal 451 as Go.
    if let Some(blocked) = proxy_helpers::enforce_age_gate(
        state.age_gate_service.as_deref(),
        &params,
        &package,
        &coordinate,
        basis,
    )
    .await?
    {
        return Err(blocked.blocked_response(&package, &coordinate, params.age_gate_min_age_days));
    }
    gallery_age_gate_memo_allow(memo_key, epoch);
    Ok(())
}

fn gallery_response_base_url(headers: &HeaderMap) -> RequestBaseUrl {
    RequestBaseUrl(request_base_url_from_host_header(headers))
}

fn build_gallery_manifest(base_url: &RequestBaseUrl, repo_key: &str) -> serde_json::Value {
    let gallery = gallery_base_url(base_url, repo_key);
    let item = format!(
        "{}/vscode/{}/item",
        base_url.as_str().trim_end_matches('/'),
        urlencoding::encode(repo_key)
    );
    serde_json::json!({
        "version": "",
        "resources": [
            { "id": format!("{gallery}/extensionquery"), "type": "ExtensionQueryService" },
            { "id": format!("{gallery}/{{publisher}}/{{name}}/latest"), "type": "ExtensionLatestVersionUriTemplate" },
            { "id": format!("{item}?itemName={{publisher}}.{{name}}"), "type": "ExtensionDetailsViewUriTemplate" }
        ],
        "capabilities": { "extensionQuery": {
            "filtering": [
                { "name": "Tag", "value": 1 },
                { "name": "ExtensionId", "value": 4 },
                { "name": "Category", "value": 5 },
                { "name": "ExtensionName", "value": 7 },
                { "name": "Target", "value": 8 },
                { "name": "Featured", "value": 9 },
                { "name": "SearchText", "value": 10 },
                { "name": "ExcludeWithFlags", "value": 12 }
            ],
            "sorting": [
                { "name": "NoneOrRelevance", "value": 0 },
                { "name": "LastUpdatedDate", "value": 1 },
                { "name": "Title", "value": 2 },
                { "name": "PublisherName", "value": 3 },
                { "name": "InstallCount", "value": 4 },
                { "name": "AverageRating", "value": 6 },
                { "name": "PublishedDate", "value": 10 },
                { "name": "WeightedRating", "value": 12 }
            ],
            "flags": [
                { "name": "None", "value": 0 },
                { "name": "IncludeVersions", "value": 1 },
                { "name": "IncludeFiles", "value": 2 },
                { "name": "IncludeCategoryAndTags", "value": 4 },
                { "name": "IncludeSharedAccounts", "value": 8 },
                { "name": "IncludeVersionProperties", "value": 16 },
                { "name": "ExcludeNonValidated", "value": 32 },
                { "name": "IncludeInstallationTargets", "value": 64 },
                { "name": "IncludeAssetUri", "value": 128 },
                { "name": "IncludeStatistics", "value": 256 },
                { "name": "IncludeLatestVersionOnly", "value": 512 },
                { "name": "Unpublished", "value": 4096 },
                { "name": "IncludeNameConflictInfo", "value": 32768 },
                { "name": "IncludeLatestPrereleaseAndStableVersionOnly", "value": 65536 }
            ]
        } }
    })
}

async fn gallery_manifest(
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    State(state): State<SharedState>,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;
    // The same document either way: it advertises AK's own routes.
    gallery_gate(&state.db, &repo).await?;
    let base_url = gallery_response_base_url(&headers);
    Ok(json_response(&build_gallery_manifest(&base_url, &repo_key)))
}

async fn gallery_extension_query(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;
    if repo.repo_type == RepositoryType::Local {
        gallery_gate(&state.db, &repo).await?;
        return serve_hosted_gallery_query(&state, &repo, &repo_key, &headers, &body).await;
    }
    if repo.repo_type == RepositoryType::Virtual {
        gallery_gate(&state.db, &repo).await?;
        let base_url = gallery_response_base_url(&headers);
        let _admission = virtual_gallery_admission().await;
        let page = virtual_gallery_page(&state, &repo, auth.as_ref(), &base_url, &body).await?;
        return Ok(json_response(&page));
    }
    // Resolve the gateway's public-only gate and upstream URL ONCE per request
    // and thread it through every sub-query below. It was re-resolved inside
    // each `post_gallery_query`, so a composed page paid its `SELECT is_public`
    // once per upstream round-trip — up to two per composed extension (#3255).
    let upstream_url = gallery_upstream(&state.db, &repo).await?.to_string();
    let base_url = gallery_response_base_url(&headers);
    // A body this projection cannot read is still a body the upstream may
    // accept, so an unreadable query degrades to passthrough rather than to a
    // rejection this gateway would be inventing.
    let request = serde_json::from_slice::<GalleryQueryRequest>(&body).ok();
    // Flags decide whether a ceiling abort is recoverable, so read them off the
    // JSON directly when the whole projection did not parse: one unexpected
    // field shape elsewhere in the body must not silently disable recovery.
    let flags = request
        .as_ref()
        .map(|request| request.flags)
        .or_else(|| gallery_query_flags(&body))
        .unwrap_or(0);

    match plan_remote_gallery_query(
        &state,
        &repo,
        &repo_key,
        &upstream_url,
        &body,
        request.as_ref(),
        flags,
    )
    .await?
    {
        RemoteGalleryAnswer::Passthrough(response) => {
            finish_gallery_response(&state, &repo, &repo_key, &base_url, response.value).await
        }
        RemoteGalleryAnswer::Compose {
            composition,
            result_metadata,
        } => {
            serve_composed_gallery_response(
                &state,
                &repo,
                &repo_key,
                &upstream_url,
                &base_url,
                &composition,
                flags,
                result_metadata,
            )
            .await
        }
    }
}

/// How a Remote gallery answers one client `extensionquery`.
enum RemoteGalleryAnswer {
    /// Upstream's own page, still holding its budget reservation.
    Passthrough(BufferedGalleryQuery),
    /// The bounded equivalent, composed per identity.
    Compose {
        composition: GalleryComposition,
        result_metadata: Option<serde_json::Value>,
    },
}

/// Decide how a Remote answers a client query: pass it through, or compose the
/// bounded equivalent. Shared by a direct Remote and a virtual repository's
/// Remote members (#3962), so an update check through either stays under the
/// metadata ceiling.
async fn plan_remote_gallery_query(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    body: &Bytes,
    request: Option<&GalleryQueryRequest>,
    flags: u32,
) -> Result<RemoteGalleryAnswer, Response> {
    // Named extensions WITH their version history is the VSCodium update
    // follow-up. Open VSX answers it with the complete history — 28 MiB for one
    // popular extension, 55 MiB for a ten-extension page — so compose the
    // bounded equivalent instead of attempting a passthrough whose only
    // outcomes are a multi-second stall and the metadata ceiling.
    if let Some(composition) = request.and_then(gallery_composable_criteria) {
        return Ok(RemoteGalleryAnswer::Compose {
            composition,
            result_metadata: None,
        });
    }

    if let Some(response) =
        fetch_gallery_query_bounded(state, repo, repo_key, upstream_url, body.clone()).await?
    {
        return Ok(RemoteGalleryAnswer::Passthrough(response));
    }

    // The passthrough hit the ceiling. A text search that asked for versions is
    // recoverable: the SAME query with identities only is bounded, and each
    // identity it names composes into the bounded per-extension record. Without
    // `IncludeVersions` the response is already as narrow as it can be asked
    // for, so there is nothing left to narrow.
    if flags & GALLERY_INCLUDE_VERSIONS_FLAG == 0 {
        return Err(gallery_response_too_large());
    }
    let identity_flags =
        (flags | GALLERY_LATEST_VERSION_ONLY_FLAG) & !GALLERY_INCLUDE_VERSIONS_FLAG;
    let identity_body =
        gallery_query_with_flags(body, identity_flags).ok_or_else(gallery_response_too_large)?;
    let identities =
        fetch_gallery_query(state, repo, repo_key, upstream_url, identity_body).await?;
    let limit = request.map_or(
        GALLERY_COMPOSED_IDENTITY_CAP,
        gallery_composed_identity_limit,
    );
    // Upstream chose these identities under the client's qualifiers, so the
    // per-identity sub-queries must carry them too — otherwise composition
    // answers a differently-qualified question than the search did. A body with
    // more qualifiers than one composed query may replay surfaces the ceiling
    // rather than composing an unqualified answer.
    let qualifiers = match request {
        Some(request) => {
            gallery_query_qualifiers(request).ok_or_else(gallery_response_too_large)?
        }
        None => Vec::new(),
    };
    let composition = GalleryComposition {
        identities: gallery_response_identities(&identities.value, limit)?,
        qualifiers,
    };
    // Upstream already counted this query across every page. Carry that count
    // forward rather than replacing it with the composed page length.
    let result_metadata = identities
        .value
        .pointer("/results/0/resultMetadata")
        .cloned();
    drop(identities);
    Ok(RemoteGalleryAnswer::Compose {
        composition,
        result_metadata,
    })
}

fn gallery_extension_not_found() -> Response {
    (StatusCode::NOT_FOUND, "Extension not found").into_response()
}

async fn gallery_latest_version(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, publisher, name)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;
    if repo.repo_type == RepositoryType::Local {
        gallery_gate(&state.db, &repo).await?;
        validate_gallery_request_segment(&publisher)?;
        validate_gallery_request_segment(&name)?;
        return serve_hosted_gallery_latest(&state, &repo, &repo_key, &headers, &publisher, &name)
            .await;
    }
    if repo.repo_type == RepositoryType::Virtual {
        gallery_gate(&state.db, &repo).await?;
        validate_gallery_request_segment(&publisher)?;
        validate_gallery_request_segment(&name)?;
        let base_url = gallery_response_base_url(&headers);
        let _admission = virtual_gallery_admission().await;
        return serve_virtual_gallery_latest(
            &state,
            &repo,
            auth.as_ref(),
            &base_url,
            &publisher,
            &name,
        )
        .await;
    }
    let upstream_url = gallery_upstream(&state.db, &repo).await?.to_string();
    validate_gallery_request_segment(&publisher)?;
    validate_gallery_request_segment(&name)?;
    let identity = GalleryCriterion {
        filter_type: GALLERY_EXTENSION_NAME_FILTER,
        value: format!("{publisher}.{name}"),
    };
    let query = gallery_single_id_query(&identity, &[], GALLERY_LATEST_VERSION_QUERY_FLAGS);
    let mut response = fetch_gallery_query(
        &state,
        &repo,
        &repo_key,
        &upstream_url,
        gallery_query_body(&query),
    )
    .await?;
    // Keep the pre-filter record: when the gate withholds every latest version,
    // the walk-back below reuses this extension's envelope — display name,
    // publisher, statistics — and replaces only its versions.
    let unfiltered = response.value.pointer("/results/0/extensions/0").cloned();
    filter_gallery_response_age_gate(&state, &repo, &mut response.value).await?;
    let base_url = gallery_response_base_url(&headers);
    rewrite_gallery_asset_urls(&mut response.value, &base_url, &repo_key)?;
    // `ExtensionLatestVersionUriTemplate` is consumed by VS Code as a
    // single raw gallery extension, unlike the POST extensionquery envelope.
    // An empty query result is the ordinary "extension not found" case.
    if let Some(extension) = response.value.pointer("/results/0/extensions/0").cloned() {
        return Ok(json_response(&extension));
    }
    drop(response);
    let Some(extension) = unfiltered else {
        return Err(gallery_extension_not_found());
    };
    let walked_back = gallery_latest_walk_back(
        &state,
        &repo,
        &repo_key,
        &upstream_url,
        &base_url,
        &identity,
        extension,
    )
    .await?
    .ok_or_else(gallery_extension_not_found)?;
    Ok(json_response(&walked_back))
}

/// Resolve the newest gate-allowed version per target platform after the gate
/// withheld every latest version.
///
/// Open VSX reports latest-per-platform only, so the version a gated repository
/// should actually serve is not in the detail response at all: without this the
/// route 404s an extension whose older releases are perfectly servable. The
/// skeleton is the bounded way to see those releases — the alternative, asking
/// upstream for the full history in client shape, is the 28 MiB document this
/// gateway exists to avoid buffering. `Ok(None)` means the gate allows nothing,
/// which is the only outcome that is genuinely a 404.
///
/// The gate is batch-evaluated over the whole bounded selection (up to
/// ~10 platforms × 2 channels × [`GALLERY_VERSIONS_PER_CHANNEL`] coordinates)
/// rather than the single latest coordinate the route used to resolve. That is
/// deliberate and bounded: in `first_seen` mode it also records a first-seen
/// observation for each of those coordinates, which is what lets a later
/// request serve them once they have aged.
#[allow(clippy::too_many_arguments)]
async fn gallery_latest_walk_back(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    upstream_url: &str,
    base_url: &RequestBaseUrl,
    identity: &GalleryCriterion,
    mut extension: serde_json::Value,
) -> Result<Option<serde_json::Value>, Response> {
    let Some((params, service)) =
        gallery_age_gate_seam(state, repo, GALLERY_METADATA_GATE_SURFACE).await?
    else {
        return Ok(None);
    };
    let (publisher, name, package) =
        gallery_extension_identity(&extension).ok_or_else(invalid_gallery_response)?;
    let skeleton = select_bounded_gallery_versions(
        fetch_gallery_skeleton(
            state,
            repo,
            repo_key,
            upstream_url,
            identity,
            &[],
            GALLERY_SKELETON_QUERY_FLAGS,
            &package,
        )
        .await?,
    );
    let candidates = skeleton
        .iter()
        .map(|version| {
            (
                vscode_age_gate_version(&version.version, Some(&version.target_platform)),
                version.last_updated,
            )
        })
        .collect::<Vec<_>>();
    let blocked = service
        .evaluate_versions_batch(&params, &package, &candidates)
        .await
        .map_err(|error| error.into_response())?;

    let mut served_platforms = std::collections::HashSet::new();
    let mut versions = Vec::new();
    for version in &skeleton {
        let coordinate = vscode_age_gate_version(&version.version, Some(&version.target_platform));
        if blocked.contains(&coordinate) {
            continue;
        }
        // Upstream order is newest-first, so the first survivor of a platform
        // is the newest release the gate allows for it.
        if !served_platforms.insert(version.target_platform.clone()) {
            continue;
        }
        let asset_base = gallery_version_asset_base(
            base_url,
            repo_key,
            &publisher,
            &name,
            &version.version,
            &version.target_platform,
        )?;
        versions.push(synthesize_gallery_version(
            version,
            &asset_base,
            GALLERY_LATEST_VERSION_QUERY_FLAGS,
        ));
    }
    if versions.is_empty() {
        return Ok(None);
    }
    extension["versions"] = serde_json::Value::Array(versions);
    // This envelope came from the raw upstream document, so it has not been
    // through the rewrite pass. Run it now over the same wrapper shape the
    // served paths use, so no upstream asset reference survives on it.
    let mut envelope = gallery_results_envelope(vec![extension], None);
    rewrite_gallery_asset_urls(&mut envelope, base_url, repo_key)?;
    Ok(envelope.pointer("/results/0/extensions/0").cloned())
}

async fn gallery_vspackage(
    State(state): State<SharedState>,
    Path((repo_key, publisher, name, version)): Path<(String, String, String, String)>,
    Query(query): Query<GalleryAssetQuery>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;
    if repo.repo_type == RepositoryType::Local {
        gallery_gate(&state.db, &repo).await?;
        return hosted_vsix_redirect(
            &repo_key,
            &publisher,
            &name,
            &version,
            query.target_platform.as_deref(),
        );
    }
    let upstream_url = gallery_upstream(&state.db, &repo).await?;
    let target_platform = normal_target_platform(query.target_platform.as_deref());
    for segment in [
        publisher.as_str(),
        name.as_str(),
        version.as_str(),
        target_platform.as_ref(),
    ] {
        validate_gallery_request_segment(segment)?;
    }
    validate_target_platform(target_platform.as_ref(), false)?;
    // Send the SAME normalized platform the cache key is built from. Deriving
    // the upstream query from the raw `Option` instead made "no targetPlatform"
    // and "targetPlatform=universal" two different upstream URLs sharing one
    // cache path — and `classify_vscode_gallery_asset` marks that path shape
    // Immutable, so whichever arrived first would define the bytes served to
    // the other forever. `openvsx_asset_url` already always sends the param.
    let upstream_path = format!(
        "publishers/{}/vsextensions/{}/{}/vspackage?targetPlatform={}",
        urlencoding::encode(&publisher),
        urlencoding::encode(&name),
        urlencoding::encode(&version),
        urlencoding::encode(target_platform.as_ref()),
    );
    let key = gallery_asset_serve_key(
        (&publisher, &name, &version, target_platform.as_ref()),
        "vspackage",
        GalleryAssetKind::Package,
    );
    let upstream_asset_url = format!(
        "{}/{}",
        upstream_url.trim_end_matches('/'),
        upstream_path.trim_start_matches('/'),
    );
    let coordinate = GalleryAssetCoordinate {
        repo_key: &repo_key,
        publisher: &publisher,
        name: &name,
        version: &version,
        target_platform: target_platform.as_ref(),
    };
    let source = GalleryAssetSource {
        upstream_url: &upstream_asset_url,
        cache_path: &key.cache_key,
        default_content_type: "application/vsix",
        gallery_url: upstream_url,
        kind: GalleryAssetKind::Package,
        scannable: key.scannable,
    };
    // The `vspackage` route is the extension package itself, so it always
    // counts (#3649).
    proxy_gallery_asset(&state, &repo, &coordinate, &source, Some(&ctx)).await
}

async fn gallery_asset(
    State(state): State<SharedState>,
    Path((repo_key, publisher, name, version, target_platform, asset_type)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;
    let (asset_type, kind) = classify_gallery_asset_type(&asset_type);
    let asset_type: &str = &asset_type;
    if repo.repo_type == RepositoryType::Local {
        gallery_gate(&state.db, &repo).await?;
        // A hosted version advertises only the package.
        if kind != GalleryAssetKind::Package {
            return Err((StatusCode::NOT_FOUND, "Asset not found").into_response());
        }
        return hosted_vsix_redirect(
            &repo_key,
            &publisher,
            &name,
            &version,
            Some(&target_platform),
        );
    }
    let upstream_url = gallery_upstream(&state.db, &repo).await?;
    let target_platform = normal_target_platform(Some(&target_platform));
    for segment in [
        publisher.as_str(),
        name.as_str(),
        version.as_str(),
        target_platform.as_ref(),
        asset_type,
    ] {
        validate_gallery_request_segment(segment)?;
    }
    validate_target_platform(target_platform.as_ref(), false)?;
    let asset_url = openvsx_asset_url(
        upstream_url,
        &publisher,
        &name,
        &version,
        asset_type,
        target_platform.as_ref(),
    )?;
    let key = gallery_asset_serve_key(
        (&publisher, &name, &version, target_platform.as_ref()),
        &format!("asset-{:x}", Sha256::digest(asset_type.as_bytes())),
        kind,
    );
    let coordinate = GalleryAssetCoordinate {
        repo_key: &repo_key,
        publisher: &publisher,
        name: &name,
        version: &version,
        target_platform: target_platform.as_ref(),
    };
    let source = GalleryAssetSource {
        upstream_url: &asset_url,
        cache_path: &key.cache_key,
        default_content_type: "application/octet-stream",
        gallery_url: upstream_url,
        kind,
        scannable: key.scannable,
    };
    // #3649: this route serves BOTH the extension package and the gallery
    // metadata assets VS Code fetches while rendering a listing (manifest,
    // details, icon). Only the package is a download; passing `None` for the
    // rest keeps an icon fetch from inflating the count, the same way nuget's
    // `proxy_v3_flatcontainer` passes `None` on its version-list arm.
    let download_ctx = (kind == GalleryAssetKind::Package).then_some(&ctx);
    proxy_gallery_asset(&state, &repo, &coordinate, &source, download_ctx).await
}

async fn proxy_gallery_asset(
    state: &SharedState,
    repo: &RepoInfo,
    coordinate: &GalleryAssetCoordinate<'_>,
    source: &GalleryAssetSource<'_>,
    ctx: Option<&crate::api::middleware::download_telemetry::DownloadContext>,
) -> Result<Response, Response> {
    // Curation is the operator's allowlist / emergency-deny control and it is
    // enforced by the handler on every other curated proxy download path (npm
    // `serve_tarball`, pypi `serve_file`, cargo `download`, nuget, oci). The
    // shared streaming helper below takes no `db` and therefore cannot apply
    // it, so a gateway that omits this call leaves an enabled curation rule
    // silently inert — the #3235 class. Run it before the age gate so a denied
    // publisher costs no upstream metadata round-trip.
    //
    // The package identity is the same casefolded `publisher.extension` the
    // age gate uses, so one rule written by the operator governs both gates.
    proxy_helpers::enforce_curation(
        &state.db,
        repo,
        &vscode_age_gate_package(coordinate.publisher, coordinate.name),
        Some(coordinate.version),
    )
    .await?;
    // The raw exact-metadata query and shared gate run before ProxyService can
    // inspect its cache, so a direct AK asset URL or a warm cache entry never
    // bypasses a newly enabled policy or manual review decision.
    enforce_gallery_age_gate(
        state,
        repo,
        coordinate.repo_key,
        source.gallery_url,
        coordinate.publisher,
        coordinate.name,
        coordinate.version,
        coordinate.target_platform,
    )
    .await?;
    let proxy = state.proxy_service.as_deref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Proxy service is unavailable",
        )
            .into_response()
    })?;
    // Gallery metadata is never used as a fetch URL. Validate this derived
    // configured-adapter sibling anyway so a malformed remote URL gets a
    // controlled response before the shared SSRF-safe HTTP client is invoked.
    validate_outbound_url(source.upstream_url, "VS Code gallery asset URL").map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("Configured Open VSX gallery URL is disallowed: {error}"),
        )
            .into_response()
    })?;
    // #3254: route the extension PACKAGE through the same buffer -> digest ->
    // shared severity gate npm (`serve_tarball`) and PyPI (`serve_file`) use,
    // INSTEAD of the streaming path below, which serves proxied bytes without
    // ever consulting a scan verdict. `is_proxy_scan_enabled` is per-repository
    // and format-agnostic, so before this an operator who enabled scan-on-proxy
    // for a `vscode` remote saw the toggle accepted and nothing happen — and a
    // VSIX is the highest-consequence artifact this gateway serves, since the
    // extension executes inside the developer's editor with filesystem access.
    //
    // Only the package takes this path. The gallery's other assets (icon,
    // manifest, details/README, changelog) are display metadata the client
    // renders while drawing a listing, never executed, and buffering every one
    // of them under the scan cap would cost a digest and a verdict lookup per
    // extension tile for no security value. They stay on the streaming path.
    //
    // Repositories that have not enabled scan-on-proxy skip this entirely and
    // keep the untouched streaming behavior.
    //
    // #4365 item 4: only the allowlisted display types skip the policy read.
    // On a repository that scans on proxy an asset type that is neither the
    // package nor on the allowlist is refused: by name alone it cannot be told
    // apart from the package an upstream would serve for it.
    let scan = if source.kind == GalleryAssetKind::Display {
        None
    } else {
        proxy_helpers::remote_scan_policy(&state.db, repo.id).await?
    };
    if let Some((action, severity_gate)) = scan {
        if !source.scannable {
            return Err((StatusCode::NOT_FOUND, "Asset not found").into_response());
        }
        return serve_scanned_gallery_package(
            state,
            proxy,
            repo,
            coordinate,
            source,
            action,
            severity_gate,
            ctx,
        )
        .await;
    }

    let response = proxy_helpers::proxy_fetch_streaming_response_with_cache_key(
        proxy,
        repo.id,
        coordinate.repo_key,
        source.upstream_url,
        source.upstream_url,
        source.cache_path,
        source.default_content_type,
        RepositoryFormat::Vscode,
        ctx.is_some_and(|c| c.is_head),
    )
    .await?;
    // #3649: count the proxied serve. The streaming helper answers a warm
    // cache HIT from storage and a cold MISS from upstream through the same
    // call, so recording once it resolves counts both -- the cache hit #3649
    // reported as invisible included -- while a 404/502 still counts nothing.
    // Keyed on `source.cache_path`, the key this fetch commits under, so the
    // count lines up with the catalog row the artifact listing renders. `ctx`
    // is `None` for the gallery metadata assets, which are not downloads.
    if let Some(ctx) = ctx {
        proxy_helpers::record_proxy_download(
            state,
            repo.id,
            coordinate.repo_key,
            source.cache_path,
            ctx,
        )
        .await;
    }
    Ok(response)
}

/// Build a buffered 200 for scanned VSIX bytes. `pending` carries the loud
/// `X-AK-Scan: pending` header of the fail-open serve-before-verdict path, so a
/// byte served unscanned stays observable — same contract as npm's
/// `build_scanned_tarball_response` and PyPI's `build_scanned_file_response`.
///
/// `content_encoding` is the coding the UPSTREAM declared on these exact bytes.
/// It travels with them because this arm forwards the buffered body verbatim
/// and `bytes.len()` — which feeds `Content-Length` — is the CODED length;
/// dropping it is the #3149 class.
fn build_scanned_gallery_response(
    filename: &str,
    bytes: Bytes,
    content_type: Option<String>,
    content_encoding: Option<&str>,
    default_content_type: &str,
    digest: &str,
    pending: bool,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            content_type.unwrap_or_else(|| default_content_type.to_string()),
        )
        .header(
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", filename),
        )
        .header(CONTENT_LENGTH, bytes.len().to_string())
        .header("X-Checksum-Sha256", digest)
        .header("X-AK-Scan", if pending { "pending" } else { "clean" });
    if let Some(encoding) = content_encoding {
        builder = builder.header(axum::http::header::CONTENT_ENCODING, encoding);
    }
    builder
        .body(Body::from(bytes))
        .expect("valid scanned VSIX response")
}

/// Inline scan-and-block for a proxied VSIX (#3254), on the generic gate
/// ([`proxy_helpers::serve_scanned_proxy_file`], #4098).
///
/// Runs ONLY when scan-on-proxy is enabled; the caller keeps the untouched
/// streaming path otherwise. Same flow as npm and PyPI: buffered capped fetch
/// (cache-first) -> content digest -> the shared digest-keyed verdict gate ->
/// serve / 403 blocked / 423 locked per the repo's fail-open/closed action.
///
/// The identity is [`proxy_helpers::ProxyScanIdentity::NotApplicable`]: a
/// VSIX is a zip whose contents the CVE engine catalogs
/// directly, and there is no
/// [`crate::services::scanner_service::ComponentEcosystem`] to pin a
/// `publisher.extension@version` coordinate to, so this format supplies no
/// component to grade. That is the pre-#3003 posture the gate already
/// documents for formats without a coordinate.
#[allow(clippy::too_many_arguments)]
async fn serve_scanned_gallery_package(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    repo: &RepoInfo,
    coordinate: &GalleryAssetCoordinate<'_>,
    source: &GalleryAssetSource<'_>,
    action: crate::services::proxy_scan_service::ProxyScanAction,
    severity_gate: crate::services::proxy_scan_service::ProxySeverityGate,
    ctx: Option<&crate::api::middleware::download_telemetry::DownloadContext>,
) -> Result<Response, Response> {
    let filename = build_vsix_filename(coordinate.publisher, coordinate.name, coordinate.version);
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id: repo.id,
        repo_key: coordinate.repo_key,
        fetch_base: source.upstream_url,
        format: RepositoryFormat::Vscode,
        source_path: source.upstream_url,
        cache_path: source.cache_path,
        filename: &filename,
        action,
        severity_gate,
        ctx,
    };
    let package = VscodeScannedPackage {
        proxy,
        default_content_type: source.default_content_type,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &package).await
}

/// The VS Code half of the generic proxy scan gate. The wrapper records the
/// download on both serve arms, including
/// [`proxy_helpers::ScannedProxyFile::serve_unscanned_stream`].
struct VscodeScannedPackage<'a> {
    proxy: &'a crate::services::proxy_service::ProxyService,
    default_content_type: &'a str,
}

#[async_trait::async_trait]
impl proxy_helpers::ScannedProxyFile for VscodeScannedPackage<'_> {
    const LABEL: &'static str = "vsix";

    /// The filename already encodes the full `publisher.extension-version.vsix`
    /// coordinate, which is what the proxy-scan listing renders; the version
    /// stays `None` for the same reason npm's synthetic artifact leaves it
    /// unset.
    fn synthetic_content_type(_filename: &str) -> String {
        "application/vsix".to_string()
    }

    /// No coordinate to pin: a VSIX is a zip the CVE engine catalogs directly,
    /// and no `ComponentEcosystem` names a `publisher.extension@version`.
    fn identity(
        &self,
        _req: &proxy_helpers::ScannedProxyRequest<'_>,
        _bytes: &Bytes,
        _digest: &str,
    ) -> proxy_helpers::ProxyScanIdentity {
        proxy_helpers::ProxyScanIdentity::NotApplicable
    }

    async fn serve_unscanned_stream(
        &self,
        _state: &SharedState,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
    ) -> Result<Response, Response> {
        // UNRECORDED-PROXY-SERVE: counted by the caller,
        // `proxy_helpers::serve_scanned_proxy_file`, which records this
        // fail-open fallback after it resolves (#4098). Needed because the
        // #3446 gate attributes this call to the impl method around it.
        proxy_helpers::proxy_fetch_streaming_response_with_cache_key(
            self.proxy,
            req.repo_id,
            req.repo_key,
            req.fetch_base,
            req.source_path,
            req.cache_path,
            self.default_content_type,
            RepositoryFormat::Vscode,
            req.is_head(),
        )
        .await
    }

    fn scanned_response(
        &self,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
        body: proxy_helpers::ScannedProxyBody,
        pending: bool,
    ) -> Response {
        build_scanned_gallery_response(
            req.filename,
            body.bytes,
            body.content_type,
            body.content_encoding.as_deref(),
            self.default_content_type,
            &body.digest,
            pending,
        )
    }
}

/// Build Open VSX's gallery-adapter asset endpoint from the configured gallery
/// root. Open VSX exposes assets next to `/vscode/gallery`, under
/// `/vscode/asset`; deriving it avoids trusting a gallery response's absolute
/// URL while retaining the adapter's target-platform semantics.
#[allow(clippy::result_large_err)]
fn openvsx_asset_url(
    gallery_url: &str,
    publisher: &str,
    name: &str,
    version: &str,
    asset_type: &str,
    target_platform: &str,
) -> Result<String, Response> {
    let asset_root = gallery_url
        .trim_end_matches('/')
        .strip_suffix("/gallery")
        .ok_or_else(|| {
            (
                StatusCode::BAD_GATEWAY,
                "Open VSX upstream URL must end in /vscode/gallery",
            )
                .into_response()
        })?;
    Ok(format!(
        "{asset_root}/asset/{}/{}/{}/{}?targetPlatform={}",
        urlencoding::encode(publisher),
        urlencoding::encode(name),
        urlencoding::encode(version),
        urlencoding::encode(asset_type),
        urlencoding::encode(target_platform),
    ))
}

async fn gallery_item(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;
    gallery_gate(&state.db, &repo).await?;
    // Deliberately relative: a redirect built from forwarding headers would be
    // header-controlled. This reaches the same page and cannot leave origin.
    Ok(
        Redirect::temporary(&format!("/repositories/{}", urlencoding::encode(&repo_key)))
            .into_response(),
    )
}

// ---------------------------------------------------------------------------
// Hosted gallery: the same protocol, answered from local artifacts (#3956)
// ---------------------------------------------------------------------------

/// Versions listed per extension, newest first. Paging happens over extension
/// names in SQL, so this bounds the rows one page reads (page size times this)
/// without hiding any extension; an older version past it still installs by
/// its exact coordinates.
const HOSTED_GALLERY_VERSIONS_PER_EXTENSION: i64 = 100;
/// `pageSize` when the client does not say. VS Code sends 50.
const HOSTED_GALLERY_PAGE_SIZE: usize = 50;
const GALLERY_SEARCH_TEXT_FILTER: u64 = 10;

/// Which extensions a client asked for. Identity and search text are casefolded,
/// as the gallery compares them.
#[derive(Debug, Default, PartialEq, Eq)]
struct HostedGalleryQuery {
    identities: Vec<String>,
    search: Option<String>,
    page_number: usize,
    page_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostedVersion {
    version: String,
    /// Normalized, so `universal` covers an absent and an explicit value alike.
    target_platform: String,
    engine: Option<String>,
    prerelease: bool,
    last_updated: DateTime<Utc>,
}

/// One extension, newest version first.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostedExtension {
    publisher: String,
    name: String,
    display_name: Option<String>,
    description: Option<String>,
    categories: Vec<String>,
    versions: Vec<HostedVersion>,
}

/// An `artifacts` row joined to its `artifact_metadata`.
type HostedGalleryRow = (
    String,
    Option<String>,
    DateTime<Utc>,
    Option<serde_json::Value>,
);

fn hosted_gallery_query(request: Option<&GalleryQueryRequest>) -> HostedGalleryQuery {
    let mut query = HostedGalleryQuery {
        page_number: 1,
        page_size: HOSTED_GALLERY_PAGE_SIZE,
        ..HostedGalleryQuery::default()
    };
    let Some(request) = request else {
        return query;
    };
    for filter in &request.filters {
        if let Some(page_size) = filter.page_size {
            query.page_size = (page_size as usize).clamp(1, HOSTED_GALLERY_PAGE_SIZE);
        }
        if let Some(page_number) = filter.page_number {
            query.page_number = (page_number as usize).max(1);
        }
        for criterion in &filter.criteria {
            let Some(value) = criterion.value.as_deref().map(str::trim) else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            match criterion.filter_type {
                GALLERY_EXTENSION_ID_FILTER | GALLERY_EXTENSION_NAME_FILTER => {
                    query.identities.push(value.to_lowercase())
                }
                GALLERY_SEARCH_TEXT_FILTER => query.search = Some(value.to_lowercase()),
                _ => {}
            }
        }
    }
    query
}

/// Group artifact rows into extensions. `artifacts.name` is the
/// `publisher.name` extension id and the metadata row repeats both halves; a row
/// carrying neither is skipped, since no client could address it.
fn hosted_extensions(rows: Vec<HostedGalleryRow>) -> Vec<HostedExtension> {
    let mut extensions: Vec<HostedExtension> = Vec::new();
    for (id, version, created_at, metadata) in rows {
        let field = |key: &str| {
            metadata
                .as_ref()
                .and_then(|row| row.get(key))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        let (publisher, name) = match (field("publisher"), field("extension_name")) {
            (Some(publisher), Some(name)) => (publisher, name),
            _ => match id.split_once('.') {
                Some((publisher, name)) if !publisher.is_empty() && !name.is_empty() => {
                    (publisher.to_string(), name.to_string())
                }
                _ => continue,
            },
        };
        let Some(version) = version.filter(|version| !version.is_empty()) else {
            continue;
        };
        let hosted_version = HostedVersion {
            version,
            target_platform: normal_target_platform(field("target_platform").as_deref())
                .into_owned(),
            engine: field("engine"),
            prerelease: metadata
                .as_ref()
                .and_then(|row| row.get("prerelease"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            last_updated: created_at,
        };
        match extensions.iter_mut().find(|extension| {
            extension.publisher.eq_ignore_ascii_case(&publisher)
                && extension.name.eq_ignore_ascii_case(&name)
        }) {
            Some(extension) => extension.versions.push(hosted_version),
            None => extensions.push(HostedExtension {
                publisher,
                name,
                display_name: field("display_name"),
                description: field("description"),
                categories: metadata
                    .as_ref()
                    .and_then(|row| row.get("categories"))
                    .and_then(serde_json::Value::as_array)
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                versions: vec![hosted_version],
            }),
        }
    }
    for extension in &mut extensions {
        extension
            .versions
            .sort_by_key(|version| std::cmp::Reverse(version.last_updated));
    }
    extensions
}

/// Keep an omitted target distinct from an explicit universal request.
#[allow(clippy::result_large_err)]
fn hosted_target_platform(raw: Option<&str>) -> Result<Option<Cow<'_, str>>, Response> {
    let Some(value) = raw else { return Ok(None) };
    let platform = normal_target_platform(Some(value));
    validate_gallery_request_segment(&platform)?;
    validate_target_platform(&platform, false)?;
    Ok(Some(platform))
}

/// The existing hosted download route, not a new gallery asset route: those
/// bytes are already served there, quarantine-checked and download-counted.
fn hosted_vsix_path(
    repo_key: &str,
    publisher: &str,
    name: &str,
    version: &str,
    target: Option<&str>,
) -> String {
    let mut path = format!(
        "/vscode/{}/extensions/{}/{}/{}/download",
        urlencoding::encode(repo_key),
        urlencoding::encode(publisher),
        urlencoding::encode(name),
        urlencoding::encode(version),
    );
    if let Some(platform) = target {
        path.push_str("?targetPlatform=");
        path.push_str(&urlencoding::encode(platform));
    }
    path
}

fn hosted_vsix_url(
    base_url: &RequestBaseUrl,
    repo_key: &str,
    publisher: &str,
    name: &str,
    version: &HostedVersion,
) -> String {
    format!(
        "{}{}",
        base_url.as_str().trim_end_matches('/'),
        hosted_vsix_path(
            repo_key,
            publisher,
            name,
            &version.version,
            (version.target_platform != DEFAULT_TARGET_PLATFORM)
                .then_some(version.target_platform.as_str())
        )
    )
}

/// Relative on purpose: a redirect built from forwarding headers would be
/// header-controlled.
#[allow(clippy::result_large_err)]
fn hosted_vsix_redirect(
    repo_key: &str,
    publisher: &str,
    name: &str,
    version: &str,
    target: Option<&str>,
) -> Result<Response, Response> {
    for segment in [repo_key, publisher, name, version] {
        validate_gallery_request_segment(segment)?;
    }
    let platform = hosted_target_platform(target)?;
    let path = hosted_vsix_path(repo_key, publisher, name, version, platform.as_deref());
    Ok(Redirect::temporary(&path).into_response())
}

fn hosted_version_json(
    version: &HostedVersion,
    extension: &HostedExtension,
    base_url: &RequestBaseUrl,
    repo_key: &str,
    flags: u32,
) -> serde_json::Value {
    // Keep metadata for unknown stored targets, but never advertise a
    // download through either the file list or the asset base URIs.
    let flags = if is_known_target_platform(&version.target_platform) {
        flags
    } else {
        flags & !(GALLERY_INCLUDE_FILES_FLAG | GALLERY_INCLUDE_ASSET_URI_FLAG)
    };
    let mut entry = serde_json::json!({
        "version": version.version,
        "lastUpdated": version.last_updated.to_rfc3339(),
    });
    // Upstream omits `targetPlatform` on a platform-independent build.
    if version.target_platform != DEFAULT_TARGET_PLATFORM {
        entry["targetPlatform"] = serde_json::json!(version.target_platform);
    }
    if flags & GALLERY_INCLUDE_ASSET_URI_FLAG != 0 {
        let asset_base = gallery_asset_base_url(
            base_url,
            repo_key,
            &extension.publisher,
            &extension.name,
            &version.version,
            &version.target_platform,
        );
        entry["assetUri"] = serde_json::json!(asset_base);
        entry["fallbackAssetUri"] = serde_json::json!(asset_base);
    }
    if flags & GALLERY_VERSION_PROPERTIES_FLAG != 0 {
        let mut properties = Vec::new();
        if let Some(engine) = version.engine.as_deref() {
            properties.push(serde_json::json!({
                "key": GALLERY_ENGINE_PROPERTY,
                "value": engine,
            }));
        }
        if version.prerelease {
            properties.push(serde_json::json!({
                "key": GALLERY_PRERELEASE_PROPERTY,
                "value": "true",
            }));
        }
        entry["properties"] = serde_json::Value::Array(properties);
    }
    // VS Code resolves an asset from `versions[].files` first, so a version
    // without this entry is not installable.
    if flags & GALLERY_INCLUDE_FILES_FLAG != 0 {
        entry["files"] = serde_json::json!([{
            "assetType": GALLERY_VSIX_ASSET_TYPE,
            "source": hosted_vsix_url(
                base_url,
                repo_key,
                &extension.publisher,
                &extension.name,
                version,
            ),
        }]);
    }
    entry
}

fn hosted_extension_json(
    extension: &HostedExtension,
    base_url: &RequestBaseUrl,
    repo_key: &str,
    flags: u32,
) -> serde_json::Value {
    // Like the Remote latest walk-back, keep the first listed build of each
    // normalized platform. Hosted versions are already ordered newest first.
    // With neither version flag, retain the single-entry summary.
    let latest_only = flags & GALLERY_LATEST_VERSION_ONLY_FLAG != 0;
    let include_versions = flags & GALLERY_INCLUDE_VERSIONS_FLAG != 0;
    let mut platforms = std::collections::HashSet::new();
    let versions = extension
        .versions
        .iter()
        .take(if latest_only || include_versions {
            extension.versions.len()
        } else {
            1
        })
        .filter(|version| !latest_only || platforms.insert(version.target_platform.as_str()))
        .map(|version| hosted_version_json(version, extension, base_url, repo_key, flags))
        .collect::<Vec<_>>();
    let last_updated = extension
        .versions
        .first()
        .map(|version| version.last_updated.to_rfc3339());
    let mut json = serde_json::json!({
        "publisher": {
            "publisherName": extension.publisher,
            "displayName": extension.publisher,
        },
        "extensionName": extension.name,
        "displayName": extension.display_name.as_deref().unwrap_or(&extension.name),
        "shortDescription": extension.description.as_deref().unwrap_or_default(),
        // VS Code and VSCodium read `flags` as a string to tell preview
        // extensions apart, a missing one fails the whole search (#6514)
        "flags": "public",
        "versions": versions,
        "statistics": [],
        "tags": [],
    });
    if let Some(last_updated) = last_updated {
        json["lastUpdated"] = serde_json::json!(last_updated);
        json["publishedDate"] = serde_json::json!(last_updated);
        json["releaseDate"] = serde_json::json!(last_updated);
    }
    if flags & GALLERY_INCLUDE_CATEGORIES_FLAG != 0 {
        json["categories"] = serde_json::json!(extension.categories);
    }
    json
}

/// `TotalCount` counts every match, not the page, so a paging client keeps
/// asking; an unmatched query is an empty page rather than a 404.
fn hosted_gallery_page(
    page: &[HostedExtension],
    total: i64,
    base_url: &RequestBaseUrl,
    repo_key: &str,
    flags: u32,
) -> serde_json::Value {
    let page = page
        .iter()
        .map(|extension| hosted_extension_json(extension, base_url, repo_key, flags))
        .collect::<Vec<_>>();
    let mut envelope = gallery_results_envelope(page, None);
    envelope["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"] =
        serde_json::json!(total);
    envelope
}

/// The artifact rows a hosted gallery lists: live, versioned, and not refused
/// by the download gate. The quarantine clause is
/// `quarantine_service::check_download_allowed` in SQL, the predicate conda's
/// repodata filters on (#4059): a quarantined version whose hold has not
/// expired, or a rejected one, is not advertised, since installing it would
/// fail; an expired hold, which the gate serves again, stays listed. Like the
/// gate it fails closed: a status this build does not recognise is not listed. It has
/// to be SQL, not a filter on fetched rows, so paging and `TotalCount` see it.
/// A macro so both queries stay `&'static str` literals.
macro_rules! hosted_gallery_listed {
    () => {
        "a.repository_id = $1
              AND a.is_deleted = false
              AND COALESCE(a.version, '') <> ''
              AND (a.quarantine_status IS NULL
                   OR a.quarantine_status IN ('released', 'clean', 'unscanned', 'flagged')
                   OR (a.quarantine_status = 'quarantined'
                       AND a.quarantine_until IS NOT NULL
                       AND a.quarantine_until <= NOW()))"
    };
}

/// The OFFSET of the page `query` names. A page number past `i64::MAX` is the
/// largest page, so it lists nothing.
fn hosted_gallery_offset(query: &HostedGalleryQuery) -> i64 {
    let (_, _, offset) = ak_gates::bounds::page_offset_i64(
        i64::try_from(query.page_number).unwrap_or(i64::MAX),
        query.page_size as i64,
        1,
        HOSTED_GALLERY_PAGE_SIZE as i64,
    );
    offset
}

/// One page of extensions and the count of every match. Search and paging run
/// over distinct extension ids in SQL, so no repository is too large to list
/// in full; only the named page's versions are then read. The search text is
/// matched against each extension's newest listed version, as a client sees it.
async fn hosted_gallery_search(
    db: &PgPool,
    repo: &RepoInfo,
    query: &HostedGalleryQuery,
    flags: u32,
) -> Result<(Vec<HostedExtension>, i64), Response> {
    let offset = hosted_gallery_offset(query);
    let (total, page) = sqlx::query_as::<_, (i64, Vec<String>)>(concat!(
        r#"
        WITH newest AS (
            SELECT DISTINCT ON (LOWER(a.name)) LOWER(a.name) AS extension_id, am.metadata
            FROM artifacts a
            LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
            WHERE "#,
        hosted_gallery_listed!(),
        r#"
              AND ($2::text[] IS NULL OR LOWER(a.name) = ANY($2))
            ORDER BY LOWER(a.name), a.created_at DESC
        ),
        matched AS (
            SELECT extension_id FROM newest
            WHERE $3::text IS NULL
               OR strpos(extension_id, $3) > 0
               OR strpos(LOWER(COALESCE(metadata->>'display_name', '')), $3) > 0
               OR strpos(LOWER(COALESCE(metadata->>'description', '')), $3) > 0
        )
        SELECT
            (SELECT COUNT(*) FROM matched),
            ARRAY(SELECT extension_id FROM matched ORDER BY extension_id LIMIT $4 OFFSET $5)
        "#
    ))
    .bind(repo.id)
    .bind((!query.identities.is_empty()).then(|| query.identities.clone()))
    .bind(query.search.as_deref())
    .bind(query.page_size as i64)
    .bind(offset)
    .fetch_one(db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    Ok((
        hosted_gallery_extensions(db, repo, &page, flags).await?,
        total,
    ))
}

/// The listed versions of the named extensions (casefolded ids), at most
/// [`HOSTED_GALLERY_VERSIONS_PER_EXTENSION`] each.
async fn hosted_gallery_extensions(
    db: &PgPool,
    repo: &RepoInfo,
    extension_ids: &[String],
    flags: u32,
) -> Result<Vec<HostedExtension>, Response> {
    if extension_ids.is_empty() {
        return Ok(Vec::new());
    }
    // For latest-only, select one visible build per platform before the
    // per-extension cap. For history, rank the whole extension together.
    let rows = sqlx::query_as::<_, HostedGalleryRow>(concat!(
        r#"
        WITH builds AS (
            SELECT a.id, a.name, a.version, a.created_at, am.metadata,
                   ROW_NUMBER() OVER (
                       PARTITION BY LOWER(a.name), CASE WHEN $4 THEN
                           COALESCE(NULLIF(LOWER(BTRIM(am.metadata->>'target_platform',
                                                      $5) COLLATE "C"), ''), 'universal')
                       END
                       ORDER BY a.created_at DESC, a.id
                   ) AS build_rank
            FROM artifacts a
            LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
            WHERE "#,
        hosted_gallery_listed!(),
        r#"
              AND LOWER(a.name) = ANY($2)
        )
        SELECT name, version, created_at, metadata
        FROM (
            SELECT builds.*, ROW_NUMBER() OVER (
                PARTITION BY LOWER(name) ORDER BY created_at DESC, id
            ) AS newest_rank
            FROM builds
            WHERE build_rank <= CASE WHEN $4 THEN 1 ELSE $3::bigint END
        ) ranked
        WHERE newest_rank <= $3
        ORDER BY LOWER(name), created_at DESC, id
        "#
    ))
    .bind(repo.id)
    .bind(extension_ids)
    .bind(HOSTED_GALLERY_VERSIONS_PER_EXTENSION)
    .bind(flags & GALLERY_LATEST_VERSION_ONLY_FLAG != 0)
    .bind(PLATFORM_WHITESPACE)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    Ok(hosted_extensions(rows))
}

/// The extensions (casefolded ids) of a hosted repository that no gallery page
/// lists because the download gate refuses every version of them.
async fn hosted_gallery_withheld(db: &PgPool, repo: &RepoInfo) -> Result<Vec<String>, Response> {
    sqlx::query_scalar(concat!(
        r#"
        SELECT LOWER(a.name)
        FROM artifacts a
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND COALESCE(a.version, '') <> ''
        GROUP BY LOWER(a.name)
        HAVING NOT COALESCE(BOOL_OR("#,
        hosted_gallery_listed!(),
        r#"), false)
        "#
    ))
    .bind(repo.id)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)
}

async fn serve_hosted_gallery_query(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Response, Response> {
    let request = serde_json::from_slice::<GalleryQueryRequest>(body).ok();
    let flags = request
        .as_ref()
        .map(|request| request.flags)
        .or_else(|| gallery_query_flags(body))
        .unwrap_or(0);
    let query = hosted_gallery_query(request.as_ref());
    let (page, total) = hosted_gallery_search(&state.db, repo, &query, flags).await?;
    let base_url = gallery_response_base_url(headers);
    Ok(json_response(&hosted_gallery_page(
        &page, total, &base_url, repo_key, flags,
    )))
}

/// `ExtensionLatestVersionUriTemplate` is consumed as a single raw extension,
/// not as a `results` envelope.
async fn serve_hosted_gallery_latest(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    headers: &HeaderMap,
    publisher: &str,
    name: &str,
) -> Result<Response, Response> {
    let identity = format!("{publisher}.{name}").to_lowercase();
    let extensions = hosted_gallery_extensions(
        &state.db,
        repo,
        std::slice::from_ref(&identity),
        GALLERY_LATEST_VERSION_QUERY_FLAGS,
    )
    .await?;
    let extension = extensions.first().ok_or_else(gallery_extension_not_found)?;
    let base_url = gallery_response_base_url(headers);
    Ok(json_response(&hosted_extension_json(
        extension,
        &base_url,
        repo_key,
        GALLERY_LATEST_VERSION_QUERY_FLAGS,
    )))
}

// ---------------------------------------------------------------------------
// Virtual gallery: one serviceUrl over hosted and remote members (#3962)
// ---------------------------------------------------------------------------

/// Members one query reads. Each remote member is an upstream round-trip.
const VIRTUAL_GALLERY_MEMBER_CAP: usize = 8;

/// One member's contribution.
struct VirtualGalleryPage {
    extensions: Vec<serde_json::Value>,
    total: u64,
    /// Casefolded ids the member has, but only in versions the download gate
    /// refuses ([`hosted_gallery_withheld`]).
    withheld: Vec<String>,
}

/// Keep the first member, by priority, that knows an extension. An entry with
/// no readable identity is dropped rather than left to shadow a usable one. A
/// member also knows an extension it withholds: another member's extension of
/// that name must not take its place.
fn merge_virtual_gallery_extensions(
    pages: Vec<VirtualGalleryPage>,
) -> (Vec<serde_json::Value>, u64) {
    let mut seen = std::collections::HashSet::new();
    let mut merged = Vec::new();
    let mut total = 0u64;
    for page in pages {
        total = total.saturating_add(page.total);
        seen.extend(page.withheld);
        for extension in page.extensions {
            let Some((_, _, package)) = gallery_extension_identity(&extension) else {
                continue;
            };
            if seen.insert(package) {
                merged.push(extension);
            }
        }
    }
    (merged, total)
}

fn gallery_result_total(response: &serde_json::Value) -> Option<u64> {
    response
        .pointer("/results/0/resultMetadata/0/metadataItems/0/count")
        .and_then(serde_json::Value::as_u64)
}

/// Admission for one virtual aggregation, held from before the first member is
/// read until the merged page is serialized. The members' pages accumulate
/// after each one's byte reservation is released, so the accumulation needs a
/// counting bound of its own: the composed Remote path's
/// [`gallery_composition_admission`], for the same reason. It is taken before
/// any byte reservation and never after one, and a member's own composition
/// runs through [`compose_gallery_query`], which does not take it again.
async fn virtual_gallery_admission() -> tokio::sync::SemaphorePermit<'static> {
    gallery_composition_admission()
        .acquire()
        .await
        .expect("gallery composition admission semaphore is never closed")
}

/// One Remote member's page, answered as a direct query to that member would
/// be: an update check or an over-ceiling search is composed rather than
/// passed through ([`plan_remote_gallery_query`]), the member's age gate
/// filters it, and its asset references point at the member's routes. The
/// caller holds [`virtual_gallery_admission`].
#[allow(clippy::too_many_arguments)]
async fn remote_member_gallery_page(
    state: &SharedState,
    member_repo: &RepoInfo,
    member_key: &str,
    base_url: &RequestBaseUrl,
    body: &Bytes,
    request: Option<&GalleryQueryRequest>,
    flags: u32,
) -> Result<serde_json::Value, Response> {
    let upstream_url = gallery_upstream_url(member_repo)?;
    let mut response = match plan_remote_gallery_query(
        state,
        member_repo,
        member_key,
        upstream_url,
        body,
        request,
        flags,
    )
    .await?
    {
        RemoteGalleryAnswer::Passthrough(response) => response.value,
        RemoteGalleryAnswer::Compose {
            composition,
            result_metadata,
        } => {
            compose_gallery_query(
                state,
                member_repo,
                member_key,
                upstream_url,
                base_url,
                &composition,
                flags,
                result_metadata,
            )
            .await?
        }
    };
    filter_gallery_response_age_gate(state, member_repo, &mut response).await?;
    rewrite_gallery_asset_urls(&mut response, base_url, member_key)?;
    Ok(response)
}

/// Answer `extensionquery` from every member the caller may read.
///
/// Entries are rewritten onto each member's own routes, so packages and assets
/// resolve through the per-member route that already serves them and the virtual
/// repository needs no byte route. `authorize_virtual_members` applies the same
/// read predicate a direct read would (#1804), so aggregation cannot widen a
/// member's visibility — for an anonymous caller, public members only.
async fn virtual_gallery_page(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
    base_url: &RequestBaseUrl,
    body: &Bytes,
) -> Result<serde_json::Value, Response> {
    let members = proxy_helpers::fetch_virtual_members(&state.db, repo.id).await?;
    // Fallible (#4308): this AGGREGATES the filtered set into one page, so the
    // flattened empty set would render as "this gallery has no extensions"
    // whenever the visibility query fails. A failed query is a server error.
    let members =
        proxy_helpers::try_authorize_virtual_members(&state.db, auth, repo.id, members).await?;
    let request = serde_json::from_slice::<GalleryQueryRequest>(body).ok();
    let flags = request
        .as_ref()
        .map(|request| request.flags)
        .or_else(|| gallery_query_flags(body))
        .unwrap_or(0);
    let query = hosted_gallery_query(request.as_ref());

    let mut pages = Vec::new();
    for member in members
        .iter()
        .filter(|member| member.format == RepositoryFormat::Vscode)
        .take(VIRTUAL_GALLERY_MEMBER_CAP)
    {
        let member_repo = proxy_helpers::repo_info_from_member(member);
        if member.repo_type == RepositoryType::Local {
            // Paged by the client's own `pageNumber`/`pageSize`, as a Remote
            // member is upstream, so page 2 does not repeat page 1's hits.
            let (page, total) =
                hosted_gallery_search(&state.db, &member_repo, &query, flags).await?;
            pages.push(VirtualGalleryPage {
                withheld: hosted_gallery_withheld(&state.db, &member_repo).await?,
                total: u64::try_from(total).unwrap_or(0),
                extensions: page
                    .iter()
                    .map(|extension| hosted_extension_json(extension, base_url, &member.key, flags))
                    .collect(),
            });
            continue;
        }
        if member.repo_type != RepositoryType::Remote {
            continue;
        }
        // One failing member must not take the aggregate down: an upstream
        // error, a budget wait, a malformed or over-ceiling page, or an age
        // gate that cannot be evaluated drops that member's entries — still
        // fail-closed for it — and the rest of the page is served. The
        // protocol has no partial-result marker, so the skip is logged.
        let mut response = match remote_member_gallery_page(
            state,
            &member_repo,
            &member.key,
            base_url,
            body,
            request.as_ref(),
            flags,
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                warn!(
                    "VS Code virtual gallery {}: member {} answered {}, skipping it",
                    repo.key,
                    member.key,
                    error.status()
                );
                continue;
            }
        };
        let total = gallery_result_total(&response);
        let extensions = response
            .pointer_mut("/results/0/extensions")
            .and_then(serde_json::Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default();
        pages.push(VirtualGalleryPage {
            withheld: Vec::new(),
            total: total.unwrap_or(extensions.len() as u64),
            extensions,
        });
    }

    // Members are already paged by the client's own `pageNumber`/`pageSize`, so
    // re-slicing here would drop entries the next page never returns.
    // `TotalCount` is a sum, so an upper bound when members overlap.
    let (extensions, total) = merge_virtual_gallery_extensions(pages);
    let mut envelope = gallery_results_envelope(extensions, None);
    envelope["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"] =
        serde_json::json!(total);
    Ok(envelope)
}

/// `.../latest`: the aggregation asked for one identity.
async fn serve_virtual_gallery_latest(
    state: &SharedState,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
    base_url: &RequestBaseUrl,
    publisher: &str,
    name: &str,
) -> Result<Response, Response> {
    let identity = GalleryCriterion {
        filter_type: GALLERY_EXTENSION_NAME_FILTER,
        value: format!("{publisher}.{name}"),
    };
    let body = gallery_query_body(&gallery_single_id_query(
        &identity,
        &[],
        GALLERY_LATEST_VERSION_QUERY_FLAGS,
    ));
    let page = virtual_gallery_page(state, repo, auth, base_url, &body).await?;
    page.pointer("/results/0/extensions/0")
        .cloned()
        .map(|extension| json_response(&extension))
        .ok_or_else(gallery_extension_not_found)
}

// ---------------------------------------------------------------------------
// GET /vscode/{repo_key}/api/extensionquery — Query extensions
// ---------------------------------------------------------------------------

async fn query_extensions(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;

    let artifacts: Vec<(String, String, Option<serde_json::Value>)> = sqlx::query_as(concat!(
        r#"
        SELECT DISTINCT ON (LOWER(a.name)) a.name, a.version, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE "#,
        hosted_gallery_listed!(),
        r#"
        ORDER BY LOWER(a.name), a.created_at DESC
        "#
    ))
    .bind(repo.id)
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let extensions: Vec<serde_json::Value> = artifacts
        .iter()
        .map(|(name, version, metadata)| {
            let publisher = metadata
                .as_ref()
                .and_then(|m| m.get("publisher"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let ext_name = metadata
                .as_ref()
                .and_then(|m| m.get("extension_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(name);

            let mut build = serde_json::json!({ "version": version });
            if let Some(url) = build_vscode_download_url(
                &repo_key,
                publisher,
                ext_name,
                version,
                metadata
                    .as_ref()
                    .filter(|_| repo.repo_type == RepositoryType::Local),
            ) {
                build["assetUri"] = url.into();
            }
            serde_json::json!({
                "publisher": { "publisherName": publisher },
                "extensionName": ext_name,
                "versions": [build],
            })
        })
        .collect();

    let result = serde_json::json!({
        "results": [{
            "extensions": extensions,
            "resultMetadata": [{
                "metadataType": "ResultCount",
                "metadataItems": [{ "name": "TotalCount", "count": extensions.len() }],
            }],
        }],
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&result).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /vscode/{repo_key}/extensions/{publisher}/{name}/{version}/download
// ---------------------------------------------------------------------------

/// Refuse the legacy `/extensions/.../download` proxy pull-through while the
/// repository's publish-age gate is enabled.
///
/// `AgeGateService::gating_requested` is `repo_type == Remote && age_gate_enabled`;
/// this mirrors it off [`RepoInfo`], which already carries both columns, so no
/// extra query is needed. The response is the shared `age_gate_unavailable`
/// fail-closed shape — "the gate is enabled but could not be evaluated" is
/// exactly the situation, and clients already understand that status here.
#[allow(clippy::result_large_err)]
fn reject_ungateable_legacy_pull_through(repo: &RepoInfo) -> Result<(), Response> {
    if repo.repo_type == RepositoryType::Remote && repo.age_gate_enabled {
        return Err(proxy_helpers::age_gate_unavailable_response(
            &repo.key,
            "VS Code legacy extension download (use the /gallery/... routes)",
        ));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn legacy_download_upstream_path(
    publisher: &str,
    name: &str,
    version: &str,
) -> Result<String, Response> {
    for segment in [publisher, name, version] {
        validate_gallery_request_segment(segment)?;
    }
    // #4365 item 1: also the legacy route's proxy-cache key, so it goes
    // through the shared helper (the route serves only the package).
    Ok(
        crate::services::proxy_service::route_package_serve_key(&format!(
            "extensions/{}/{}/{}/download",
            urlencoding::encode(publisher),
            urlencoding::encode(name),
            urlencoding::encode(version),
        ))
        .cache_key,
    )
}

/// The coordinate of one legacy `/extensions/.../download` VSIX request.
struct LegacyVsixRequest<'a> {
    /// Upstream path, also the proxy-cache key the streaming route uses.
    upstream_path: &'a str,
    filename: &'a str,
    ctx: &'a crate::api::middleware::download_telemetry::DownloadContext,
}

/// The legacy route's scanned Remote serve (#4099): the gallery's
/// [`VscodeScannedPackage`] over the legacy upstream path, cached under the
/// same key the streaming route commits to.
async fn serve_scanned_legacy_vsix(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    legacy: &LegacyVsixRequest<'_>,
    (action, severity_gate): (
        crate::services::proxy_scan_service::ProxyScanAction,
        crate::services::proxy_scan_service::ProxySeverityGate,
    ),
) -> Result<Response, Response> {
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: RepositoryFormat::Vscode,
        source_path: legacy.upstream_path,
        cache_path: legacy.upstream_path,
        filename: legacy.filename,
        action,
        severity_gate,
        ctx: Some(legacy.ctx),
    };
    let package = VscodeScannedPackage {
        proxy,
        default_content_type: "application/octet-stream",
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &package).await
}

/// The legacy route's Virtual serve (GHSA-3v2m-86mv-qqpx).
///
/// The route cannot evaluate a publish-age gate, so a Remote member whose gate
/// is on is left out of the walk, scanned or not, as
/// [`reject_ungateable_legacy_pull_through`] refuses it when it is named
/// directly. The other members serve as before. When none of them has the
/// extension, the answer is the gated member's own refusal rather than a 404.
async fn serve_legacy_virtual_vsix(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    virtual_id: uuid::Uuid,
    legacy: &LegacyVsixRequest<'_>,
    extension_id: &str,
    version: &str,
) -> Result<Response, Response> {
    let mut gate_refusal = None;
    let mut members = Vec::new();
    for member in proxy_helpers::authorized_virtual_members(&state.db, auth, virtual_id).await? {
        match reject_ungateable_legacy_pull_through(&proxy_helpers::repo_info_from_member(&member))
        {
            Ok(()) => members.push(member),
            Err(refusal) => {
                gate_refusal.get_or_insert(refusal);
            }
        }
    }
    // GHSA-hm87-38mh-69vr: `download_vsix` read the Virtual's own curation
    // only; each Remote member's rules decide whether it serves.
    let members = proxy_helpers::curation_allowed_members(
        &state.db,
        members,
        // The spelling `vscode_age_gate_package` gives the URL's own gate.
        &extension_id.to_ascii_lowercase(),
        Some(version),
    )
    .await
    .map_err(|block| block.into_rest_response())?;
    let served = match serve_scanned_legacy_virtual_vsix(
        state,
        members.clone(),
        virtual_id,
        legacy,
        extension_id,
        version,
    )
    .await
    {
        Some(scanned) => scanned,
        None => {
            let fallback = proxy_helpers::virtual_member_fallback(&state.db, virtual_id).await;
            proxy_helpers::resolve_virtual_download_from_members(
                members,
                fallback,
                state.proxy_service.as_deref(),
                legacy.upstream_path,
                Some(legacy.ctx),
                |member_id, location| async move {
                    proxy_helpers::local_fetch_by_name_version(
                        &state.db,
                        state,
                        member_id,
                        &location,
                        extension_id,
                        version,
                    )
                    .await
                },
            )
            .await
            .and_then(|result| {
                proxy_helpers::stream_fetch_result(result, "application/octet-stream", None)
            })
        }
    };
    match (served, gate_refusal) {
        (Err(miss), Some(refusal)) if miss.status() == StatusCode::NOT_FOUND => Err(refusal),
        (served, _) => served,
    }
}

/// The legacy route's Virtual walk with scan-on-proxy (#4099).
///
/// `members` are the ones the caller may read and that may serve this route
/// ([`serve_legacy_virtual_vsix`]). `None` when none of them has scanning
/// enabled under the stricter-of-two policy: the caller then takes the
/// untouched resolver.
/// Otherwise members are walked in strict priority order. Runs of members
/// that do not scan (hosted members, unscanned remotes) go through the shared
/// resolver exactly as before; each scanning Remote member is served through
/// the generic gate under its own context, where a 403 (vulnerable), 409
/// (quarantine hold) or 423 (inconclusive, fail-closed) is definitive and any
/// other failure falls through to the next member — so neither a
/// lower-priority remote can shadow a hosted copy nor an unscanned path serve
/// a scanning member's bytes.
async fn serve_scanned_legacy_virtual_vsix(
    state: &SharedState,
    members: Vec<crate::models::repository::Repository>,
    virtual_id: uuid::Uuid,
    legacy: &LegacyVsixRequest<'_>,
    extension_id: &str,
    version: &str,
) -> Option<Result<Response, Response>> {
    let proxy = state.proxy_service.as_deref()?;
    // One batched read for the virtual and its Remote members; an unreadable
    // config fails the walk closed with a 503 (#4365 item 5).
    let policies =
        match proxy_helpers::virtual_member_scan_policies(&state.db, virtual_id, &members).await {
            Ok(policies) => policies,
            Err(resp) => return Some(Err(resp)),
        };
    if policies.iter().all(Option::is_none) {
        return None;
    }

    // #5810: the virtual's member-fallback policy, for every member below.
    let fallback = proxy_helpers::virtual_member_fallback(&state.db, virtual_id).await;
    let mut failures = proxy_helpers::MemberWalkFailures::new(fallback);
    let mut unscanned = Vec::new();
    for (member, policy) in members.into_iter().zip(policies) {
        let Some(policy) = policy else {
            unscanned.push(member);
            continue;
        };
        let run = std::mem::take(&mut unscanned);
        if let Some(served) = failures.run_answer(
            resolve_legacy_vsix_unscanned(
                state,
                proxy,
                run,
                fallback,
                legacy,
                extension_id,
                version,
            )
            .await,
        ) {
            return Some(served);
        }
        let upstream_url = member.upstream_url.as_deref().unwrap_or_default();
        match serve_scanned_legacy_vsix(
            state,
            proxy,
            member.id,
            &member.key,
            upstream_url,
            legacy,
            policy,
        )
        .await
        {
            Ok(resp) => return Some(Ok(resp)),
            // 403 vulnerable / 409 quarantine hold / 423 inconclusive are this
            // member's verdict on bytes it holds: final, never a miss.
            Err(resp)
                if proxy_helpers::is_member_policy_block_response(&resp)
                    || resp.status() == StatusCode::LOCKED =>
            {
                return Some(Err(resp))
            }
            Err(resp) => {
                if let Some(ended) = failures.note(&resp) {
                    return Some(ended);
                }
                tracing::debug!(
                    member_key = %member.key, status = %resp.status(),
                    "scanned legacy VSIX member did not serve; trying next member"
                );
            }
        }
    }
    Some(
        failures.finish(
            resolve_legacy_vsix_unscanned(
                state,
                proxy,
                unscanned,
                fallback,
                legacy,
                extension_id,
                version,
            )
            .await,
        ),
    )
}

/// One run of non-scanning members through the shared resolver. `None` is a
/// miss (try the next member); a hit or a member's own policy block is final.
async fn resolve_legacy_vsix_unscanned(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    members: Vec<crate::models::repository::Repository>,
    fallback: proxy_helpers::VirtualMemberFallback,
    legacy: &LegacyVsixRequest<'_>,
    extension_id: &str,
    version: &str,
) -> Option<Result<Response, Response>> {
    if members.is_empty() {
        return None;
    }
    let result = proxy_helpers::resolve_virtual_download_from_members(
        members,
        fallback,
        Some(proxy),
        legacy.upstream_path,
        Some(legacy.ctx),
        |member_id, location| async move {
            proxy_helpers::local_fetch_by_name_version(
                &state.db,
                state,
                member_id,
                &location,
                extension_id,
                version,
            )
            .await
        },
    )
    .await;
    match result {
        Ok(result) => Some(proxy_helpers::stream_fetch_result(
            result,
            "application/octet-stream",
            None,
        )),
        Err(resp) => proxy_helpers::unscanned_run_failure(resp),
    }
}

/// The VS Code rule for a stored VSIX row of a scanning Remote: graded on its
/// contents, as [`VscodeScannedPackage`] grades a proxied one.
struct StoredVsix<'a> {
    extension_id: &'a str,
    version: &'a str,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for StoredVsix<'_> {
    const LABEL: &'static str = "vsix";
    const CONTENT_TYPE: &'static str = "application/vsix";

    fn requested(&self) -> String {
        format!("{}@{}", self.extension_id, self.version)
    }

    fn identity(
        &self,
        _filename: &str,
        _bytes: &Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        crate::api::handlers::proxy_scan_archive::ArchiveIdentity::ContentGraded
    }
}

#[derive(sqlx::FromRow)]
struct VsixDownload {
    id: uuid::Uuid,
    storage_key: String,
    size_bytes: i64,
}

async fn vsix_download_row(
    db: &PgPool,
    repo: &RepoInfo,
    extension_id: &str,
    version: &str,
    uri: &axum::http::Uri,
) -> Result<Option<VsixDownload>, Response> {
    if repo.repo_type == RepositoryType::Local {
        let Query(query) =
            Query::<GalleryAssetQuery>::try_from_uri(uri).map_err(IntoResponse::into_response)?;
        let target = hosted_target_platform(query.target_platform.as_deref())?;
        // Rank live builds before any serve checks. A held or broken exact
        // match must fail at the gate below, never expose a different build.
        return sqlx::query_as::<_, VsixDownload>(
            r#"
            WITH builds AS (
                SELECT a.id, a.storage_key, a.size_bytes, a.created_at,
                       COUNT(*) OVER () AS build_count,
                       COALESCE(NULLIF(LOWER(BTRIM(am.metadata->>'target_platform',
                                                  $5) COLLATE "C"), ''), 'universal') AS platform
                FROM artifacts a
                LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
                WHERE a.repository_id = $1 AND NOT a.is_deleted
                  AND LOWER(a.name) = LOWER($2) AND a.version = $3
            )
            SELECT id, storage_key, size_bytes FROM builds
            WHERE platform = $4 OR platform = 'universal'
               OR ($4 IS NULL AND build_count = 1)
            ORDER BY (platform = COALESCE($4, 'universal')) DESC, created_at DESC, id
            LIMIT 1
            "#,
        )
        .bind(repo.id)
        .bind(extension_id)
        .bind(version)
        .bind(target.as_deref())
        .bind(PLATFORM_WHITESPACE)
        .fetch_optional(db)
        .await
        .map_err(crate::api::handlers::db_err);
    }

    // The legacy proxy route has no platform coordinate.
    sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND LOWER(name) = LOWER($2)
          AND version = $3
        LIMIT 1
        "#,
        repo.id,
        extension_id,
        version
    )
    .fetch_optional(db)
    .await
    .map(|row| {
        row.map(|a| VsixDownload {
            id: a.id,
            storage_key: a.storage_key,
            size_bytes: a.size_bytes,
        })
    })
    .map_err(crate::api::handlers::db_err)
}

async fn download_vsix(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    visibility: Option<Extension<RepositoryVisibility>>,
    Path((repo_key, publisher, name, version)): Path<(String, String, String, String)>,
    uri: axum::http::Uri,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;

    let extension_id = build_extension_id(&publisher, &name);

    // Before the row lookup: the rules also cover a row the Remote holds
    // itself. No-op for a hosted repository.
    proxy_helpers::enforce_curation(
        &state.db,
        &repo,
        &vscode_age_gate_package(&publisher, &name),
        Some(&version),
    )
    .await?;

    let artifact = vsix_download_row(&state.db, &repo, &extension_id, &version, &uri).await?;
    // #6433: a proxy-cache row is served only after its cache sidecar is
    // checked: one nothing vouches for is no row (a Remote resolves it through
    // its proxy path below), a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(&state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Extension not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) if repo.repo_type == RepositoryType::Local => return Err(not_found),
        Err(not_found) => {
            // This legacy route synthesizes an upstream download path; it has no
            // gallery document to resolve publish time from and no platform in
            // its coordinate, so it cannot evaluate the age gate. Before this
            // change `vscode` was not in the age-gate matrix at all, so that was
            // harmless — now that a `vscode` repository can have the gate turned
            // on, an ungated pull-through here would be a one-URL bypass of the
            // gallery gate on the same repository. Refuse while the gate is on,
            // using the shared fail-closed response; `/gallery/...` is the gated
            // route. Locally-hosted artifacts (the `Ok` arm) are unaffected —
            // the gate governs proxy pull-through only.
            reject_ungateable_legacy_pull_through(&repo)?;
            let upstream_path = legacy_download_upstream_path(&publisher, &name, &version)?;
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    // #4099: the legacy route is a second door to the same
                    // VSIX, so scan-on-proxy gates it exactly as it gates the
                    // gallery package route.
                    if let Some((action, severity_gate)) =
                        proxy_helpers::remote_scan_policy(&state.db, repo.id).await?
                    {
                        let filename = build_vsix_filename(&publisher, &name, &version);
                        let legacy = LegacyVsixRequest {
                            upstream_path: &upstream_path,
                            filename: &filename,
                            ctx: &ctx,
                        };
                        return serve_scanned_legacy_vsix(
                            &state,
                            proxy,
                            repo.id,
                            &repo_key,
                            upstream_url,
                            &legacy,
                            (action, severity_gate),
                        )
                        .await;
                    }
                    // #1608 Phase 4: stream the extension archive (.vsix) to the
                    // client while teeing to the proxy cache, instead of
                    // buffering the whole extension in memory. Single-flight via
                    // the merged coordinator (#1609).
                    let response = proxy_helpers::proxy_fetch_streaming(
                        proxy,
                        repo.id,
                        &repo_key,
                        upstream_url,
                        &upstream_path,
                        "application/octet-stream",
                        ctx.is_head,
                    )
                    .await?;
                    // #3649: count the proxied serve. The streaming helper answers a warm
                    // cache HIT from storage and a cold MISS from upstream through the same
                    // call, so recording once it resolves counts both -- the cache hit #3649
                    // reported as invisible included -- while a 404/502 still counts nothing.
                    // Keyed on the proxy-cache path this fetch commits under, so the count
                    // lines up with the catalog row the artifact listing renders.
                    proxy_helpers::record_proxy_download(
                        &state,
                        repo.id,
                        &repo_key,
                        &upstream_path,
                        &ctx,
                    )
                    .await;
                    return Ok(response);
                }
            }
            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                let filename = build_vsix_filename(&publisher, &name, &version);
                let legacy = LegacyVsixRequest {
                    upstream_path: &upstream_path,
                    filename: &filename,
                    ctx: &ctx,
                };
                return serve_legacy_virtual_vsix(
                    &state,
                    auth.as_ref(),
                    repo.id,
                    &legacy,
                    &extension_id,
                    &version,
                )
                .await;
            }
            return Err(not_found);
        }
    };

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    // Check quarantine status before serving
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    let stream = storage
        .get_stream(&artifact.storage_key)
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    let filename = build_vsix_download_filename(&publisher, &name, &version);
    // A row a scanning Remote holds goes through the scan gate, as the same
    // extension proxied does. No-op for a hosted repository.
    let proxy_helpers::StoredRowBody { body: stream, scan } =
        proxy_helpers::gate_opened_stored_row(
            &state,
            storage.as_ref(),
            &proxy_helpers::StoredRow {
                repo: &repo,
                filename: &filename,
                artifact_id: artifact.id,
                storage_key: &artifact.storage_key,
                size_bytes: artifact.size_bytes,
                is_head: ctx.is_head,
            },
            StoredVsix {
                extension_id: &extension_id,
                version: &version,
            },
            stream,
        )
        .await?;

    crate::services::artifact_service::record_download_key(
        artifact.id,
        &ctx,
        &artifact.storage_key,
    );

    let mut response = proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/vsix")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", filename),
            )
            .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
            .body(Body::from_stream(stream))
            .unwrap(),
    );
    if visibility.is_some_and(|Extension(v)| v.allows_anonymous_read()) {
        response.extensions_mut().insert(PublicVsixDownload);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// POST /vscode/{repo_key}/api/extensions — Publish extension (auth required)
// ---------------------------------------------------------------------------

async fn publish_extension(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    let user_id = require_auth_basic_scope(auth, "vscode", "write:artifacts")?.user_id;
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Empty VSIX file").into_response());
    }

    // #4673: entry names that would escape a client's extraction directory
    // are refused before anything else, as a 400 VALIDATION_ERROR, whether or
    // not the archive carries a usable manifest.
    bounded_archive::with_ingest_extraction_waiting(|| {
        vscode_extensions::reject_unsafe_entry_names(&body)
    })
    .await
    .and_then(|checked| checked)
    .map_err(|e| e.into_response())?;

    // The archive is the source of truth (#3961); the `x-*` headers only assert.
    let manifest = match bounded_archive::with_ingest_extraction_waiting(|| {
        vscode_extensions::extract_vsix_metadata(&body)
            .map_err(|e| (e, vscode_extensions::has_extension_manifest(&body)))
    })
    .await
    .map_err(|e| e.into_response())?
    {
        Ok(manifest) => {
            if let Some(conflict) = vsix_header_conflict(&headers, &manifest) {
                return Err((StatusCode::BAD_REQUEST, conflict).into_response());
            }
            manifest
        }
        // A VSIX whose manifest is present but unacceptable is refused even
        // with headers: falling back would let a broken manifest skip the
        // header-vs-archive check above.
        Err((archive_error, true)) => {
            return Err((StatusCode::BAD_REQUEST, archive_error.to_string()).into_response())
        }
        // A body that is not a VSIX at all is not a rejection while the
        // headers describe it: this route accepted opaque bytes before #3961.
        Err((archive_error, false)) => match legacy_publish_manifest(&headers) {
            Some(manifest) => {
                let manifest = manifest.map_err(|e| e.into_response())?;
                warn!(
                    "VS Code publish to {}: {} — falling back to the header coordinates \
                     {}.{} {}, with no gallery metadata",
                    repo_key, archive_error, manifest.publisher, manifest.name, manifest.version,
                );
                manifest
            }
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "{archive_error}. Publish a `vsce package` archive, or supply the \
                         x-publisher, x-extension-name and x-extension-version headers"
                    ),
                )
                    .into_response())
            }
        },
    };

    let publisher = manifest.publisher.clone();
    let ext_name = manifest.name.clone();
    let ext_version = manifest.version.clone();
    let extension_id = build_extension_id(&publisher, &ext_name);

    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let computed_sha256 = format!("{:x}", hasher.finalize());

    let artifact_path = build_vscode_artifact_path(&publisher, &ext_name, &ext_version);

    // Check for duplicate. GHSA-2f3m-rx6c-qp6f: extension ids are
    // case-insensitive (`latest` and the gallery group by `LOWER(name)`), so
    // a case variant of a live version is the same version; by path it was
    // published beside the original and `latest` pointed at it.
    let existing: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false \
         AND (path = $2 OR (LOWER(name) = LOWER($3) AND version = $4)) LIMIT 1",
    )
    .bind(repo.id)
    .bind(&artifact_path)
    .bind(&extension_id)
    .bind(&ext_version)
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    if existing.is_some() {
        return Err((StatusCode::CONFLICT, "Extension version already exists").into_response());
    }
    super::refuse_trashed_version_at_other_path(
        &state.db,
        repo.id,
        (&extension_id, &ext_version, &artifact_path),
        super::VersionIdentity::Exact,
    )
    .await
    .map_err(|e| e.into_response())?;

    // Refuse an over-quota upload before a soft-deleted row at this path is
    // purged (#4422).
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        body.len() as i64,
    )
    .await?;

    // GHSA-2f3m-rx6c-qp6f: a trashed release comes back with its own bytes only.
    super::purge_tombstone_for_republish(
        &state.db,
        crate::models::repository::RepositoryFormat::Vscode,
        repo.id,
        &artifact_path,
        &computed_sha256,
    )
    .await?;

    // Store the file
    let storage_key = build_vscode_storage_key(
        crate::storage::StorageKeyScheme::from_env(),
        &repo.storage_backend,
        repo.id,
        &publisher,
        &ext_name,
        &ext_version,
    );
    proxy_helpers::guard_cross_repo_write(&state, repo.id, &repo.storage_backend, &storage_key)
        .await?;
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    storage
        .put(&storage_key, body.clone())
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    let vscode_metadata = build_vscode_metadata(&manifest);

    let size_bytes = body.len() as i64;

    let mut tx = super::publish_quota::begin_admitted_publish(
        &state.db,
        repo.id,
        &artifact_path,
        size_bytes,
    )
    .await?;
    let artifact_id = sqlx::query_scalar!(
        r#"
        INSERT INTO artifacts (
            repository_id, path, name, version, size_bytes,
            checksum_sha256, content_type, storage_key, uploaded_by
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id
        "#,
        repo.id,
        artifact_path,
        extension_id,
        ext_version,
        size_bytes,
        computed_sha256,
        "application/vsix",
        storage_key,
        user_id,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::api::handlers::db_err)?;
    crate::services::quarantine_service::apply_upload_hold_hosted(&mut tx, repo.id, artifact_id)
        .await
        .map_err(axum::response::IntoResponse::into_response)?;
    tx.commit().await.map_err(crate::api::handlers::db_err)?;

    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    let _ = sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'vscode', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        vscode_metadata,
    )
    .execute(&state.db)
    .await;

    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    // Surface the extension on the Packages page (#3659), keyed on the
    // `publisher.name` extension id and its version. The description comes from
    // the archive (#3961); before it was parsed there was none to register.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "vscode",
        &extension_id,
        &ext_version,
        size_bytes,
        &computed_sha256,
        manifest.description.as_deref(),
    )
    .await;

    // #4725: fan out to subscribed push peers now that the row, its metadata
    // and its catalog entry are committed.
    super::queue_push_sync_tasks_for_upload(
        &state.db,
        &headers,
        repo.id,
        artifact_id,
        &artifact_path,
        size_bytes,
    )
    .await;

    info!(
        "VS Code extension publish: {} {} to repo {}",
        extension_id, ext_version, repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_string(&build_vscode_publish_response(
                &publisher,
                &ext_name,
                &ext_version,
            ))
            .unwrap(),
        ))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /vscode/{repo_key}/api/extensions/{publisher}/{name}/latest
// ---------------------------------------------------------------------------

async fn latest_version(
    State(state): State<SharedState>,
    Path((repo_key, publisher, name)): Path<(String, String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_vscode_repo(&state.db, &repo_key).await?;

    let extension_id = build_extension_id(&publisher, &name);

    let (version, size_bytes, checksum_sha256, metadata): (
        String,
        i64,
        String,
        Option<serde_json::Value>,
    ) = sqlx::query_as(concat!(
        r#"
        SELECT a.version, a.size_bytes, a.checksum_sha256, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE "#,
        hosted_gallery_listed!(),
        r#"
          AND LOWER(a.name) = LOWER($2)
        ORDER BY a.created_at DESC
        LIMIT 1
        "#
    ))
    .bind(repo.id)
    .bind(&extension_id)
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Extension not found").into_response())?;

    let mut json = serde_json::json!({
        "publisher": publisher,
        "name": name,
        "version": version,
        "sha256": checksum_sha256,
        "size": size_bytes,
    });
    if let Some(url) = build_vscode_download_url(
        &repo_key,
        &publisher,
        &name,
        &version,
        metadata
            .as_ref()
            .filter(|_| repo.repo_type == RepositoryType::Local),
    ) {
        json["downloadUrl"] = url.into();
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&json).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// ID/path/URL builders (single source of truth; unit tests pin these against
// hardcoded literals so a format change here fails the tests — #2657)
// ---------------------------------------------------------------------------

/// Build a VS Code extension ID from publisher and name.
fn build_extension_id(publisher: &str, name: &str) -> String {
    format!("{}.{}", publisher, name)
}

/// Build a VSIX filename from publisher, name, and version.
fn build_vsix_filename(publisher: &str, name: &str, version: &str) -> String {
    let extension_id = build_extension_id(publisher, name);
    format!("{}-{}.vsix", extension_id, version)
}

/// Build the artifact path for a VS Code extension.
fn build_vscode_artifact_path(publisher: &str, name: &str, version: &str) -> String {
    let filename = build_vsix_filename(publisher, name, version);
    format!("{}/{}/{}", publisher, name, filename)
}

/// Build the storage key for a VS Code extension.
///
/// Repo-scoped on a shared cloud namespace (#5662), so two repositories
/// holding the same extension version do not collide on one key; reads go
/// through the row's storage_key, so legacy flat-key rows keep serving.
fn build_vscode_storage_key(
    scheme: crate::storage::StorageKeyScheme,
    storage_backend: &str,
    repo_id: uuid::Uuid,
    publisher: &str,
    name: &str,
    version: &str,
) -> String {
    let filename = build_vsix_filename(publisher, name, version);
    scheme.write_key(
        storage_backend,
        "vscode",
        repo_id,
        &format!("{}/{}/{}", publisher, name, filename),
    )
}

/// Legacy endpoints select a single row. Link to that build even when
/// several platforms share its version. Proxy rows have no hosted metadata.
fn build_vscode_download_url(
    repo_key: &str,
    publisher: &str,
    name: &str,
    version: &str,
    hosted_metadata: Option<&serde_json::Value>,
) -> Option<String> {
    let raw = match hosted_metadata.and_then(|m| m.get("target_platform")) {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => Some(value.as_str()?),
    };
    let platform = normal_target_platform(raw);
    // Dropping an unknown target could link the universal build to this row's checksum.
    if !is_known_target_platform(&platform) {
        return None;
    }
    let target = (platform != DEFAULT_TARGET_PLATFORM).then_some(platform.as_ref());
    Some(hosted_vsix_path(repo_key, publisher, name, version, target))
}

/// Build the Content-Disposition filename for a VSIX download.
fn build_vsix_download_filename(publisher: &str, name: &str, version: &str) -> String {
    format!("{}.{}-{}.vsix", publisher, name, version)
}

/// Whitespace-only counts as absent.
fn publish_header(headers: &HeaderMap, header: &str) -> Option<String> {
    let value = headers.get(header)?.to_str().ok()?.trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// The pre-#3961 identity. `None` means the headers are incomplete, so there is
/// nothing to fall back to; `Some(Err)` means they name an unusable coordinate.
fn legacy_publish_manifest(headers: &HeaderMap) -> Option<crate::error::Result<VsixMetadata>> {
    let publisher = publish_header(headers, "x-publisher")?;
    let name = publish_header(headers, "x-extension-name")?;
    let version = publish_header(headers, "x-extension-version")?;
    Some(vscode_extensions::legacy_vsix_metadata(
        &publisher, &name, &version,
    ))
}

/// Which publish header, if any, disagrees with the archive. Identity is
/// compared casefolded, as the gallery compares it; the version exactly.
fn vsix_header_conflict(headers: &HeaderMap, manifest: &VsixMetadata) -> Option<String> {
    let asserted = |header: &str| publish_header(headers, header);
    let mismatch = |header: &str, asserted: &str, manifest_value: &str| {
        format!(
            "{header} says \"{asserted}\" but the VSIX manifest says \"{manifest_value}\"; \
             omit the header or repackage the extension"
        )
    };
    if let Some(value) = asserted("x-publisher") {
        if !value.eq_ignore_ascii_case(&manifest.publisher) {
            return Some(mismatch("x-publisher", &value, &manifest.publisher));
        }
    }
    if let Some(value) = asserted("x-extension-name") {
        if !value.eq_ignore_ascii_case(&manifest.name) {
            return Some(mismatch("x-extension-name", &value, &manifest.name));
        }
    }
    if let Some(value) = asserted("x-extension-version") {
        if value != manifest.version {
            return Some(mismatch("x-extension-version", &value, &manifest.version));
        }
    }
    None
}

/// Build the metadata JSON for a published VS Code extension. The four original
/// keys are always present; what the archive adds is emitted only when it said
/// so, since a pre-#3961 row carries none of it.
fn build_vscode_metadata(manifest: &VsixMetadata) -> serde_json::Value {
    let filename = build_vsix_filename(&manifest.publisher, &manifest.name, &manifest.version);
    let mut metadata = serde_json::json!({
        "publisher": manifest.publisher,
        "extension_name": manifest.name,
        "version": manifest.version,
        "filename": filename,
    });
    let object = metadata
        .as_object_mut()
        .expect("json! object literal is an object");
    let mut put = |key: &str, value: Option<serde_json::Value>| {
        if let Some(value) = value {
            object.insert(key.to_string(), value);
        }
    };
    put(
        "engine",
        manifest.engine.clone().map(serde_json::Value::from),
    );
    put(
        "display_name",
        manifest.display_name.clone().map(serde_json::Value::from),
    );
    put(
        "description",
        manifest.description.clone().map(serde_json::Value::from),
    );
    put(
        "target_platform",
        manifest
            .target_platform
            .clone()
            .map(serde_json::Value::from),
    );
    put("icon", manifest.icon.clone().map(serde_json::Value::from));
    put(
        "categories",
        (!manifest.categories.is_empty()).then(|| serde_json::json!(manifest.categories)),
    );
    put(
        "extension_dependencies",
        (!manifest.extension_dependencies.is_empty())
            .then(|| serde_json::json!(manifest.extension_dependencies)),
    );
    put(
        "extension_pack",
        (!manifest.extension_pack.is_empty()).then(|| serde_json::json!(manifest.extension_pack)),
    );
    put(
        "prerelease",
        manifest.prerelease.then_some(serde_json::Value::Bool(true)),
    );
    metadata
}

/// Build the publish success response JSON.
fn build_vscode_publish_response(publisher: &str, name: &str, version: &str) -> serde_json::Value {
    serde_json::json!({
        "publisher": publisher,
        "name": name,
        "version": version,
        "message": "Successfully published extension",
    })
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {

    #[test]
    fn gallery_age_gate_coordinates_are_casefolded_and_platform_qualified() {
        assert_eq!(
            vscode_age_gate_package("RedHat", "VSCode-YAML"),
            "redhat.vscode-yaml"
        );
        assert_eq!(
            vscode_age_gate_version("1.24.0", Some("linux-x64")),
            "1.24.0@linux-x64"
        );
        assert_eq!(
            vscode_age_gate_version("1.24.0", Some("WIN32-X64")),
            "1.24.0@win32-x64"
        );
        assert_eq!(
            vscode_age_gate_version("1.24.0", Some("")),
            "1.24.0@universal"
        );
        assert_eq!(vscode_age_gate_version("1.24.0", None), "1.24.0@universal");
        assert_eq!(normal_target_platform(Some(" Linux-X64 ")), "linux-x64");
    }

    #[test]
    fn gallery_publish_time_evidence_is_rfc3339_or_missing() {
        let old = serde_json::json!({ "lastUpdated": "2024-01-02T03:04:05Z" });
        assert!(gallery_last_updated(&old).is_some());
        assert!(gallery_last_updated(&serde_json::json!({})).is_none());
        assert!(gallery_last_updated(&serde_json::json!({ "lastUpdated": "yesterday" })).is_none());
    }

    fn skeleton_version(
        version: &str,
        target_platform: Option<&str>,
        last_updated: Option<&str>,
    ) -> GallerySkeletonVersion {
        GallerySkeletonVersion {
            version: version.to_string(),
            target_platform: normal_target_platform(target_platform).into_owned(),
            last_updated: last_updated.and_then(gallery_parse_last_updated),
            prerelease: false,
            engine: None,
        }
    }

    #[test]
    fn exact_gallery_lookup_keeps_platform_variants_independent() {
        let skeleton = [
            skeleton_version("1.24.0", Some("linux-x64"), Some("2024-01-02T03:04:05Z")),
            skeleton_version("1.24.0", Some("win32-x64"), Some("not-a-time")),
            skeleton_version("1.24.0", None, Some("2024-01-02T03:04:05Z")),
        ];
        assert!(find_gallery_exact_version(&skeleton, "1.24.0", "linux-x64")
            .flatten()
            .is_some());
        assert_eq!(
            find_gallery_exact_version(&skeleton, "1.24.0", "win32-x64"),
            Some(None),
            "a platform variant without trustworthy evidence must reach the fail-closed seam"
        );
        assert!(find_gallery_exact_version(&skeleton, "1.24.0", "darwin-arm64").is_none());
        assert!(find_gallery_exact_version(&skeleton, "1.24.0", "")
            .flatten()
            .is_some());
    }

    /// One artifact must map to ONE immutable cache path, so a request
    /// coordinate is trimmed, casefolded, and drawn from a closed set; an
    /// upstream document keeps the looser charset check so a platform Open VSX
    /// adds before this constant does not 502 a whole query (#3256).
    #[test]
    fn gallery_target_platform_is_canonicalized_and_bounded() {
        assert_eq!(normal_target_platform(Some("  LINUX-X64 ")), "linux-x64");
        assert_eq!(normal_target_platform(Some("   ")), "universal");
        assert_eq!(normal_target_platform(None), "universal");
        assert!(matches!(
            normal_target_platform(Some("linux-x64")),
            Cow::Borrowed(_)
        ));

        for platform in GALLERY_TARGET_PLATFORMS {
            assert!(
                is_safe_target_platform(platform),
                "{platform} must pass the charset guard it is validated with"
            );
            assert!(validate_target_platform(platform, false).is_ok());
        }
        // Well-formed but not a platform this gateway knows: refused from a
        // request (400), tolerated in an upstream document.
        assert_eq!(
            validate_target_platform("linux-riscv64", false)
                .expect_err("an unknown request platform is a client error")
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(validate_target_platform("linux-riscv64", true).is_ok());
        // Ill-formed in either direction.
        assert_eq!(
            validate_target_platform("Linux-X64", false)
                .expect_err("a non-canonical request platform is a client error")
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            validate_target_platform("../etc", true)
                .expect_err("an ill-formed upstream platform is a bad gateway")
                .status(),
            StatusCode::BAD_GATEWAY
        );
    }

    /// `versions` is flag-conditional: an extension without it is a legitimate
    /// shape, not a malformed document (#3256).
    #[test]
    fn gallery_rewrite_accepts_an_extension_without_versions() {
        let base_url = RequestBaseUrl("https://ak.example".to_string());
        let mut response = serde_json::json!({
            "results": [{
                "extensions": [
                    { "publisher": { "publisherName": "RedHat" }, "extensionName": "VSCode-YAML" },
                    {
                        "publisher": { "publisherName": "RedHat" },
                        "extensionName": "Other",
                        "versions": [{ "version": "1.0.0", "assetUri": "https://upstream/a" }]
                    }
                ]
            }]
        });
        rewrite_gallery_asset_urls(&mut response, &base_url, "extensions")
            .expect("a versionless extension is not malformed");
        assert!(response["results"][0]["extensions"][0]
            .get("versions")
            .is_none());
        assert_eq!(
            response["results"][0]["extensions"][1]["versions"][0]["assetUri"],
            "https://ak.example/vscode/extensions/asset/RedHat/Other/1.0.0/universal"
        );

        // A PRESENT non-array is still malformed.
        let mut broken = serde_json::json!({
            "results": [{
                "extensions": [{
                    "publisher": { "publisherName": "RedHat" },
                    "extensionName": "VSCode-YAML",
                    "versions": "not-an-array"
                }]
            }]
        });
        assert_eq!(
            rewrite_gallery_asset_urls(&mut broken, &base_url, "extensions")
                .expect_err("a non-array versions field is malformed")
                .status(),
            StatusCode::BAD_GATEWAY
        );
    }

    /// One nonconforming sibling entry must not cost the whole document: the
    /// skeleton skips it and the matched coordinate still resolves (#3256).
    #[test]
    fn gallery_skeleton_tolerates_malformed_siblings() {
        let document: GallerySkeletonWireDocument = serde_json::from_value(serde_json::json!({
            "results": [{
                "extensions": [{
                    "publisher": { "publisherName": "RedHat" },
                    "extensionName": "VSCode-YAML",
                    "versions": [
                        { "targetPlatform": "linux-x64", "lastUpdated": "2024-01-02T03:04:05Z" },
                        { "version": "../escape", "targetPlatform": "linux-x64" },
                        { "version": "1.0.0", "targetPlatform": "LINUX-X64", "lastUpdated": "2024-01-02T03:04:05Z" }
                    ]
                }]
            }]
        }))
        .expect("a version entry without a version field must not fail the document");
        let skeleton = gallery_skeleton_versions(document, "redhat.vscode-yaml");
        assert_eq!(skeleton.len(), 1, "only the well-formed sibling survives");
        assert!(find_gallery_exact_version(&skeleton, "1.0.0", "linux-x64")
            .flatten()
            .is_some());
    }

    /// The memo collapses a page's asset fan-out to one upstream query; it must
    /// be scoped to one coordinate and dropped for the whole repository the
    /// moment a policy or review write lands (#3255).
    #[test]
    fn gallery_age_gate_memo_is_coordinate_scoped_and_invalidated_per_repo() {
        let repo = uuid::Uuid::new_v4();
        let other_repo = uuid::Uuid::new_v4();
        let key = (
            repo,
            "redhat.vscode-yaml".to_string(),
            "1.0.0@linux-x64".to_string(),
        );
        let sibling = (
            repo,
            "redhat.vscode-yaml".to_string(),
            "1.0.0@win32-x64".to_string(),
        );
        let elsewhere = (
            other_repo,
            "redhat.vscode-yaml".to_string(),
            "1.0.0@linux-x64".to_string(),
        );

        assert!(!gallery_age_gate_memo_allows(&key));
        let epoch = crate::services::age_gate_service::decision_epoch();
        gallery_age_gate_memo_allow(key.clone(), epoch);
        gallery_age_gate_memo_allow(elsewhere.clone(), epoch);
        assert!(gallery_age_gate_memo_allows(&key));
        assert!(
            !gallery_age_gate_memo_allows(&sibling),
            "a platform variant is an independent coordinate"
        );

        invalidate_gallery_age_gate_memo(Some(repo));
        assert!(!gallery_age_gate_memo_allows(&key));
        assert!(
            gallery_age_gate_memo_allows(&elsewhere),
            "another repository's decisions are untouched"
        );
        invalidate_gallery_age_gate_memo(Some(other_repo));
    }

    async fn rewire_remote_gallery_with_age_gate(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        gallery_url: &str,
        mode: &str,
        min_age_days: i32,
    ) -> (SharedState, tempfile::TempDir) {
        use crate::api::handlers::test_db_helpers as tdh;

        sqlx::query(
            "UPDATE repositories
             SET upstream_url = $1, is_public = true, age_gate_enabled = true,
                 age_gate_mode = $2, age_gate_min_age_days = $3
             WHERE id = $4",
        )
        .bind(gallery_url)
        .bind(mode)
        .bind(min_age_days)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("configure VS Code age gate");
        let cache = tempfile::tempdir().expect("cache directory");
        let proxy = tdh::build_proxy_service_with_fs(
            fx.pool.clone(),
            cache.path().to_str().expect("UTF-8 cache path"),
        );
        let state = tdh::build_state_with_proxy_and_age_gate(
            fx.pool.clone(),
            cache.path().to_str().expect("UTF-8 cache path"),
            proxy,
        );
        (state, cache)
    }

    async fn rewire_remote_gallery(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        gallery_url: &str,
    ) -> (SharedState, tempfile::TempDir) {
        use crate::api::handlers::test_db_helpers as tdh;

        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("make Remote gallery repository public");

        tdh::rewire_remote_proxy(fx, gallery_url).await
    }

    fn gallery_extension_response(versions: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "results": [{
                "extensions": [{
                    "publisher": { "publisherName": "RedHat" },
                    "extensionName": "VSCode-YAML",
                    "versions": versions
                }],
                "resultMetadata": [{
                    "metadataType": "ResultCount",
                    "metadataItems": [{ "name": "TotalCount", "count": 1 }]
                }]
            }]
        })
    }

    #[tokio::test]
    async fn gallery_age_gate_filters_young_missing_and_malformed_versions_before_rewrite() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let old = (Utc::now() - chrono::Duration::days(90)).to_rfc3339();
        let young = (Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(gallery_extension_response(
                serde_json::json!([
                    { "version": "1.0.0", "targetPlatform": "linux-x64", "lastUpdated": old, "assetUri": "https://upstream/old" },
                    { "version": "2.0.0", "targetPlatform": "linux-x64", "lastUpdated": young, "assetUri": "https://upstream/young" },
                    { "version": "3.0.0", "targetPlatform": "linux-x64", "assetUri": "https://upstream/missing" },
                    { "version": "4.0.0", "targetPlatform": "linux-x64", "lastUpdated": "not-rfc3339", "assetUri": "https://upstream/malformed" }
                ]),
            )))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) =
            rewire_remote_gallery_with_age_gate(&fx, &gallery_root, "upstream_publish_time", 30)
                .await;
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{\"filters\":[],\"flags\":511}"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let versions = response["results"][0]["extensions"][0]["versions"]
            .as_array()
            .unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0]["version"], "1.0.0");
        assert_eq!(
            response["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"],
            1
        );
        fx.teardown().await;
    }

    /// The 404 leg of the walk-back: a 404 must mean "the gate allows nothing
    /// at all", so it is only correct once the whole version history has been
    /// consulted and every coordinate in it was withheld.
    #[tokio::test]
    async fn gallery_latest_returns_not_found_when_age_filter_leaves_no_version() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let young = (Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        let also_young = (Utc::now() - chrono::Duration::days(3)).to_rfc3339();
        // Both latest routes are exercised below, so each sub-query runs twice.
        mount_gallery_query(
            &server,
            expected_single_id_query("RedHat.VSCode-YAML", 1023),
            detail_query_response("RedHat", "VSCode-YAML", &[("2.0.0", "linux-x64", &young)]),
            2,
        )
        .await;
        mount_gallery_query(
            &server,
            expected_single_id_query("RedHat.VSCode-YAML", 17),
            dated_skeleton_wire_versions(&[
                ("2.0.0", "linux-x64", &young),
                ("1.0.0", "linux-x64", &also_young),
            ]),
            2,
        )
        .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) =
            rewire_remote_gallery_with_age_gate(&fx, &gallery_root, "upstream_publish_time", 30)
                .await;
        for path in [
            format!("/{}/gallery/RedHat/VSCode-YAML/latest", fx.repo_key),
            format!("/{}/gallery/vscode/RedHat/VSCode-YAML/latest", fx.repo_key),
        ] {
            let (status, _) = tdh::send(
                tdh::router_anon(super::router(), state.clone()),
                tdh::get(path),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        // The skeleton mock's expect(2) is what proves the walk-back ran and
        // found nothing, rather than the route 404ing before consulting it.
        drop(server);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn gallery_age_gate_first_seen_observes_the_platform_qualified_coordinate() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(gallery_extension_response(
                serde_json::json!([
                    { "version": "1.0.0", "targetPlatform": "linux-x64", "assetUri": "https://upstream/linux" },
                    { "version": "1.0.0", "targetPlatform": "win32-x64", "assetUri": "https://upstream/windows" }
                ]),
            )))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) =
            rewire_remote_gallery_with_age_gate(&fx, &gallery_root, "first_seen", 30).await;
        let query = || {
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{\"filters\":[],\"flags\":511}"),
            )
        };
        let (initial_status, initial_body) =
            tdh::send(tdh::router_anon(super::router(), state.clone()), query()).await;
        assert_eq!(initial_status, StatusCode::OK);
        assert!(
            serde_json::from_slice::<serde_json::Value>(&initial_body).unwrap()["results"][0]
                ["extensions"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        // Age only Linux's observation. Windows must remain withheld even
        // though it shares publisher, extension, and version text.
        sqlx::query(
            "UPDATE age_gate_version_observations
             SET first_seen_at = NOW() - INTERVAL '31 days'
             WHERE repository_id = $1 AND package_name = 'redhat.vscode-yaml'
               AND package_version = '1.0.0@linux-x64'",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .unwrap();
        let (aged_status, aged_body) =
            tdh::send(tdh::router_anon(super::router(), state), query()).await;
        assert_eq!(aged_status, StatusCode::OK);
        let aged_json = serde_json::from_slice::<serde_json::Value>(&aged_body).unwrap();
        let versions = aged_json["results"][0]["extensions"][0]["versions"]
            .as_array()
            .unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0]["targetPlatform"], "linux-x64");
        fx.teardown().await;
    }

    #[tokio::test]
    async fn gallery_delivery_age_gate_blocks_before_cache_then_honors_manual_review() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{body_json, method, path, query_param};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let young = (Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        // The exact-version check resolves publish time through the skeleton
        // path — a 16 MiB cap and a typed projection, because a large history
        // does not fit under the 2 MiB gallery metadata cap — but asks only for
        // `IncludeVersions`: this runs on every gated asset request, and the
        // properties it would otherwise pay for are never read here.
        let expected_metadata_query = expected_single_id_query("redhat.vscode-yaml", 1);
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(body_json(expected_metadata_query))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(gallery_extension_response(
                    serde_json::json!([{
                        "version": "1.0.0",
                        "targetPlatform": "linux-x64",
                        "lastUpdated": young
                    }]),
                )),
            )
            .mount(&server)
            .await;
        let bytes = b"reviewed-vsix";
        Mock::given(method("GET"))
            .and(path(
                "/vscode/gallery/publishers/RedHat/vsextensions/VSCode-YAML/1.0.0/vspackage",
            ))
            .and(query_param("targetPlatform", "linux-x64"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
            // First request is 451, second fills the cache after approval,
            // and the final rejected request must be stopped before this
            // cache entry is read or this upstream endpoint is retried.
            .expect(1)
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, cache) =
            rewire_remote_gallery_with_age_gate(&fx, &gallery_root, "upstream_publish_time", 30)
                .await;
        let request = || {
            tdh::get(format!(
                "/{}/gallery/publishers/RedHat/vsextensions/VSCode-YAML/1.0.0/vspackage?targetPlatform=linux-x64",
                fx.repo_key
            ))
        };
        let (blocked_status, blocked_body) =
            tdh::send(tdh::router_anon(super::router(), state.clone()), request()).await;
        assert_eq!(blocked_status, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        let blocked: serde_json::Value = serde_json::from_slice(&blocked_body).unwrap();
        assert_eq!(blocked["error"], "age_gate_blocked");
        assert_eq!(blocked["package"], "redhat.vscode-yaml");
        assert_eq!(blocked["version"], "1.0.0@linux-x64");
        let review_id: uuid::Uuid = serde_json::from_value(blocked["review_id"].clone()).unwrap();
        state
            .age_gate_service
            .as_ref()
            .unwrap()
            .approve(review_id, fx.user_id, Some("reviewed"))
            .await
            .unwrap();

        let (allowed_status, allowed_body) =
            tdh::send(tdh::router_anon(super::router(), state.clone()), request()).await;
        assert_eq!(allowed_status, StatusCode::OK);
        assert_eq!(&allowed_body[..], bytes);
        tdh::wait_for_cache_commit(cache.path(), bytes.len() as u64).await;
        state
            .age_gate_service
            .as_ref()
            .unwrap()
            .reject(review_id, fx.user_id, Some("rejected"))
            .await
            .unwrap();
        let (rejected_status, rejected_body) =
            tdh::send(tdh::router_anon(super::router(), state), request()).await;
        assert_eq!(rejected_status, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        let rejected: serde_json::Value = serde_json::from_slice(&rejected_body).unwrap();
        assert_eq!(rejected["review_id"], review_id.to_string());
        assert_eq!(blocked["status"], "pending", "{blocked}");
        assert_eq!(rejected["status"], "rejected", "{rejected}");
        drop(server);
        fx.teardown().await;
    }
    /// Two shapes the filter must keep apart: an extension the gate emptied
    /// (dropped) and an extension that never carried a `versions` array at all
    /// (kept). `TotalCount` is a cross-page total, so it is left alone (#3256).
    #[tokio::test]
    async fn gallery_versionless_extension_survives_the_gate_and_total_count_is_untouched() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let young = (Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{
                    "extensions": [
                        {
                            "publisher": { "publisherName": "RedHat" },
                            "extensionName": "VSCode-YAML",
                            "versions": [{
                                "version": "2.0.0",
                                "targetPlatform": "linux-x64",
                                "lastUpdated": young
                            }]
                        },
                        {
                            "publisher": { "publisherName": "RedHat" },
                            "extensionName": "Versionless"
                        }
                    ],
                    "resultMetadata": [{
                        "metadataType": "ResultCount",
                        "metadataItems": [{ "name": "TotalCount", "count": 99 }]
                    }]
                }]
            })))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) =
            rewire_remote_gallery_with_age_gate(&fx, &gallery_root, "upstream_publish_time", 30)
                .await;
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{\"filters\":[],\"flags\":4}"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let extensions = response["results"][0]["extensions"].as_array().unwrap();
        assert_eq!(
            extensions.len(),
            1,
            "the gated extension is dropped, the versionless one is not"
        );
        assert_eq!(extensions[0]["extensionName"], "Versionless");
        assert_eq!(
            response["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"], 99,
            "TotalCount is a cross-page total and must not be adjusted page-locally"
        );
        drop(server);
        fx.teardown().await;
    }

    /// #3254: scan-on-proxy must actually gate VSIX delivery on a `vscode`
    /// remote. A cached vulnerable verdict blocks the package, while the
    /// gallery's display assets keep streaming — they are rendered, not run.
    #[tokio::test]
    async fn gallery_vsix_delivery_honors_scan_on_proxy_while_display_assets_stream() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanService;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let vsix = b"vulnerable-vsix-bytes";
        let icon = b"\x89PNG\r\n\x1a\n";
        Mock::given(method("GET"))
            .and(path(
                "/vscode/gallery/publishers/RedHat/vsextensions/VSCode-YAML/1.0.0/vspackage",
            ))
            .and(query_param("targetPlatform", "linux-x64"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix.to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/vscode/asset/RedHat/VSCode-YAML/1.0.0/Microsoft.VisualStudio.Services.Icons.Default",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(icon.to_vec()))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        let digest = proxy_helpers::sha256_hex(&Bytes::from_static(vsix));
        ProxyScanService::new(fx.pool.clone())
            .record_verdict(
                &digest,
                "grype",
                "vulnerable",
                3,
                1,
                1,
                1,
                0,
                Some("critical"),
                Some("grype-0.99.0-test"),
                Some(fx.repo_id),
            )
            .await
            .expect("seed vulnerable verdict");

        let (package_status, _) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(format!(
                "/{}/gallery/publishers/RedHat/vsextensions/VSCode-YAML/1.0.0/vspackage?targetPlatform=linux-x64",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(
            package_status,
            StatusCode::FORBIDDEN,
            "an enabled scan-on-proxy toggle must not be a silent no-op for VSIX delivery"
        );

        let (icon_status, icon_body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{}/asset/RedHat/VSCode-YAML/1.0.0/linux-x64/Microsoft.VisualStudio.Services.Icons.Default",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(icon_status, StatusCode::OK);
        assert_eq!(
            &icon_body[..],
            icon,
            "display assets stay on the streaming path"
        );

        sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
            .bind(&digest)
            .execute(&fx.pool)
            .await
            .expect("cleanup proxy_scan_results");
        drop(server);
        fx.teardown().await;
    }

    /// #3255: the shared buffered-metadata budget is reserved with a bound, so
    /// a saturated budget sheds instead of parking an anonymous gallery read
    /// (and every other format queued behind it) for as long as an upstream
    /// takes.
    #[tokio::test]
    async fn gallery_query_sheds_503_when_the_metadata_budget_is_saturated() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (state, _cache) =
            rewire_remote_gallery(&fx, "https://open-vsx.example/vscode/gallery").await;
        let budget = proxy_helpers::proxy_metadata_budget();
        let held = budget
            .try_reserve(budget.total_bytes())
            .expect("the shared metadata budget is unreserved at the start of this test process");
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{\"filters\":[],\"flags\":0}"),
            ),
        )
        .await;
        drop(held);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            String::from_utf8_lossy(&body).contains("Buffered metadata budget"),
            "the shed must be the budget's own 503, not some other 503 on the path: {}",
            String::from_utf8_lossy(&body)
        );
        fx.teardown().await;
    }

    /// #3914: gallery queries draw from their own sub-budget. Saturating it
    /// sheds the next gallery read with the budget's 503 while the shared
    /// budget is still free, and a full-size npm packument reservation
    /// against the shared budget is still admitted at the same moment.
    #[tokio::test]
    async fn gallery_query_sheds_on_its_own_sub_budget_without_starving_npm() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (state, _cache) =
            rewire_remote_gallery(&fx, "https://open-vsx.example/vscode/gallery").await;
        let gallery = proxy_helpers::metadata_sub_budget(GALLERY_METADATA_BUDGET_FAMILY);
        let held = gallery
            .budget()
            .try_reserve(gallery.budget().total_bytes())
            .expect("the gallery sub-budget is unreserved at the start of this test process");
        assert_eq!(gallery.saturation(), 1.0);

        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{\"filters\":[],\"flags\":0}"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            String::from_utf8_lossy(&body).contains("Buffered metadata budget"),
            "the shed must be the budget's own 503: {}",
            String::from_utf8_lossy(&body)
        );

        let shared = proxy_helpers::proxy_metadata_budget();
        assert_eq!(
            shared.available_bytes(),
            shared.total_bytes(),
            "a gallery read queued on its own share holds none of the shared budget"
        );
        let npm = shared
            .try_reserve(proxy_helpers::LARGE_METADATA_MAX_BYTES)
            .expect("an npm packument is admitted while the gallery sub-budget is saturated");
        drop((npm, held));
        fx.teardown().await;
    }

    #[test]
    fn gallery_sub_budget_fits_one_full_width_composition_and_spares_other_formats() {
        let total = proxy_helpers::DEFAULT_PROXY_METADATA_BUDGET_BYTES;
        let share =
            proxy_helpers::metadata_sub_budget_bytes(GALLERY_METADATA_BUDGET_FAMILY, None, total);
        assert_eq!(share, 384 * 1024 * 1024);
        assert!(
            GALLERY_PEAK_REQUEST_RESERVATION_BYTES <= share,
            "one composed response's concurrent skeleton fetches fit the gallery share, \
             so a lone composition never sheds against itself"
        );
        assert!(GALLERY_COMPOSITION_BUDGET_RESERVATION_BYTES <= share);
        assert!(
            (total - share) / proxy_helpers::LARGE_METADATA_MAX_BYTES >= 5,
            "at least five worst-case buffers stay available to every other format"
        );
        // A shrunken shared budget still fits one full-width composition.
        for small in [300 * 1024 * 1024, 512 * 1024 * 1024, 682 * 1024 * 1024] {
            let share = proxy_helpers::metadata_sub_budget_bytes(
                GALLERY_METADATA_BUDGET_FAMILY,
                None,
                small,
            );
            assert!(GALLERY_PEAK_REQUEST_RESERVATION_BYTES <= share, "{small}");
        }
    }

    #[tokio::test]
    async fn gallery_age_gate_without_service_fails_closed_for_metadata_and_delivery() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        sqlx::query(
            "UPDATE repositories
             SET upstream_url = 'https://open-vsx.example/vscode/gallery',
                 is_public = true, age_gate_enabled = true, age_gate_mode = 'upstream_publish_time'
             WHERE id = $1",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .unwrap();
        // State intentionally has no AgeGateService. Delivery checks this
        // before cache/proxy construction.
        let app = fx.router_anon(super::router());
        let (delivery_status, delivery_body) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/gallery/publishers/publisher/vsextensions/extension/1.0.0/vspackage",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(delivery_status, StatusCode::SERVICE_UNAVAILABLE);
        // `fx.state` also has no ProxyService, and "Proxy service is
        // unavailable" is ALSO a 503 — so the status alone cannot distinguish
        // "failed closed on the age gate" from "fell through the age gate and
        // then tripped over the missing proxy". Assert the structured body,
        // which only the fail-closed seam produces.
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&delivery_body).unwrap()["error"],
            "age_gate_unavailable",
            "delivery must fail closed ON THE AGE GATE, before proxy construction"
        );
        let repo = resolve_vscode_repo(&fx.pool, &fx.repo_key).await.unwrap();
        let mut metadata = gallery_extension_response(serde_json::json!([{
            "version": "1.0.0",
            "lastUpdated": "2024-01-01T00:00:00Z"
        }]));
        let metadata_error = filter_gallery_response_age_gate(&fx.state, &repo, &mut metadata)
            .await
            .expect_err("configured gallery metadata cannot fail open without the service");
        assert_eq!(metadata_error.status(), StatusCode::SERVICE_UNAVAILABLE);
        fx.teardown().await;
    }

    #[test]
    fn gallery_manifest_uses_vscode_resource_wire_shape() {
        let base_url = RequestBaseUrl("https://ak.example".to_string());
        let manifest = build_gallery_manifest(&base_url, "extensions");
        assert_eq!(manifest["resources"][0]["type"], "ExtensionQueryService");
        assert_eq!(
            manifest["resources"][0]["id"],
            "https://ak.example/vscode/extensions/gallery/extensionquery"
        );
        assert_eq!(
            manifest["resources"][1]["type"],
            "ExtensionLatestVersionUriTemplate"
        );
        assert_eq!(
            manifest["resources"][1]["id"],
            "https://ak.example/vscode/extensions/gallery/{publisher}/{name}/latest"
        );
        assert_eq!(
            manifest["resources"][2]["id"],
            "https://ak.example/vscode/extensions/item?itemName={publisher}.{name}"
        );
        assert_eq!(manifest["version"], "");
        assert!(manifest["resources"][0].get("url").is_none());
        let query = &manifest["capabilities"]["extensionQuery"];
        assert_eq!(
            query["filtering"],
            serde_json::json!([
                { "name": "Tag", "value": 1 },
                { "name": "ExtensionId", "value": 4 },
                { "name": "Category", "value": 5 },
                { "name": "ExtensionName", "value": 7 },
                { "name": "Target", "value": 8 },
                { "name": "Featured", "value": 9 },
                { "name": "SearchText", "value": 10 },
                { "name": "ExcludeWithFlags", "value": 12 }
            ])
        );
        assert_eq!(
            query["sorting"],
            serde_json::json!([
                { "name": "NoneOrRelevance", "value": 0 },
                { "name": "LastUpdatedDate", "value": 1 },
                { "name": "Title", "value": 2 },
                { "name": "PublisherName", "value": 3 },
                { "name": "InstallCount", "value": 4 },
                { "name": "AverageRating", "value": 6 },
                { "name": "PublishedDate", "value": 10 },
                { "name": "WeightedRating", "value": 12 }
            ])
        );
        assert_eq!(
            query["flags"].as_array().unwrap()[11],
            serde_json::json!({ "name": "Unpublished", "value": 4096 })
        );
        assert_eq!(
            query["flags"].as_array().unwrap()[13],
            serde_json::json!({
                "name": "IncludeLatestPrereleaseAndStableVersionOnly",
                "value": 65536
            })
        );
    }

    #[test]
    fn gallery_manifest_encodes_repo_key_in_every_resource_url() {
        let manifest = build_gallery_manifest(
            &RequestBaseUrl("https://ak.example".to_string()),
            "team/extensions",
        );
        for resource in manifest["resources"].as_array().unwrap() {
            assert!(resource["id"]
                .as_str()
                .unwrap()
                .contains("team%2Fextensions"));
        }
    }

    #[test]
    fn gallery_manifest_ignores_forged_forwarded_host() {
        let mut headers = HeaderMap::new();
        headers.insert("host", "registry.example".parse().unwrap());
        headers.insert("x-forwarded-host", "evil.example".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        let base_url = gallery_response_base_url(&headers);
        let manifest = build_gallery_manifest(&base_url, "extensions");
        for resource in manifest["resources"].as_array().unwrap() {
            let id = resource["id"].as_str().unwrap();
            assert!(id.starts_with("https://registry.example/"), "{id}");
            assert!(!id.contains("evil.example"), "{id}");
        }
    }

    #[test]
    fn legacy_download_upstream_path_validates_then_percent_encodes() {
        assert_eq!(
            legacy_download_upstream_path("Publisher", "my-extension", "1.0.0+build").unwrap(),
            "extensions/Publisher/my-extension/1.0.0%2Bbuild/download"
        );
        // #4365 item 3: none of these is a gallery coordinate character.
        for (publisher, name, version) in [
            ("bad?publisher", "extension", "1.0.0"),
            ("Publisher Name", "extension", "1.0.0"),
            ("publisher", "extension;jsessionid=1", "1.0.0"),
            ("publisher", "extension", "1.0.0%zz"),
        ] {
            assert!(
                legacy_download_upstream_path(publisher, name, version).is_err(),
                "{publisher}/{name}/{version}"
            );
        }
    }

    #[test]
    fn openvsx_asset_url_uses_gallery_adapter_sibling_and_platform() {
        assert_eq!(
            openvsx_asset_url(
                "https://open-vsx.example/vscode/gallery",
                "publisher",
                "extension",
                "1.2.3",
                "README.md",
                "linux-x64",
            )
            .unwrap(),
            "https://open-vsx.example/vscode/asset/publisher/extension/1.2.3/README.md?targetPlatform=linux-x64"
        );
        assert!(openvsx_asset_url(
            "https://open-vsx.example/not-gallery",
            "publisher",
            "extension",
            "1.2.3",
            "README.md",
            "universal",
        )
        .is_err());
    }

    #[test]
    fn malformed_gallery_extension_cannot_leave_upstream_assets_in_response() {
        let mut malformed = serde_json::json!({
            "results": [{ "extensions": [{
                "publisher": { "publisherName": "publisher" },
                "extensionName": "extension",
                "versions": [{ "assetUri": "https://upstream.example/assets" }]
            }] }]
        });
        assert!(rewrite_gallery_asset_urls(
            &mut malformed,
            &RequestBaseUrl("https://ak.example".to_string()),
            "extensions",
        )
        .is_err());
    }

    #[test]
    fn gallery_rewrite_preserves_null_asset_references() {
        let mut response = serde_json::json!({
            "results": [{ "extensions": [{
                "publisher": { "publisherName": "publisher" },
                "extensionName": "extension",
                "versions": [{
                    "version": "1.2.3",
                    "targetPlatform": "universal",
                    "assetUri": null,
                    "fallbackAssetUri": null,
                    "files": [{
                        "assetType": "Microsoft.VisualStudio.Code.Manifest",
                        "source": "https://upstream.example/manifest"
                    }]
                }]
            }] }]
        });

        rewrite_gallery_asset_urls(
            &mut response,
            &RequestBaseUrl("https://ak.example".to_string()),
            "extensions",
        )
        .unwrap();

        let version = &response["results"][0]["extensions"][0]["versions"][0];
        assert!(version["assetUri"].is_null());
        assert!(version["fallbackAssetUri"].is_null());
        assert_eq!(
            version["files"][0]["source"],
            "https://ak.example/vscode/extensions/asset/publisher/extension/1.2.3/universal/Microsoft.VisualStudio.Code.Manifest"
        );
    }

    #[test]
    fn gallery_rewrite_rejects_non_string_non_null_asset_references() {
        for malformed_value in [serde_json::json!({}), serde_json::json!(1)] {
            for field in ["assetUri", "fallbackAssetUri"] {
                let mut response = serde_json::json!({
                    "results": [{ "extensions": [{
                        "publisher": { "publisherName": "publisher" },
                        "extensionName": "extension",
                        "versions": [{
                            "version": "1.2.3",
                            "targetPlatform": "universal",
                            (field): malformed_value.clone(),
                        }]
                    }] }]
                });

                let error = rewrite_gallery_asset_urls(
                    &mut response,
                    &RequestBaseUrl("https://ak.example".to_string()),
                    "extensions",
                )
                .expect_err("non-string asset fields must fail closed");
                assert_eq!(error.status(), StatusCode::BAD_GATEWAY, "{field}");
            }
        }
    }

    #[test]
    fn gallery_rewrite_rejects_unsafe_upstream_coordinates() {
        let mut response = serde_json::json!({
            "results": [{ "extensions": [{
                "publisher": { "publisherName": "publisher" },
                "extensionName": "extension",
                "versions": [{
                    "version": "1.2.3",
                    "targetPlatform": "../other-platform",
                    "assetUri": "https://upstream.example/assets"
                }]
            }] }]
        });

        assert!(rewrite_gallery_asset_urls(
            &mut response,
            &RequestBaseUrl("https://ak.example".to_string()),
            "extensions",
        )
        .is_err());
    }

    #[test]
    fn gallery_path_segments_reject_url_and_cache_key_escapes() {
        for value in ["", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a\u{7f}b"] {
            assert!(!is_safe_gallery_segment(value), "{value:?}");
        }
        assert!(is_safe_gallery_segment(
            "Microsoft.VisualStudio.Services.VSIXPackage"
        ));
        assert!(is_safe_gallery_segment("linux-x64"));
        // #4365 item 3: a client-sent coordinate also refuses what the shared
        // client-path rule refuses; a valid escape is still a coordinate.
        for value in ["a;b", "a%", "a%zz", "a b", "a\tb", "a?b"] {
            assert!(!is_safe_gallery_request_segment(value), "{value:?}");
        }
        for value in [
            "Microsoft.VisualStudio.Services.VSIXPackage",
            "1.0.0+build",
            "a%2Bb",
        ] {
            assert!(is_safe_gallery_request_segment(value), "{value:?}");
        }
        // A coordinate is also a cache-path component, and a component past the
        // filesystem name limit is a storage error waiting to happen.
        assert!(is_safe_gallery_segment(&"x".repeat(255)));
        assert!(!is_safe_gallery_segment(&"x".repeat(256)));
        assert!(is_safe_target_platform("linux-x64"));
        assert!(is_safe_target_platform("future.web-2"));
        assert!(!is_safe_target_platform("Linux-X64"));
        assert!(!is_safe_target_platform("linux_x64"));
        assert!(!is_safe_target_platform(&"x".repeat(65)));
    }

    #[test]
    fn gallery_metadata_cap_charges_the_full_parse_and_serialize_working_set() {
        assert_eq!(
            GALLERY_METADATA_MAX_BYTES,
            2 * 1024 * 1024,
            "gallery responses use the conservative gallery-specific wire cap"
        );
        assert_eq!(
            GALLERY_METADATA_BUDGET_MULTIPLE, 10,
            "wire buffer + parsed serde_json tree + serialized response, measured \
             at up to 9.24x on real Open VSX responses (#3914)"
        );
        assert_eq!(
            GALLERY_METADATA_BUDGET_RESERVATION_BYTES,
            GALLERY_METADATA_MAX_BYTES * GALLERY_METADATA_BUDGET_MULTIPLE
        );
        assert_eq!(GALLERY_METADATA_BUDGET_RESERVATION_BYTES, 20 * 1024 * 1024);
        let gallery_share = proxy_helpers::metadata_sub_budget_bytes(
            GALLERY_METADATA_BUDGET_FAMILY,
            None,
            proxy_helpers::DEFAULT_PROXY_METADATA_BUDGET_BYTES,
        );
        assert_eq!(
            gallery_share / GALLERY_METADATA_BUDGET_RESERVATION_BYTES,
            19,
            "the default gallery sub-budget admits 19 cap-sized gallery queries at once (#3914)"
        );

        let budget =
            proxy_helpers::ProxyMetadataBudget::new(GALLERY_METADATA_BUDGET_RESERVATION_BYTES * 2);
        let first = budget
            .try_reserve(GALLERY_METADATA_BUDGET_RESERVATION_BYTES)
            .expect("first gallery working set fits");
        let second = budget
            .try_reserve(GALLERY_METADATA_BUDGET_RESERVATION_BYTES)
            .expect("second gallery working set fits");
        assert!(
            budget
                .try_reserve(GALLERY_METADATA_BUDGET_RESERVATION_BYTES)
                .is_none(),
            "a third concurrent parsed gallery response exceeds its reserved working-set budget"
        );
        drop((first, second));
    }

    /// The skeleton is the one gallery document sized by an extension's release
    /// history, so its cap, its reservation multiple, and the per-channel
    /// selection bound are pinned together: relaxing any one of them alone
    /// reopens the unbounded-history path this design closed.
    #[test]
    fn gallery_skeleton_bounds_are_pinned_to_the_measured_worst_case() {
        assert_eq!(
            GALLERY_SKELETON_MAX_BYTES,
            16 * 1024 * 1024,
            "the skeleton cap admits the measured 9.95 MiB worst-case version history"
        );
        assert_eq!(
            GALLERY_SKELETON_BUDGET_MULTIPLE, 4,
            "wire buffer, serde's full property materialization, and the retained projection"
        );
        assert_eq!(
            GALLERY_SKELETON_BUDGET_RESERVATION_BYTES,
            GALLERY_SKELETON_MAX_BYTES * GALLERY_SKELETON_BUDGET_MULTIPLE
        );
        assert_eq!(GALLERY_SKELETON_BUDGET_RESERVATION_BYTES, 64 * 1024 * 1024);
        assert_eq!(GALLERY_VERSIONS_PER_CHANNEL, 30);
        assert_eq!(GALLERY_COMPOSITION_CONCURRENCY, 4);
        assert_eq!(
            GALLERY_SKELETON_QUERY_FLAGS, 17,
            "IncludeVersions | IncludeVersionProperties: lastUpdated plus PreRelease/Engine"
        );
        assert_eq!(GALLERY_LATEST_VERSION_QUERY_FLAGS, 1023);
        assert_eq!(
            GALLERY_EXACT_VERSION_QUERY_FLAGS, 1,
            "the per-gated-download lookup asks for nothing it does not read"
        );
    }

    /// Concurrency bounds simultaneity; these bound TOTAL work and total
    /// resident bytes for one composed response. Both are load-bearing: a 1 MiB
    /// client body can name tens of thousands of identities.
    #[test]
    fn gallery_composition_bounds_total_work_and_resident_bytes() {
        assert_eq!(GALLERY_COMPOSED_IDENTITY_CAP, 50);
        assert_eq!(GALLERY_COMPOSED_EXTENSION_BYTES, 512 * 1024);
        assert_eq!(GALLERY_COMPOSED_QUALIFIER_CAP, 8);
        assert_eq!(
            GALLERY_COMPOSITION_BUDGET_RESERVATION_BYTES,
            GALLERY_COMPOSED_IDENTITY_CAP * GALLERY_COMPOSED_EXTENSION_BYTES * 2
        );
        assert_eq!(
            proxy_helpers::DEFAULT_PROXY_METADATA_BUDGET_BYTES
                / GALLERY_COMPOSITION_BUDGET_RESERVATION_BYTES,
            20,
            "the default shared budget admits at most 20 concurrent composed responses"
        );
        // The accumulation phase is bounded by admission rather than by bytes,
        // so its worst case must be stated in bytes here instead.
        assert_eq!(GALLERY_COMPOSITION_ADMISSION, 20);
        assert_eq!(
            GALLERY_COMPOSITION_ADMISSION
                * GALLERY_COMPOSED_IDENTITY_CAP
                * GALLERY_COMPOSED_EXTENSION_BYTES,
            500 * 1024 * 1024,
            "concurrent composed pages accumulate at most 500 MiB before any is charged"
        );

        let page_size = |value: serde_json::Value| {
            gallery_composed_identity_limit(
                &serde_json::from_value::<GalleryQueryRequest>(value).expect("query parses"),
            )
        };
        assert_eq!(
            page_size(serde_json::json!({ "filters": [{ "pageSize": 10 }], "flags": 1 })),
            10,
            "a client that asked for ten extensions gets ten"
        );
        assert_eq!(
            page_size(serde_json::json!({ "filters": [{ "pageSize": 5000 }], "flags": 1 })),
            GALLERY_COMPOSED_IDENTITY_CAP
        );
        assert_eq!(
            page_size(serde_json::json!({ "filters": [{ "pageSize": 0 }], "flags": 1 })),
            1
        );
        assert_eq!(
            page_size(serde_json::json!({ "filters": [{}], "flags": 1 })),
            GALLERY_COMPOSED_IDENTITY_CAP
        );
    }

    #[test]
    fn gallery_composition_only_claims_pure_identity_version_queries() {
        let request = |body: serde_json::Value| {
            serde_json::from_value::<GalleryQueryRequest>(body).expect("query parses")
        };
        let names = |criteria: &[GalleryCriterion]| {
            criteria
                .iter()
                .map(|criterion| (criterion.filter_type, criterion.value.clone()))
                .collect::<Vec<_>>()
        };

        // The VSCodium update follow-up, in the shape VS Code really sends it:
        // identity selectors interleaved with Target/ExcludeWithFlags
        // qualifiers.
        let composition = gallery_composable_criteria(&request(serde_json::json!({
            "filters": [{ "criteria": [
                { "filterType": 8, "value": "Microsoft.VisualStudio.Code" },
                { "filterType": 7, "value": "redhat.vscode-yaml" },
                { "filterType": 4, "value": "guid-1" },
                { "filterType": 7, "value": "redhat.vscode-yaml" },
                { "filterType": 12, "value": "4096" }
            ]}],
            "flags": 439
        })))
        .expect("pure-identity version query composes");
        assert_eq!(
            names(composition.identities.as_slice()),
            vec![
                (7, "redhat.vscode-yaml".to_string()),
                (4, "guid-1".to_string())
            ],
            "client order is preserved and repeated identities collapse"
        );
        assert_eq!(
            names(composition.qualifiers.as_slice()),
            vec![
                (8, "Microsoft.VisualStudio.Code".to_string()),
                (12, "4096".to_string())
            ],
            "qualifiers do not select an extension, so they are carried, not counted"
        );

        // The identity list is truncated to the client's page, never refused.
        let paged = gallery_composable_criteria(&request(serde_json::json!({
            "filters": [{
                "criteria": [
                    { "filterType": 7, "value": "a.a" },
                    { "filterType": 7, "value": "b.b" },
                    { "filterType": 7, "value": "c.c" }
                ],
                "pageSize": 2
            }],
            "flags": 439
        })))
        .expect("a paged identity query still composes");
        assert_eq!(
            names(paged.identities.as_slice()),
            vec![(7, "a.a".to_string()), (7, "b.b".to_string())]
        );

        let mut too_many_qualifiers = serde_json::json!({
            "filters": [{ "criteria": [] }],
            "flags": 439
        });
        let mut criteria = (0..=GALLERY_COMPOSED_QUALIFIER_CAP)
            .map(|index| serde_json::json!({ "filterType": 12, "value": index.to_string() }))
            .collect::<Vec<_>>();
        criteria.push(serde_json::json!({ "filterType": 7, "value": "a.b" }));
        too_many_qualifiers["filters"][0]["criteria"] = serde_json::Value::Array(criteria);

        for (case, body) in [
            (
                "search text is not an identity",
                serde_json::json!({
                    "filters": [{ "criteria": [{ "filterType": 10, "value": "yaml" }]}],
                    "flags": 439
                }),
            ),
            (
                "no IncludeVersions leaves nothing to bound",
                serde_json::json!({
                    "filters": [{ "criteria": [{ "filterType": 7, "value": "a.b" }]}],
                    "flags": 438
                }),
            ),
            (
                "IncludeLatestVersionOnly is already bounded upstream",
                serde_json::json!({
                    "filters": [{ "criteria": [{ "filterType": 7, "value": "a.b" }]}],
                    "flags": 951
                }),
            ),
            (
                "an empty identity cannot address an extension",
                serde_json::json!({
                    "filters": [{ "criteria": [{ "filterType": 7, "value": "" }]}],
                    "flags": 439
                }),
            ),
            (
                "no criteria at all",
                serde_json::json!({ "filters": [], "flags": 439 }),
            ),
            (
                // Qualifiers are replayed on every sub-query and each one
                // changes what upstream resolves, so a list too long to replay
                // falls back to passthrough rather than being truncated.
                "more qualifiers than one composed query may replay",
                too_many_qualifiers,
            ),
        ] {
            assert!(
                gallery_composable_criteria(&request(body)).is_none(),
                "{case}"
            );
        }
    }

    /// The identity [`skeleton_wire_versions`] attributes its versions to.
    const SKELETON_PACKAGE: &str = "redhat.vscode-yaml";

    /// Build a skeleton wire document with one version per `(version,
    /// platform, prerelease)` triple, newest first, as Open VSX returns it.
    fn skeleton_wire_versions(entries: &[(&str, Option<&str>, bool)]) -> serde_json::Value {
        skeleton_wire_versions_for("RedHat", "VSCode-YAML", entries)
    }

    fn skeleton_wire_versions_for(
        publisher: &str,
        name: &str,
        entries: &[(&str, Option<&str>, bool)],
    ) -> serde_json::Value {
        let versions = entries
            .iter()
            .map(|(version, platform, prerelease)| {
                let mut entry = serde_json::json!({
                    "version": version,
                    "lastUpdated": "2024-01-02T03:04:05Z",
                    "properties": [
                        { "key": GALLERY_PRERELEASE_PROPERTY, "value": prerelease.to_string() },
                        { "key": GALLERY_ENGINE_PROPERTY, "value": "^1.90.0" },
                        { "key": "Microsoft.VisualStudio.Services.Links.Source", "value": "https://upstream.example/src" }
                    ],
                    "assetUri": serde_json::Value::Null,
                    "fallbackAssetUri": serde_json::Value::Null,
                    "files": serde_json::Value::Null,
                });
                if let Some(platform) = platform {
                    entry["targetPlatform"] = serde_json::json!(platform);
                }
                entry
            })
            .collect::<Vec<_>>();
        let mut document = serde_json::json!({
            "results": [{ "extensions": [{
                "publisher": { "publisherName": publisher },
                "extensionName": name,
                "versions": []
            }] }]
        });
        document["results"][0]["extensions"][0]["versions"] = serde_json::Value::Array(versions);
        document
    }

    fn parse_skeleton(entries: &[(&str, Option<&str>, bool)]) -> Vec<GallerySkeletonVersion> {
        let document: GallerySkeletonWireDocument =
            serde_json::from_value(skeleton_wire_versions(entries)).expect("skeleton parses");
        gallery_skeleton_versions(document, SKELETON_PACKAGE)
    }

    #[test]
    fn gallery_skeleton_keeps_only_the_fields_synthesis_needs() {
        let parsed = parse_skeleton(&[("2.0.0", Some("LINUX-X64"), true), ("1.0.0", None, false)]);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].version, "2.0.0");
        assert_eq!(parsed[0].target_platform, "linux-x64");
        assert!(parsed[0].prerelease);
        assert_eq!(parsed[0].engine.as_deref(), Some("^1.90.0"));
        assert!(parsed[0].last_updated.is_some());
        // An absent targetPlatform is the universal build, not a missing one.
        assert_eq!(parsed[1].target_platform, DEFAULT_TARGET_PLATFORM);
        assert!(!parsed[1].prerelease);

        // A coordinate that would escape a path segment is dropped, not fatal:
        // one bad entry in a 12,592-version history must not take the whole
        // extension offline for search AND /latest.
        let mixed = parse_skeleton(&[
            ("1.0.0", Some("../escape"), false),
            ("1.0.0", Some("linux-x64"), false),
        ]);
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed[0].target_platform, "linux-x64");
    }

    /// A version list is only evidence about the extension it belongs to.
    /// Upstream may answer a single-identity lookup with a page that names
    /// others; borrowing their publish times would let a gated download for one
    /// extension inherit another's age.
    #[test]
    fn gallery_skeleton_ignores_versions_of_other_extensions() {
        let mut document =
            skeleton_wire_versions_for("Someone", "Else", &[("9.9.9", Some("linux-x64"), false)]);
        let wanted = skeleton_wire_versions(&[("1.0.0", Some("linux-x64"), false)]);
        document["results"][0]["extensions"]
            .as_array_mut()
            .unwrap()
            .push(wanted["results"][0]["extensions"][0].clone());

        let parsed: GallerySkeletonWireDocument =
            serde_json::from_value(document).expect("skeleton parses");
        let versions = gallery_skeleton_versions(parsed, SKELETON_PACKAGE);
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "1.0.0");
    }

    #[test]
    fn gallery_selection_orders_by_publish_time_not_upstream_position() {
        let selected = select_bounded_gallery_versions(vec![
            skeleton_version("1.0.0", Some("linux-x64"), Some("2024-01-01T00:00:00Z")),
            skeleton_version("3.0.0", Some("linux-x64"), None),
            skeleton_version("2.0.0", Some("linux-x64"), Some("2025-01-01T00:00:00Z")),
            skeleton_version("2.0.0", Some("linux-x64"), Some("2025-01-01T00:00:00Z")),
        ]);
        assert_eq!(
            selected
                .iter()
                .map(|version| version.version.as_str())
                .collect::<Vec<_>>(),
            vec!["2.0.0", "1.0.0", "3.0.0"],
            "newest first, undated last, and a coordinate listed twice spends one slot"
        );
    }

    #[test]
    fn gallery_selection_is_bounded_per_platform_and_channel() {
        let prerelease_versions = (0..GALLERY_VERSIONS_PER_CHANNEL + 5)
            .map(|index| format!("2.0.{index}"))
            .collect::<Vec<_>>();
        let mut entries = Vec::new();
        for version in &prerelease_versions {
            entries.push((version.as_str(), Some("linux-x64"), true));
            entries.push((version.as_str(), Some("win32-x64"), true));
        }
        // The one stable build sits below every pre-release, exactly like
        // rust-analyzer's newest stable at index 10,970 of 12,592.
        entries.push(("1.0.0", Some("linux-x64"), false));

        let selected = select_bounded_gallery_versions(parse_skeleton(&entries));
        let linux_prerelease = selected
            .iter()
            .filter(|version| version.target_platform == "linux-x64" && version.prerelease)
            .collect::<Vec<_>>();
        assert_eq!(linux_prerelease.len(), GALLERY_VERSIONS_PER_CHANNEL);
        assert_eq!(
            linux_prerelease[0].version, "2.0.0",
            "upstream newest-first order is preserved"
        );
        assert_eq!(
            selected
                .iter()
                .filter(|version| version.target_platform == "win32-x64")
                .count(),
            GALLERY_VERSIONS_PER_CHANNEL
        );
        assert!(
            selected
                .iter()
                .any(|version| version.version == "1.0.0" && !version.prerelease),
            "bucketing by channel keeps the stable build a positional cut would lose"
        );
    }

    #[test]
    fn gallery_synthesis_owns_every_asset_reference_it_emits() {
        let base_url = RequestBaseUrl("https://ak.example".to_string());
        let parsed = parse_skeleton(&[("1.2.3", Some("linux-x64"), true), ("1.0.0", None, false)]);
        let platform_base = gallery_version_asset_base(
            &base_url,
            "extensions",
            "RedHat",
            "VSCode-YAML",
            "1.2.3",
            "linux-x64",
        )
        .unwrap();
        let synthesized = synthesize_gallery_version(&parsed[0], &platform_base, 1023);
        assert_eq!(
            synthesized["assetUri"],
            "https://ak.example/vscode/extensions/asset/RedHat/VSCode-YAML/1.2.3/linux-x64"
        );
        assert_eq!(synthesized["fallbackAssetUri"], synthesized["assetUri"]);
        assert_eq!(synthesized["targetPlatform"], "linux-x64");
        assert_eq!(
            synthesized["properties"],
            serde_json::json!([
                { "key": GALLERY_PRERELEASE_PROPERTY, "value": "true" },
                { "key": GALLERY_ENGINE_PROPERTY, "value": "^1.90.0" }
            ]),
            "only the two properties that decide channel and engine survive"
        );
        // VS Code filters `files` BEFORE it consults `assetUri`, so a version
        // without a file list is not installable however correct its URI is.
        let files = synthesized["files"].as_array().expect("synthesized files");
        assert_eq!(files.len(), GALLERY_SYNTHESIZED_ASSET_TYPES.len());
        assert_eq!(
            files[0],
            serde_json::json!({
                "assetType": "Microsoft.VisualStudio.Services.VSIXPackage",
                "source": format!("{platform_base}/Microsoft.VisualStudio.Services.VSIXPackage"),
            })
        );

        // Asset metadata mirrors what the client asked for, exactly as upstream
        // would have answered a query without those flags.
        let bare = synthesize_gallery_version(&parsed[0], &platform_base, 1);
        for field in ["assetUri", "fallbackAssetUri", "files"] {
            assert!(bare.get(field).is_none(), "{field}");
        }

        let universal_base = gallery_version_asset_base(
            &base_url,
            "extensions",
            "RedHat",
            "VSCode-YAML",
            "1.0.0",
            DEFAULT_TARGET_PLATFORM,
        )
        .unwrap();
        let universal = synthesize_gallery_version(&parsed[1], &universal_base, 1023);
        assert!(
            universal.get("targetPlatform").is_none(),
            "a universal build keeps upstream's own omitted-platform shape"
        );
        assert_eq!(
            universal["properties"],
            serde_json::json!([{ "key": GALLERY_ENGINE_PROPERTY, "value": "^1.90.0" }])
        );
    }

    #[test]
    fn gallery_results_envelope_counts_what_it_carries() {
        let composed =
            gallery_results_envelope(vec![serde_json::json!({ "extensionName": "a" })], None);
        assert_eq!(
            composed["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"],
            1
        );
        assert_eq!(
            composed["results"][0]["extensions"][0]["extensionName"],
            "a"
        );

        // An upstream page already counted every page of the query. Replacing
        // that with the composed page length would tell a paging client it had
        // reached the end.
        let upstream = gallery_results_envelope(
            vec![serde_json::json!({ "extensionName": "a" })],
            Some(serde_json::json!([{
                "metadataType": "ResultCount",
                "metadataItems": [{ "name": "TotalCount", "count": 4096 }]
            }])),
        );
        assert_eq!(
            upstream["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"],
            4096
        );
    }

    #[test]
    fn gallery_query_flag_rewrite_refuses_a_body_it_cannot_reshape() {
        let versions_and_latest_only = 1 | 512;
        let rewritten = gallery_query_with_flags(
            &Bytes::from_static(b"{\"filters\":[],\"flags\":439,\"assetTypes\":[\"x\"]}"),
            versions_and_latest_only,
        )
        .expect("an object body is reshaped in place");
        let rewritten: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(rewritten["flags"], versions_and_latest_only);
        assert_eq!(
            rewritten["assetTypes"][0], "x",
            "every other field the client sent is preserved"
        );

        // A body that is valid JSON but not an object has no `flags` member to
        // rewrite, and one that is not JSON at all never had one.
        assert!(gallery_query_with_flags(&Bytes::from_static(b"[1,2]"), 1).is_none());
        assert!(gallery_query_with_flags(&Bytes::from_static(b"nope"), 1).is_none());
        assert_eq!(
            gallery_query_flags(&Bytes::from_static(b"{\"flags\":439}")),
            Some(439)
        );
        assert!(gallery_query_flags(&Bytes::from_static(b"{}")).is_none());
    }

    #[tokio::test]
    async fn gallery_extensionquery_rejects_oversized_body_before_database_work() {
        use crate::api::handlers::test_db_helpers as tdh;

        let state = tdh::build_state(tdh::lazy_pool(), "/tmp/vscode-gallery-body-limit");
        let app = tdh::router_anon(super::router(), state);
        let (status, _) = tdh::send(
            app,
            tdh::post(
                "/any/gallery/extensionquery".to_string(),
                "application/json",
                Bytes::from(vec![b'x'; GALLERY_QUERY_BODY_MAX_BYTES + 1]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn gallery_extensionquery_rejects_malformed_client_json_without_proxying() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        // `expect(0)` is what makes the `without_proxying` half of this test's
        // name an assertion rather than a claim: without it a 400 produced
        // AFTER an upstream round-trip would still be green.
        Mock::given(any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        // Gallery endpoints require a gallery-root upstream even though this
        // malformed body must be rejected before any upstream request.
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, _) = tdh::send(
            app,
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"not-json"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        drop(server);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn gallery_routes_reject_a_private_repository_of_every_served_type() {
        use crate::api::handlers::test_db_helpers as tdh;

        // Both types are served now, so only the public-only gate refuses them.
        for repo_type in ["local", "virtual"] {
            let Some(fx) = tdh::Fixture::setup(repo_type, "vscode").await else {
                return;
            };
            for request in [
                tdh::get(format!("/{}/gallery/manifest", fx.repo_key)),
                tdh::post(
                    format!("/{}/gallery/extensionquery", fx.repo_key),
                    "application/json",
                    Bytes::from_static(b"{}"),
                ),
            ] {
                let app = fx.router_anon(super::router());
                let (status, _) = tdh::send(app, request).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{repo_type}");
            }
            fx.teardown().await;
        }
    }

    #[tokio::test]
    async fn gallery_routes_reject_private_remote_even_for_authenticated_reader() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        sqlx::query("UPDATE repositories SET is_public = false WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("make Remote gallery repository private");

        // Exercise the production routing stack with a real bearer for a
        // repository member. Visibility middleware permits this authenticated
        // private read, so the assertion proves the gallery's own public-Remote
        // capability gate still rejects every new route before proxy/cache work.
        let bearer = tdh::bearer_for(&fx.state, fx.user_id).await;
        let app = crate::api::routes::create_router(fx.state.clone());
        for mut request in [
            tdh::get(format!("/vscode/{}/gallery/manifest", fx.repo_key)),
            tdh::post(
                format!("/vscode/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{}"),
            ),
            tdh::get(format!(
                "/vscode/{}/gallery/publisher/extension/latest",
                fx.repo_key
            )),
            tdh::get(format!(
                "/vscode/{}/gallery/vscode/publisher/extension/latest",
                fx.repo_key
            )),
            tdh::get(format!(
                "/vscode/{}/gallery/publishers/publisher/vsextensions/extension/1.2.3/vspackage",
                fx.repo_key
            )),
            tdh::get(format!(
                "/vscode/{}/asset/publisher/extension/1.2.3/universal/vspackage",
                fx.repo_key
            )),
            tdh::get(format!("/vscode/{}/item", fx.repo_key)),
        ] {
            request.headers_mut().insert(
                "authorization",
                bearer
                    .parse::<axum::http::HeaderValue>()
                    .expect("valid bearer header"),
            );
            let (status, body) = tdh::send(app.clone(), request).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "private Remote gallery route is forbidden by the public-only contract"
            );
            assert!(!String::from_utf8_lossy(&body).contains("prototype"));
        }
        fx.teardown().await;
    }

    /// #3813: an `internal` repository is still refused, and the refusal says
    /// `internal`.
    ///
    /// The gate read the deprecated `is_public` mirror, so every non-public
    /// state was reported as "private". For an internal repository that is
    /// doubly wrong: it names a state the repository is not in, and it points
    /// the operator at a remedy that cannot work, since a gallery client
    /// presents no credential and no grant would help. The decision itself is
    /// unchanged — `allows_anonymous_read()` refuses `internal` exactly as
    /// `is_public = false` did — which is why the status assertion below is the
    /// same one the private test makes.
    #[tokio::test]
    async fn gallery_routes_reject_internal_remote_and_name_the_state() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        sqlx::query("UPDATE repositories SET visibility = 'internal' WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("make Remote gallery repository internal");

        let bearer = tdh::bearer_for(&fx.state, fx.user_id).await;
        let app = crate::api::routes::create_router(fx.state.clone());
        let mut request = tdh::get(format!("/vscode/{}/gallery/manifest", fx.repo_key));
        request.headers_mut().insert(
            "authorization",
            bearer
                .parse::<axum::http::HeaderValue>()
                .expect("valid bearer header"),
        );
        let (status, body) = tdh::send(app, request).await;
        fx.teardown().await;

        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "internal must be refused by the public-only gallery contract, \
             exactly as private is"
        );
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("is internal"),
            "the refusal must name the repository's actual visibility, got: {text}"
        );
        assert!(
            !text.contains("is private"),
            "an internal repository must not be described as private: {text}"
        );
    }

    #[tokio::test]
    async fn gallery_routes_reject_percent_decoded_unsafe_coordinates_before_proxying() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;

        // Axum extracts a decoded Path<String>, not a raw URL segment. Pin all
        // representative escapes at router level so none can reach upstream URL
        // or cache-key construction in gallery_asset/gallery_vspackage.
        for (case, uri) in [
            (
                "encoded slash on asset",
                format!(
                    "/{}/asset/publisher%2Fescape/extension/1.2.3/universal/vspackage",
                    fx.repo_key
                ),
            ),
            (
                "encoded dot segment on asset",
                format!(
                    "/{}/asset/publisher/extension/%2e%2e/universal/vspackage",
                    fx.repo_key
                ),
            ),
            (
                "encoded backslash on vspackage",
                format!(
                    "/{}/gallery/publishers/publisher/vsextensions/extension%5Cescape/1.2.3/vspackage",
                    fx.repo_key
                ),
            ),
            (
                "encoded control on vspackage",
                format!(
                    "/{}/gallery/publishers/publisher/vsextensions/extension/1.2.3%00/vspackage",
                    fx.repo_key
                ),
            ),
        ] {
            let (status, _) = tdh::send(
                tdh::router_anon(super::router(), state.clone()),
                tdh::get(uri),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{case}");
        }
        // wiremock's expect(0) is the load-bearing proof that validation ran
        // before proxy/cache construction could issue an upstream request.
        drop(server);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn legacy_api_extensionquery_remains_distinct_from_gallery_gateway() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let app = fx.router_anon(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{}/api/extensionquery", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(serde_json::from_slice::<serde_json::Value>(&body)
            .unwrap()
            .get("results")
            .is_some());
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_openvsx_extensionquery_posts_and_rewrites_every_asset_url() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{body_json, header, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let query = serde_json::json!({"filters": [], "flags": 511});
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(header(
                "accept",
                "application/json;api-version=3.0-preview.1",
            ))
            .and(body_json(&query))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{
                    "extensions": [{
                        "publisher": { "publisherName": "publisher" },
                        "extensionName": "extension",
                        "unknownExtensionField": "preserved",
                        "versions": [{
                            "version": "1.2.3",
                            "targetPlatform": "linux-x64",
                            "assetUri": "https://upstream.example/assets",
                            "fallbackAssetUri": "https://cdn.example/assets",
                            "files": [{
                                "assetType": "README.md",
                                "source": "https://cdn.example/README.md",
                                "unknownFileField": true
                            }]
                        }]
                    }]
                }]
            })))
            .mount(&server)
            .await;

        let readme_bytes = b"# proxied readme\n";
        Mock::given(method("GET"))
            .and(path("/vscode/asset/publisher/extension/1.2.3/README.md"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(readme_bytes))
            .mount(&server)
            .await;

        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let app = tdh::router_anon(super::router(), state.clone());
        let mut request = tdh::post(
            format!("/{}/gallery/extensionquery", fx.repo_key),
            "application/json",
            Bytes::from(serde_json::to_vec(&query).unwrap()),
        );
        request
            .headers_mut()
            .insert("host", "registry.example".parse().expect("valid Host"));
        request.headers_mut().insert(
            "x-forwarded-host",
            "evil.example".parse().expect("valid forwarded host"),
        );
        request.headers_mut().insert(
            "x-forwarded-proto",
            "https".parse().expect("valid forwarded proto"),
        );
        let (status, body) = tdh::send(app, request).await;

        assert_eq!(status, StatusCode::OK, "gateway must return query result");
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let version = &response["results"][0]["extensions"][0]["versions"][0];
        let expected_base = format!(
            "https://registry.example/vscode/{}/asset/publisher/extension/1.2.3/linux-x64",
            fx.repo_key
        );
        assert_eq!(version["assetUri"], expected_base);
        assert_eq!(version["fallbackAssetUri"], expected_base);
        assert_eq!(
            version["files"][0]["source"],
            format!("{expected_base}/README.md")
        );
        assert_eq!(version["files"][0]["unknownFileField"], true);
        assert_eq!(
            response["results"][0]["extensions"][0]["unknownExtensionField"],
            "preserved"
        );
        assert!(!body
            .windows(b"upstream.example".len())
            .any(|w| w == b"upstream.example"));
        assert!(!body
            .windows(b"cdn.example".len())
            .any(|w| w == b"cdn.example"));
        assert!(!body
            .windows(b"evil.example".len())
            .any(|w| w == b"evil.example"));

        // VS Code composes normal resources as `assetUri + '/' + assetType`.
        // A trailing slash in our base would make this `//README.md` and miss
        // the route, so execute the composed path through the real router.
        let composed = format!("{}/README.md", version["assetUri"].as_str().unwrap());
        let composed_url = reqwest::Url::parse(&composed).unwrap();
        // This unit test exercises the VS Code subrouter directly; production
        // mounts it at `/vscode`, so remove that outer mount before dispatch.
        let subrouter_path = composed_url.path().strip_prefix("/vscode").unwrap();
        let (asset_status, asset_body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(subrouter_path.to_string()),
        )
        .await;
        assert_eq!(asset_status, StatusCode::OK);
        assert_eq!(&asset_body[..], readme_bytes);
        fx.teardown().await;
    }

    /// The single-identity `extensionquery` wire shape AK issues on a client's
    /// behalf, restated here independently of the production builder.
    fn expected_single_id_query(value: &str, flags: u32) -> serde_json::Value {
        expected_qualified_id_query(value, &[], flags)
    }

    /// [`expected_single_id_query`] with the client's own non-selecting
    /// criteria repeated after the identity, in that order.
    fn expected_qualified_id_query(
        value: &str,
        qualifiers: &[(u64, &str)],
        flags: u32,
    ) -> serde_json::Value {
        let mut criteria = vec![serde_json::json!({ "filterType": 7, "value": value })];
        criteria.extend(qualifiers.iter().map(
            |(filter_type, value)| serde_json::json!({ "filterType": filter_type, "value": value }),
        ));
        let mut query = serde_json::json!({
            "filters": [{
                "criteria": [],
                "pageNumber": 1,
                "pageSize": 1,
                "sortBy": 0,
                "sortOrder": 0,
            }],
            "flags": flags,
        });
        query["filters"][0]["criteria"] = serde_json::Value::Array(criteria);
        query
    }

    /// A client query naming extensions and asking for their whole version
    /// history — the VSCodium update follow-up shape.
    fn client_identity_query(values: &[&str], flags: u32) -> serde_json::Value {
        let criteria = values
            .iter()
            .map(|value| serde_json::json!({ "filterType": 7, "value": value }))
            .collect::<Vec<_>>();
        let mut filter = serde_json::json!({
            "criteria": [],
            "pageNumber": 1,
            "pageSize": 50,
            "sortBy": 0,
            "sortOrder": 0,
        });
        filter["criteria"] = serde_json::Value::Array(criteria);
        let mut query = serde_json::json!({ "filters": [], "flags": flags });
        query["filters"] = serde_json::Value::Array(vec![filter]);
        query
    }

    /// One extension as an `IncludeLatestVersionOnly` detail query returns it:
    /// a full envelope plus its latest-per-platform versions, each carrying the
    /// upstream delivery URLs the gateway must rewrite. Entries are
    /// `(version, targetPlatform, lastUpdated)`.
    fn detail_query_response(
        publisher: &str,
        name: &str,
        versions: &[(&str, &str, &str)],
    ) -> serde_json::Value {
        let versions = versions
            .iter()
            .map(|(version, platform, last_updated)| {
                serde_json::json!({
                    "version": version,
                    "targetPlatform": platform,
                    "lastUpdated": last_updated,
                    "assetUri": "https://upstream.example/assets",
                    "fallbackAssetUri": "https://cdn.example/assets",
                    "files": [{
                        "assetType": "README.md",
                        "source": "https://cdn.example/README.md"
                    }]
                })
            })
            .collect::<Vec<_>>();
        let mut response = serde_json::json!({
            "results": [{ "extensions": [{
                "publisher": { "publisherName": publisher },
                "extensionName": name,
                "displayName": name,
                "versions": []
            }] }]
        });
        response["results"][0]["extensions"][0]["versions"] = serde_json::Value::Array(versions);
        response
    }

    /// [`skeleton_wire_versions`] with an explicit publish time per entry:
    /// `(version, targetPlatform, lastUpdated)`.
    fn dated_skeleton_wire_versions(entries: &[(&str, &str, &str)]) -> serde_json::Value {
        let platforms = entries
            .iter()
            .map(|(version, platform, _)| (*version, Some(*platform), false))
            .collect::<Vec<_>>();
        let mut document = skeleton_wire_versions(&platforms);
        for (index, (_, _, last_updated)) in entries.iter().enumerate() {
            document["results"][0]["extensions"][0]["versions"][index]["lastUpdated"] =
                serde_json::json!(last_updated);
        }
        document
    }

    async fn mount_gallery_query(
        server: &wiremock::MockServer,
        request_body: serde_json::Value,
        response_body: serde_json::Value,
        expected_calls: u64,
    ) {
        use wiremock::matchers::{body_json, method, path};

        wiremock::Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(body_json(request_body))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(response_body))
            .expect(expected_calls)
            .mount(server)
            .await;
    }

    fn gallery_versions_of(response: &serde_json::Value, index: usize) -> Vec<serde_json::Value> {
        response["results"][0]["extensions"][index]["versions"]
            .as_array()
            .expect("composed extension carries versions")
            .clone()
    }

    fn assert_no_upstream_hosts(body: &Bytes) {
        for host in [b"upstream.example".as_slice(), b"cdn.example".as_slice()] {
            assert!(
                !body.windows(host.len()).any(|window| window == host),
                "composed response must not retain an upstream host: {}",
                String::from_utf8_lossy(host)
            );
        }
    }

    /// The VSCodium update follow-up must never be forwarded as-is: upstream
    /// answers it with the whole version history (28.1 MiB for one popular
    /// extension). It is answered from a bounded detail + skeleton pair, and the
    /// stable build deep in a pre-release-heavy history must survive.
    #[tokio::test]
    async fn gallery_query_composes_bounded_versions_instead_of_the_full_history() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let client_query = client_identity_query(&["redhat.vscode-yaml"], 439);
        // `expect(0)` is what makes this an assertion rather than a claim: the
        // unbounded query must not reach upstream at all.
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(body_json(client_query.clone()))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        mount_gallery_query(
            &server,
            expected_single_id_query("redhat.vscode-yaml", 951),
            detail_query_response(
                "RedHat",
                "VSCode-YAML",
                &[
                    // Newer than anything the skeleton lists: a publish that
                    // landed between the two round-trips.
                    ("4.0.0", "linux-x64", "2025-06-01T00:00:00Z"),
                    ("3.0.0-rc.1", "linux-x64", "2024-06-01T00:00:00Z"),
                ],
            ),
            1,
        )
        .await;
        mount_gallery_query(
            &server,
            expected_single_id_query("redhat.vscode-yaml", 17),
            skeleton_wire_versions(&[
                ("3.0.0-rc.1", Some("linux-x64"), true),
                ("2.0.0-rc.1", Some("linux-x64"), true),
                ("1.5.0", Some("linux-x64"), false),
            ]),
            1,
        )
        .await;

        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from(serde_json::to_vec(&client_query).unwrap()),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let versions = gallery_versions_of(&response, 0);
        assert_eq!(versions.len(), 4);

        let asset_prefix = format!("/vscode/{}/asset/RedHat/VSCode-YAML/", fx.repo_key);
        for version in &versions {
            for field in ["assetUri", "fallbackAssetUri"] {
                let value = version[field].as_str().expect("AK-owned asset reference");
                assert!(value.contains(&asset_prefix), "{field}: {value}");
            }
        }
        // Newest first by publish time, so the coordinate only the detail query
        // knew about leads rather than trailing the merge.
        assert_eq!(
            versions
                .iter()
                .map(|version| version["version"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["4.0.0", "3.0.0-rc.1", "2.0.0-rc.1", "1.5.0"]
        );
        // Detail-derived entries keep the files the skeleton never carried,
        // rewritten onto AK.
        assert!(versions[0]["files"][0]["source"]
            .as_str()
            .expect("rewritten file source")
            .ends_with(&format!("{asset_prefix}4.0.0/linux-x64/README.md")));
        // The stable build below every pre-release is still reachable, and a
        // synthesized entry advertises the file list VS Code resolves an
        // install through.
        assert_eq!(
            versions[3]["properties"],
            serde_json::json!([{ "key": GALLERY_ENGINE_PROPERTY, "value": "^1.90.0" }]),
            "a stable synthesized entry carries no PreRelease property"
        );
        let synthesized_files = versions[3]["files"]
            .as_array()
            .expect("a synthesized entry must be installable");
        assert_eq!(
            synthesized_files.len(),
            GALLERY_SYNTHESIZED_ASSET_TYPES.len()
        );
        assert!(synthesized_files[0]["source"]
            .as_str()
            .unwrap()
            .ends_with(&format!(
                "{asset_prefix}1.5.0/linux-x64/Microsoft.VisualStudio.Services.VSIXPackage"
            )));
        assert_eq!(
            response["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"],
            1
        );
        assert_no_upstream_hosts(&body);
        drop(server);
        fx.teardown().await;
    }

    /// A virtual gallery shows the hosted extension, and while every version of
    /// it is held or rejected, none: not the remote member's extension of the
    /// same name. The remote's other extension is the control.
    #[tokio::test]
    async fn a_withheld_hosted_extension_is_not_replaced_by_a_remote_one() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        super::virtual_gallery_db_tests::hosted_member(&fx, "acme", "demo", "hosted", true, 1)
            .await;
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let version = [("9.0.0", "universal", "2024-06-01T00:00:00Z")];
        let mut upstream = detail_query_response("Acme", "Demo", &version);
        let mut other = detail_query_response("other", "tool", &version);
        upstream["results"][0]["extensions"]
            .as_array_mut()
            .expect("extensions")
            .push(other["results"][0]["extensions"][0].take());
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(upstream))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (_, state, _cache) =
            super::virtual_gallery_db_tests::remote_member(&fx, &gallery_root, 2).await;

        let mut seen = Vec::new();
        for held in [
            None,
            Some("quarantined"),
            Some("rejected"),
            Some("released"),
        ] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2 WHERE repository_id IN \
                 (SELECT member_repo_id FROM virtual_repo_members WHERE virtual_repo_id = $1)",
            )
            .bind(fx.repo_id)
            .bind(held)
            .execute(&fx.pool)
            .await
            .expect("set the hold");
            let (_, json) = super::virtual_gallery_db_tests::query_via(
                tdh::router_anon(super::router(), state.clone()),
                &fx.repo_key,
                super::virtual_gallery_db_tests::page_body(1, 10),
            )
            .await;
            let names: Vec<String> = json["results"][0]["extensions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|extension| extension["displayName"].as_str().unwrap_or("").to_string())
                .collect();
            seen.push(names);
        }
        drop(server);
        fx.teardown().await;

        assert_eq!(
            seen,
            [
                vec!["hosted", "tool"],
                vec!["tool"],
                vec!["tool"],
                vec!["hosted", "tool"],
            ],
            "no hold, held, rejected, released"
        );
    }

    /// V2 (#3962): a virtual repository's remote member gets the composed
    /// query a direct remote builds, not the client's raw update check, which
    /// Open VSX answers with the full history and the ceiling would drop.
    #[tokio::test]
    async fn virtual_remote_member_composes_an_update_check() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let client_query = client_identity_query(&["redhat.vscode-yaml"], 439);
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(body_json(client_query.clone()))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        mount_gallery_query(
            &server,
            expected_single_id_query("redhat.vscode-yaml", 951),
            detail_query_response(
                "RedHat",
                "VSCode-YAML",
                &[("3.0.0-rc.1", "linux-x64", "2024-06-01T00:00:00Z")],
            ),
            1,
        )
        .await;
        mount_gallery_query(
            &server,
            expected_single_id_query("redhat.vscode-yaml", 17),
            skeleton_wire_versions(&[
                ("3.0.0-rc.1", Some("linux-x64"), true),
                ("1.5.0", Some("linux-x64"), false),
            ]),
            1,
        )
        .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (member_key, state, _cache) =
            super::virtual_gallery_db_tests::remote_member(&fx, &gallery_root, 1).await;

        let (status, response) = super::virtual_gallery_db_tests::query_via(
            tdh::router_anon(super::router(), state),
            &fx.repo_key,
            client_query,
        )
        .await;
        drop(server);
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "got: {response}");
        let versions = gallery_versions_of(&response, 0);
        assert_eq!(
            versions
                .iter()
                .map(|version| version["version"].as_str().unwrap_or(""))
                .collect::<Vec<_>>(),
            vec!["3.0.0-rc.1", "1.5.0"],
            "the member's composed page must reach the client"
        );
        let asset_prefix = format!("/vscode/{member_key}/asset/RedHat/VSCode-YAML/");
        for version in &versions {
            assert!(
                version["assetUri"]
                    .as_str()
                    .is_some_and(|uri| uri.contains(&asset_prefix)),
                "assets resolve through the member: {version}"
            );
        }
    }

    /// Real VS Code bodies carry `Target` and `ExcludeWithFlags` qualifiers
    /// alongside their identity selectors. Treating those as "not an identity
    /// query" would send the whole update check back down the 28 MiB
    /// passthrough, so they qualify composition instead of disqualifying it —
    /// and every sub-query must repeat them or it resolves a different set.
    #[tokio::test]
    async fn gallery_query_composes_through_target_and_exclude_qualifiers() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let qualifiers: [(u64, &str); 2] = [(8, "Microsoft.VisualStudio.Code"), (12, "4096")];
        let mut client_query = client_identity_query(&["redhat.vscode-yaml"], 439);
        client_query["filters"][0]["criteria"] = serde_json::json!([
            { "filterType": 8, "value": "Microsoft.VisualStudio.Code" },
            { "filterType": 7, "value": "redhat.vscode-yaml" },
            { "filterType": 12, "value": "4096" }
        ]);
        mount_gallery_query(
            &server,
            expected_qualified_id_query("redhat.vscode-yaml", &qualifiers, 951),
            detail_query_response(
                "RedHat",
                "VSCode-YAML",
                &[("2.0.0", "linux-x64", "2024-06-01T00:00:00Z")],
            ),
            1,
        )
        .await;
        mount_gallery_query(
            &server,
            expected_qualified_id_query("redhat.vscode-yaml", &qualifiers, 17),
            skeleton_wire_versions(&[
                ("2.0.0", Some("linux-x64"), false),
                ("1.0.0", Some("linux-x64"), false),
            ]),
            1,
        )
        .await;

        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from(serde_json::to_vec(&client_query).unwrap()),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(gallery_versions_of(&response, 0).len(), 2);
        // Both mocks carry expect(1): the qualifiers reached upstream on both
        // sub-queries, which is the whole point of this test.
        drop(server);
        fx.teardown().await;
    }

    /// A text search that also asks for versions cannot be composed up front —
    /// only upstream knows which extensions it matches. When its passthrough
    /// aborts on the metadata ceiling, an identity-only pre-pass of the SAME
    /// query recovers those identities and each one composes.
    #[tokio::test]
    async fn gallery_query_recovers_from_the_ceiling_with_an_identity_pre_pass() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        // A real search body carries the same Target qualifier an update check
        // does. Upstream picked its results under that qualifier, so the
        // per-identity sub-queries below must carry it too.
        let qualifiers: [(u64, &str); 1] = [(8, "Microsoft.VisualStudio.Code")];
        let search_query = serde_json::json!({
            "filters": [{
                "criteria": [
                    { "filterType": 10, "value": "yaml" },
                    { "filterType": 8, "value": "Microsoft.VisualStudio.Code" }
                ],
                "pageNumber": 1,
                "pageSize": 50,
                "sortBy": 0,
                "sortOrder": 0,
            }],
            "flags": 439
        });
        let mut identity_query = search_query.clone();
        // (439 | IncludeLatestVersionOnly) & !IncludeVersions
        identity_query["flags"] = serde_json::json!(950);

        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(body_json(search_query.clone()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("x".repeat(GALLERY_METADATA_MAX_BYTES + 1024)),
            )
            .expect(1)
            .mount(&server)
            .await;
        mount_gallery_query(
            &server,
            identity_query,
            serde_json::json!({
                "results": [{
                    "extensions": [{
                        "publisher": { "publisherName": "RedHat" },
                        "extensionName": "VSCode-YAML"
                    }],
                    "resultMetadata": [{
                        "metadataType": "ResultCount",
                        "metadataItems": [{ "name": "TotalCount", "count": 4096 }]
                    }]
                }]
            }),
            1,
        )
        .await;
        mount_gallery_query(
            &server,
            expected_qualified_id_query("RedHat.VSCode-YAML", &qualifiers, 951),
            detail_query_response(
                "RedHat",
                "VSCode-YAML",
                &[("2.0.0", "linux-x64", "2024-06-01T00:00:00Z")],
            ),
            1,
        )
        .await;
        mount_gallery_query(
            &server,
            expected_qualified_id_query("RedHat.VSCode-YAML", &qualifiers, 17),
            skeleton_wire_versions(&[
                ("2.0.0", Some("linux-x64"), false),
                ("1.0.0", Some("linux-x64"), false),
            ]),
            1,
        )
        .await;

        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from(serde_json::to_vec(&search_query).unwrap()),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a ceiling abort on a versions query must recover, not 502"
        );
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let versions = gallery_versions_of(&response, 0);
        assert_eq!(versions.len(), 2);
        assert!(versions[1]["assetUri"]
            .as_str()
            .unwrap()
            .contains(&format!("/vscode/{}/asset/", fx.repo_key)));
        // The pre-pass response counted every page of the search. Composing one
        // page must not overwrite that with "1" and stop a paging client.
        assert_eq!(
            response["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"], 4096,
            "the upstream cross-page count is carried forward, not replaced"
        );
        assert_no_upstream_hosts(&body);
        drop(server);
        fx.teardown().await;
    }

    /// A ceiling abort is only recoverable because the client asked for
    /// versions. Without that flag the response is already as narrow as the
    /// protocol lets it be asked for, and there is nothing to compose.
    #[tokio::test]
    async fn gallery_query_without_versions_surfaces_the_ceiling() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("x".repeat(GALLERY_METADATA_MAX_BYTES + 1024)),
            )
            // Exactly one attempt: there is no identity pre-pass to make.
            .expect(1)
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let (status, _) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{\"filters\":[],\"flags\":438}"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        drop(server);
        fx.teardown().await;
    }

    /// The skeleton has its own, much larger cap, but it is still a cap: an
    /// extension whose history exceeds it fails visibly rather than being
    /// buffered without bound.
    #[tokio::test]
    async fn gallery_skeleton_over_its_own_cap_fails_closed() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let client_query = client_identity_query(&["redhat.vscode-yaml"], 439);
        mount_gallery_query(
            &server,
            expected_single_id_query("redhat.vscode-yaml", 951),
            detail_query_response(
                "RedHat",
                "VSCode-YAML",
                &[("2.0.0", "linux-x64", "2024-06-01T00:00:00Z")],
            ),
            1,
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(body_json(expected_single_id_query(
                "redhat.vscode-yaml",
                17,
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("x".repeat(GALLERY_SKELETON_MAX_BYTES + 1024)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let (status, _) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from(serde_json::to_vec(&client_query).unwrap()),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        drop(server);
        fx.teardown().await;
    }

    /// Composition answers every identity the client listed, in the order it
    /// listed them, and `TotalCount` reports what the envelope actually
    /// carries — an identity upstream does not know is simply absent.
    #[tokio::test]
    async fn gallery_query_composes_multiple_identities_in_client_order() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let client_query = client_identity_query(
            &["second.extension", "missing.extension", "first.extension"],
            3,
        );
        for (identity, publisher, name) in [
            ("second.extension", "Second", "Extension"),
            ("first.extension", "First", "Extension"),
        ] {
            mount_gallery_query(
                &server,
                expected_single_id_query(identity, 3 | 512),
                detail_query_response(
                    publisher,
                    name,
                    &[("1.0.0", "linux-x64", "2024-06-01T00:00:00Z")],
                ),
                1,
            )
            .await;
            mount_gallery_query(
                &server,
                expected_single_id_query(identity, 17),
                // The skeleton must name the SAME extension the detail query
                // reported, or its versions are not evidence about it.
                skeleton_wire_versions_for(publisher, name, &[("1.0.0", Some("linux-x64"), false)]),
                1,
            )
            .await;
        }
        // The unknown identity costs one detail query and no skeleton query.
        mount_gallery_query(
            &server,
            expected_single_id_query("missing.extension", 3 | 512),
            serde_json::json!({ "results": [{ "extensions": [] }] }),
            1,
        )
        .await;

        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from(serde_json::to_vec(&client_query).unwrap()),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let extensions = response["results"][0]["extensions"]
            .as_array()
            .expect("composed envelope carries extensions");
        assert_eq!(extensions.len(), 2);
        assert_eq!(extensions[0]["publisher"]["publisherName"], "Second");
        assert_eq!(extensions[1]["publisher"]["publisherName"], "First");
        assert_eq!(
            response["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"], 2,
            "TotalCount reports the composed envelope, not the client's identity list"
        );
        drop(server);
        fx.teardown().await;
    }

    /// With the gate on, the latest version is frequently too young to serve.
    /// Open VSX only reports latest-per-platform, so without a walk-back the
    /// route 404s an extension whose older releases are perfectly servable.
    #[tokio::test]
    async fn gallery_latest_walks_back_to_the_newest_gate_allowed_version() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let young = (Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        let old = (Utc::now() - chrono::Duration::days(90)).to_rfc3339();
        mount_gallery_query(
            &server,
            expected_single_id_query("RedHat.VSCode-YAML", 1023),
            detail_query_response("RedHat", "VSCode-YAML", &[("2.0.0", "linux-x64", &young)]),
            1,
        )
        .await;
        mount_gallery_query(
            &server,
            expected_single_id_query("RedHat.VSCode-YAML", 17),
            dated_skeleton_wire_versions(&[
                ("2.0.0", "linux-x64", &young),
                ("1.0.0", "linux-x64", &old),
            ]),
            1,
        )
        .await;

        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) =
            rewire_remote_gallery_with_age_gate(&fx, &gallery_root, "upstream_publish_time", 7)
                .await;
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{}/gallery/RedHat/VSCode-YAML/latest",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a gated latest lookup resolves an older allowed release"
        );
        let extension: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(extension["displayName"], "VSCode-YAML");
        let versions = extension["versions"].as_array().expect("versions");
        assert_eq!(versions.len(), 1, "one release per target platform");
        assert_eq!(versions[0]["version"], "1.0.0");
        assert_eq!(versions[0]["targetPlatform"], "linux-x64");
        assert!(versions[0]["assetUri"]
            .as_str()
            .expect("AK-owned asset reference")
            .ends_with(&format!(
                "/vscode/{}/asset/RedHat/VSCode-YAML/1.0.0/linux-x64",
                fx.repo_key
            )));
        assert_no_upstream_hosts(&body);
        drop(server);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn gallery_extensionquery_maps_malformed_upstream_json_to_bad_gateway() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, _) = tdh::send(
            app,
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                Bytes::from_static(b"{\"filters\":[],\"flags\":511}"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn gallery_latest_returns_one_extension_not_query_envelope() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let expected_query = serde_json::json!({
            "filters": [{
                "criteria": [{ "filterType": 7, "value": "publisher.extension" }],
                "pageNumber": 1,
                "pageSize": 1,
                "sortBy": 0,
                "sortOrder": 0,
            }],
            "flags": 1023,
        });
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .and(body_json(expected_query))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{ "extensions": [{
                    "publisher": { "publisherName": "publisher" },
                    "extensionName": "extension",
                    "versions": [{
                        "version": "1.2.3",
                        "targetPlatform": "linux-x64",
                        "assetUri": "https://upstream.example/assets",
                        "fallbackAssetUri": "https://cdn.example/assets"
                    }]
                }] }]
            })))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let app = tdh::router_anon(super::router(), state.clone());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/gallery/publisher/extension/latest",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let extension: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(extension["extensionName"], "extension");
        assert!(extension.get("results").is_none());
        assert!(extension["versions"][0]["assetUri"]
            .as_str()
            .unwrap()
            .contains(&format!("/vscode/{}/asset/", fx.repo_key)));
        // The upstream also carries `fallbackAssetUri`. Checking `assetUri`
        // alone leaves the most-used route green while leaking a CDN URL to the
        // client, so scan the whole serialized body — the same egress assertion
        // `test_openvsx_extensionquery_posts_and_rewrites_every_asset_url` makes.
        for host in [b"upstream.example".as_slice(), b"cdn.example".as_slice()] {
            assert!(
                !body.windows(host.len()).any(|window| window == host),
                "latest-version response must not retain an upstream host: {}",
                String::from_utf8_lossy(host)
            );
        }

        let (code_server_status, code_server_body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{}/gallery/vscode/publisher/extension/latest",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(code_server_status, StatusCode::OK);
        let code_server_extension: serde_json::Value =
            serde_json::from_slice(&code_server_body).unwrap();
        assert_eq!(code_server_extension["extensionName"], "extension");
        fx.teardown().await;
    }

    #[tokio::test]
    async fn gallery_vspackage_preserves_binary_bytes_and_isolates_platform_cache() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let linux = b"\x00linux-vsix\xff".to_vec();
        let windows = b"\x01windows-vsix\xfe".to_vec();
        let upstream_path =
            "/vscode/gallery/publishers/publisher/vsextensions/extension/1.2.3/vspackage";
        Mock::given(method("GET"))
            .and(path(upstream_path))
            .and(query_param("targetPlatform", "linux-x64"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(linux.clone()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(upstream_path))
            .and(query_param("targetPlatform", "win32-x64"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(windows.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, cache) = rewire_remote_gallery(&fx, &gallery_root).await;

        let request = |platform: &str| {
            tdh::get(format!(
                "/{}/gallery/publishers/publisher/vsextensions/extension/1.2.3/vspackage?targetPlatform={platform}",
                fx.repo_key
            ))
        };
        let (linux_status, linux_body) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            request("LINUX-X64"),
        )
        .await;
        assert_eq!(linux_status, StatusCode::OK);
        assert_eq!(&linux_body[..], &linux);
        tdh::wait_for_cache_commit(cache.path(), linux.len() as u64).await;

        let (windows_status, windows_body) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            request("win32-x64"),
        )
        .await;
        assert_eq!(windows_status, StatusCode::OK);
        assert_eq!(&windows_body[..], &windows);

        let (warm_status, warm_body) = tdh::send(
            tdh::router_anon(super::router(), state),
            request("linux-x64"),
        )
        .await;
        assert_eq!(warm_status, StatusCode::OK);
        assert_eq!(&warm_body[..], &linux);
        // Each mock has expect(1): the final Linux request must use the
        // completed cache entry rather than refetching the binary upstream.
        drop(server);
        fx.teardown().await;
    }

    /// Curation must cover the legacy Remote pull-through as well as the new
    /// gallery delivery paths. Otherwise an emergency deny blocks the gallery
    /// URL while the same VSIX remains downloadable through `/extensions`.
    #[tokio::test]
    async fn legacy_remote_download_honors_curation_before_upstream_fetch() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        let allowed_bytes = b"allowed-legacy-vsix";
        Mock::given(method("GET"))
            .and(path("/extensions/Other/extension/1.0.0/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(allowed_bytes))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/extensions/Blocked/extension/1.0.0/download"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        enable_curation_block(&fx, "blocked.extension").await;
        let request = |publisher: &str| {
            tdh::get(format!(
                "/{}/extensions/{publisher}/extension/1.0.0/download",
                fx.repo_key
            ))
        };

        let (blocked_status, blocked_body) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            request("Blocked"),
        )
        .await;
        assert_eq!(blocked_status, StatusCode::FORBIDDEN);
        let blocked: serde_json::Value = serde_json::from_slice(&blocked_body).unwrap();
        assert_eq!(blocked["error"], "curation_blocked");
        assert_eq!(blocked["package"], "blocked.extension");

        let (allowed_status, allowed_body) =
            tdh::send(tdh::router_anon(super::router(), state), request("Other")).await;
        assert_eq!(allowed_status, StatusCode::OK);
        assert_eq!(&allowed_body[..], allowed_bytes);

        drop(server);
        drop_curation_rules(&fx).await;
        fx.teardown().await;
    }

    /// A row a curated Remote holds itself is refused by its rules like the
    /// same extension proxied. A row the rules allow is served, and a hosted
    /// repository's own rows are never curated.
    #[tokio::test]
    async fn legacy_download_honors_curation_for_a_stored_row() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::MockServer;

        async fn seed(fx: &tdh::Fixture, state: &SharedState, extension_id: &str) {
            let repo = proxy_helpers::resolve_repo_by_key(
                &fx.pool,
                &fx.repo_key,
                &["vscode"],
                "a VS Code",
            )
            .await
            .unwrap_or_else(|_| panic!("resolve the vscode repository"));
            let body = Bytes::from(format!("stored {extension_id}"));
            let digest = crate::services::storage_service::StorageService::calculate_hash(&body);
            tdh::seed_artifact_with_checksum(
                state,
                &fx.pool,
                &repo,
                &format!("curated-rows/{}", uuid::Uuid::new_v4()),
                &format!("{extension_id}/1.0.0/{extension_id}-1.0.0.vsix"),
                extension_id,
                "1.0.0",
                "application/vsix",
                body,
                fx.user_id,
                &digest,
            )
            .await;
        }
        let pull = |fx: &tdh::Fixture, state: &SharedState, publisher: &str| {
            tdh::send(
                tdh::router_anon(super::router(), state.clone()),
                tdh::get(format!(
                    "/{}/extensions/{publisher}/extension/1.0.0/download",
                    fx.repo_key
                )),
            )
        };

        let Some(remote) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let Some(hosted) = tdh::Fixture::setup("local", "vscode").await else {
            remote.teardown().await;
            return;
        };
        // No mock is mounted: an answer other than the row's own is a 404.
        let server = MockServer::start().await;
        let (state, _cache) = tdh::rewire_remote_proxy(&remote, &server.uri()).await;
        seed(&remote, &state, "blocked.extension").await;
        seed(&remote, &state, "other.extension").await;
        seed(&hosted, &hosted.state, "blocked.extension").await;
        enable_curation_block(&remote, "blocked.extension").await;
        enable_curation_block(&hosted, "blocked.extension").await;

        let (blocked, blocked_body) = pull(&remote, &state, "Blocked").await;
        let (allowed, allowed_body) = pull(&remote, &state, "other").await;
        let (own, own_body) = pull(&hosted, &hosted.state, "blocked").await;
        let fetches = server.received_requests().await.unwrap_or_default().len();

        for fx in [remote, hosted] {
            drop_curation_rules(&fx).await;
            fx.teardown().await;
        }

        assert_eq!(
            blocked,
            StatusCode::FORBIDDEN,
            "{}",
            String::from_utf8_lossy(&blocked_body)
        );
        let refusal: serde_json::Value = serde_json::from_slice(&blocked_body).unwrap();
        assert_eq!(refusal["error"], "curation_blocked");
        assert_eq!(refusal["package"], "blocked.extension");
        assert_eq!(allowed, StatusCode::OK);
        assert_eq!(&allowed_body[..], b"stored other.extension");
        assert_eq!(own, StatusCode::OK, "a hosted repository is not curated");
        assert_eq!(&own_body[..], b"stored blocked.extension");
        assert_eq!(fetches, 0, "every answer came from the stored row");
    }

    /// Seed a vulnerable verdict for `bytes` (#4099 legacy-route tests).
    async fn seed_vulnerable_verdict(
        pool: &sqlx::PgPool,
        bytes: &[u8],
        repo_id: uuid::Uuid,
    ) -> String {
        let digest = proxy_helpers::sha256_hex(&Bytes::copy_from_slice(bytes));
        crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
            .record_verdict(
                &digest,
                "grype",
                "vulnerable",
                1,
                1,
                0,
                0,
                0,
                Some("critical"),
                Some("grype-0.99.0-test"),
                Some(repo_id),
            )
            .await
            .expect("seed vulnerable verdict");
        digest
    }

    async fn drop_verdict(pool: &sqlx::PgPool, digest: &str) {
        sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
            .bind(digest)
            .execute(pool)
            .await
            .expect("cleanup proxy_scan_results");
    }

    /// #4099: the legacy `/extensions/.../download` route is a second door to
    /// the same VSIX, so scan-on-proxy must gate it on a Remote exactly as it
    /// gates the gallery package route.
    #[tokio::test]
    async fn legacy_remote_download_honors_scan_on_proxy() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        let vsix = format!("legacy-vulnerable-vsix-{}", uuid::Uuid::new_v4()).into_bytes();
        Mock::given(method("GET"))
            .and(path("/extensions/acme/legacy/1.0.0/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix.clone()))
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        let digest = seed_vulnerable_verdict(&fx.pool, &vsix, fx.repo_id).await;

        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{}/extensions/acme/legacy/1.0.0/download",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "scan_blocked");
        assert_eq!(body["file"], "acme.legacy-1.0.0.vsix");

        drop_verdict(&fx.pool, &digest).await;
        drop(server);
        fx.teardown().await;
    }

    /// #4099: the legacy route's Virtual branch scans a scanning member's bytes
    /// instead of streaming them through the shared resolver, and still serves
    /// a clean extension.
    #[tokio::test]
    async fn legacy_virtual_download_honors_member_scan_on_proxy() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        let bad = format!("legacy-virtual-bad-vsix-{}", uuid::Uuid::new_v4()).into_bytes();
        let good = format!("legacy-virtual-good-vsix-{}", uuid::Uuid::new_v4()).into_bytes();
        Mock::given(method("GET"))
            .and(path("/extensions/acme/bad/1.0.0/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bad.clone()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/extensions/acme/good/1.0.0/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(good.clone()))
            .mount(&server)
            .await;
        let (remote_id, _remote_key, virtual_id, virtual_key) =
            tdh::create_remote_and_virtual(&fx.pool, "vscode", &server.uri()).await;
        // Fail-open so the clean (unknown-digest) pull is served, loudly pending.
        tdh::enable_proxy_scan(&fx.pool, remote_id, "fail_open").await;
        let digest = seed_vulnerable_verdict(&fx.pool, &bad, remote_id).await;
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);
        let get = |name: &str| {
            tdh::get(format!(
                "/{virtual_key}/extensions/acme/{name}/1.0.0/download"
            ))
        };

        let (status, _) =
            tdh::send(tdh::router_anon(super::router(), state.clone()), get("bad")).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "vulnerable member bytes are blocked"
        );

        let (status, body) = tdh::send(tdh::router_anon(super::router(), state), get("good")).await;
        assert_eq!(status, StatusCode::OK, "a clean extension still serves");
        assert_eq!(&body[..], &good[..]);

        drop_verdict(&fx.pool, &digest).await;
        drop(server);
        tdh::cleanup_member_repo(&fx.pool, remote_id, dir.path()).await;
        tdh::cleanup_member_repo(&fx.pool, virtual_id, dir.path()).await;
        fx.teardown().await;
    }

    /// A scanning member's quarantine hold (409) is that member's verdict on
    /// bytes it holds: the legacy Virtual walk stops there instead of serving
    /// the same extension from a lower-priority member.
    #[tokio::test]
    async fn legacy_virtual_download_stops_at_a_quarantined_scanning_member() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        let vsix = format!("legacy-held-vsix-{}", uuid::Uuid::new_v4()).into_bytes();
        let route = "/extensions/acme/held/1.0.0/download";
        let held = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix.clone()))
            .mount(&held)
            .await;
        let fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix))
            .expect(0)
            .mount(&fallback)
            .await;
        let (first, _, first_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "vscode", &held.uri(), 1).await;
        let (second, _, second_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "vscode", &fallback.uri(), 2).await;
        for member in [first, second] {
            tdh::enable_proxy_scan(&fx.pool, member, "fail_open").await;
        }
        tdh::enable_proxy_quarantine(&fx.pool, first, 60).await;
        let storage = fx.storage_dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);

        let (status, _) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!("/{}{route}", fx.repo_key)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "the hold is final, not a miss"
        );

        fallback.verify().await;
        tdh::cleanup_member_repo(&fx.pool, first, &first_dir).await;
        tdh::cleanup_member_repo(&fx.pool, second, &second_dir).await;
        fx.teardown().await;
    }

    #[tokio::test]
    async fn legacy_remote_download_rejects_unsafe_decoded_path_segments() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (status, _) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!(
                "/{}/extensions/bad%3Fpublisher/extension/1.0.0/download",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        fx.teardown().await;
    }

    /// `/item` is the only format-handler route that emits a `Location` a
    /// browser follows. Building it from `RequestBaseUrl` — which falls back to
    /// `X-Forwarded-Host` when `AK_EXTERNAL_URL` is unset — would make it a
    /// header-controlled open redirect, so the target must stay relative.
    #[tokio::test]
    async fn gallery_item_redirect_ignores_a_forged_forwarded_host() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::MockServer;

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;

        let mut request = tdh::get(format!("/{}/item", fx.repo_key));
        request.headers_mut().insert(
            "x-forwarded-host",
            "evil.example".parse().expect("valid header"),
        );
        request
            .headers_mut()
            .insert("x-forwarded-proto", "https".parse().expect("valid header"));
        let response = {
            use tower::ServiceExt;
            tdh::router_anon(super::router(), state)
                .oneshot(request)
                .await
                .expect("router responds")
        };
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get(axum::http::header::LOCATION)
            .expect("redirect carries a Location")
            .to_str()
            .expect("ASCII Location");
        assert!(
            !location.contains("evil.example"),
            "Location must not echo a client-supplied host: {location}"
        );
        // Positive control: the redirect still points at the right page, so the
        // assertion above cannot be satisfied by an empty or broken Location.
        assert_eq!(location, format!("/repositories/{}", fx.repo_key));
        fx.teardown().await;
    }

    /// Insert a curation `block` rule for `pattern` on the fixture repository
    /// and switch curation on. Mirrors `proxy_helpers::tests::seed_curated_repo`.
    async fn enable_curation_block(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        pattern: &str,
    ) {
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, \
             curation_default_action = 'allow' WHERE id = $1",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("enable curation");
        sqlx::query(
            "INSERT INTO curation_rules (staging_repo_id, package_pattern, version_constraint, \
             architecture, action, priority, reason, created_by) \
             VALUES ($1, $2, '*', '*', 'block', 100, 'gallery curation test', $3)",
        )
        .bind(fx.repo_id)
        .bind(pattern)
        .bind(fx.user_id)
        .execute(&fx.pool)
        .await
        .expect("insert curation block rule");
    }

    async fn drop_curation_rules(fx: &crate::api::handlers::test_db_helpers::Fixture) {
        let _ = sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
    }

    /// A curation `block` rule must stop a gallery VSIX/asset serve, and must
    /// stop it BEFORE any upstream byte fetch. The allowed extension in the
    /// same fixture is the positive control: without it, a fixture in which
    /// every request fails for an unrelated reason would satisfy the negative
    /// assertion on its own.
    #[tokio::test]
    async fn gallery_delivery_honors_curation_block_before_upstream_fetch() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let allowed_bytes = b"allowed-vsix";
        Mock::given(method("GET"))
            .and(path(
                "/vscode/gallery/publishers/Blocked/vsextensions/extension/1.0.0/vspackage",
            ))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        // The blocked path's `expect(0)` pins that curation runs before any
        // fetch. The allowed path's `expect(1)` is the positive control.
        Mock::given(method("GET"))
            // The upstream path keeps the caller's casing; only the curation /
            // age-gate identity is casefolded.
            .and(path(
                "/vscode/gallery/publishers/Other/vsextensions/extension/1.0.0/vspackage",
            ))
            // The client sends NO `targetPlatform`, and the cache key it lands
            // on is the normalized `universal` one — so the upstream request
            // must carry `targetPlatform=universal` too. Deriving the upstream
            // query from the raw option instead put two different upstream URLs
            // behind one permanently-immutable cache key.
            .and(query_param("targetPlatform", "universal"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(allowed_bytes))
            .expect(1)
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        enable_curation_block(&fx, "blocked.extension").await;

        let vspackage = |publisher: &str| {
            tdh::get(format!(
                "/{}/gallery/publishers/{publisher}/vsextensions/extension/1.0.0/vspackage",
                fx.repo_key
            ))
        };

        // Negative: the curated coordinate is refused with the shared 403.
        let (blocked_status, blocked_body) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            vspackage("Blocked"),
        )
        .await;
        assert_eq!(
            blocked_status,
            StatusCode::FORBIDDEN,
            "a curation block rule must stop the gallery download"
        );
        let blocked: serde_json::Value = serde_json::from_slice(&blocked_body).unwrap();
        assert_eq!(blocked["error"], "curation_blocked");
        // Casefolded `publisher.extension` — one operator rule governs the
        // curation gate and the age gate alike.
        assert_eq!(blocked["package"], "blocked.extension");

        // Positive control, same fixture, same curation-enabled repository: a
        // non-matching extension still serves its bytes.
        let (allowed_status, allowed_body) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            vspackage("Other"),
        )
        .await;
        assert_eq!(allowed_status, StatusCode::OK);
        assert_eq!(&allowed_body[..], allowed_bytes);

        // `expect(1)` on the single mounted mock: the blocked request never
        // reached upstream, and the allowed one did exactly once.
        drop(server);
        drop_curation_rules(&fx).await;
        fx.teardown().await;
    }

    /// The legacy `/extensions/{publisher}/{name}/{version}/download` route
    /// cannot evaluate the age gate, so it must not remain a pull-through while
    /// the gate is enabled — otherwise it is a one-URL bypass of the gallery
    /// gate on the same repository.
    #[tokio::test]
    async fn legacy_remote_download_refuses_while_age_gate_is_enabled() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        // Plain loopback wiremock, exactly as the sibling
        // `test_remote_vsix_download_streams_upstream_blob_1608` uses for this
        // same route.
        let server = MockServer::start().await;
        let vsix = b"legacy-upstream-vsix";
        Mock::given(method("GET"))
            .and(path("/extensions/publisher/extension/1.0.0/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix))
            // Exactly one serve: the gated request must not reach upstream, the
            // ungated positive control must.
            .expect(1)
            .mount(&server)
            .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let request = || {
            tdh::get(format!(
                "/{}/extensions/publisher/extension/1.0.0/download",
                fx.repo_key
            ))
        };

        // Positive control FIRST, with the gate off: the route really does
        // proxy, so the negative assertion below cannot be satisfied by a
        // fixture that was broken all along.
        let (open_status, open_body) =
            tdh::send(tdh::router_anon(super::router(), state.clone()), request()).await;
        assert_eq!(open_status, StatusCode::OK);
        assert_eq!(&open_body[..], vsix);

        sqlx::query(
            "UPDATE repositories SET age_gate_enabled = true, \
             age_gate_mode = 'upstream_publish_time', age_gate_min_age_days = 30 WHERE id = $1",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("enable the age gate");

        let (gated_status, gated_body) =
            tdh::send(tdh::router_anon(super::router(), state), request()).await;
        assert_eq!(
            gated_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "the ungateable legacy route must fail closed while the gate is on"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&gated_body).unwrap()["error"],
            "age_gate_unavailable"
        );
        drop(server);
        fx.teardown().await;
    }

    /// Turn the 30-day publish-age gate on for a repository.
    async fn enable_age_gate(pool: &sqlx::PgPool, repo_id: uuid::Uuid) {
        sqlx::query(
            "UPDATE repositories SET age_gate_enabled = true, \
             age_gate_mode = 'upstream_publish_time', age_gate_min_age_days = 30 WHERE id = $1",
        )
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("enable the age gate");
    }

    /// GHSA-3v2m-86mv-qqpx: the legacy route refuses a gated Remote through a
    /// Virtual as it does when the Remote is named directly, for GET and HEAD
    /// and whether or not the member scans. With the gate off the Virtual
    /// serves as before, and once it is on the cached copy is not served.
    #[tokio::test]
    async fn legacy_virtual_download_refuses_a_member_whose_age_gate_is_enabled() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        let vsix = b"gated-member-vsix";
        Mock::given(path_regex("^/extensions/.*/download$"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix))
            .mount(&server)
            .await;
        let (member, member_key, member_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "vscode", &server.uri(), 1).await;
        let storage = fx.storage_dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);
        let uri = |key: &str, name: &str| format!("/{key}/extensions/acme/{name}/1.0.0/download");
        let send = |request| tdh::send(tdh::router_anon(super::router(), state.clone()), request);

        let open = send(tdh::get(uri(&fx.repo_key, "warm"))).await;
        enable_age_gate(&fx.pool, member).await;
        let before = server.received_requests().await.unwrap().len();
        let direct = send(tdh::get(uri(&member_key, "cold"))).await;
        let mut gated = Vec::new();
        for scanning in [false, true] {
            if scanning {
                tdh::enable_proxy_scan(&fx.pool, member, "fail_open").await;
            }
            for name in ["warm", "cold"] {
                let (status, body) = send(tdh::get(uri(&fx.repo_key, name))).await;
                gated.push((
                    format!("GET {name} scanning={scanning}"),
                    status,
                    Some(body),
                ));
                let (status, _) = send(tdh::head(uri(&fx.repo_key, name))).await;
                gated.push((format!("HEAD {name} scanning={scanning}"), status, None));
            }
        }
        let after = server.received_requests().await.unwrap().len();
        tdh::cleanup_member_repo(&fx.pool, member, &member_dir).await;
        fx.teardown().await;

        assert_eq!(open.0, StatusCode::OK, "control: gate off");
        assert_eq!(&open.1[..], vsix, "control: gate off");
        assert_eq!(direct.0, StatusCode::SERVICE_UNAVAILABLE, "control: direct");
        for (what, status, body) in gated {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
            if let Some(body) = body {
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"], "age_gate_unavailable", "{what}");
            }
        }
        assert_eq!(after, before, "the gated member's upstream is not asked");
    }

    /// A gated member is left out of the walk, not the whole Virtual refused:
    /// an ungated Remote or a hosted member below it still serves its own copy.
    #[tokio::test]
    async fn legacy_virtual_download_serves_members_beside_a_gated_one() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        let gated_up = MockServer::start().await;
        let open_up = MockServer::start().await;
        for name in ["mirrored", "hosted"] {
            Mock::given(path(format!("/extensions/acme/{name}/1.0.0/download")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"gated-copy"))
                .expect(0)
                .mount(&gated_up)
                .await;
        }
        Mock::given(path("/extensions/acme/mirrored/1.0.0/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"open-copy"))
            .mount(&open_up)
            .await;
        let (gated, _, gated_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "vscode", &gated_up.uri(), 1).await;
        let (open, _, open_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "vscode", &open_up.uri(), 2).await;
        enable_age_gate(&fx.pool, gated).await;
        let storage = fx.storage_dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage, proxy);
        let (local, local_key, local_dir) = tdh::create_repo(&fx.pool, "local", "vscode").await;
        tdh::publish_repo(&fx.pool, local).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, local, 3).await;
        let hosted = Bytes::from_static(b"hosted-copy");
        tdh::seed_artifact_with_checksum(
            &state,
            &fx.pool,
            &tdh::make_repo_info(local, &local_key, &local_dir, "local", None),
            "acme/hosted/1.0.0/acme.hosted-1.0.0.vsix",
            "acme/hosted/1.0.0/acme.hosted-1.0.0.vsix",
            "acme.hosted",
            "1.0.0",
            "application/vsix",
            hosted.clone(),
            fx.user_id,
            &proxy_helpers::sha256_hex(&hosted),
        )
        .await;

        let mut served = Vec::new();
        for scanning in [false, true] {
            if scanning {
                tdh::enable_proxy_scan(&fx.pool, open, "fail_open").await;
            }
            for name in ["mirrored", "hosted"] {
                let request = tdh::get(format!(
                    "/{}/extensions/acme/{name}/1.0.0/download",
                    fx.repo_key
                ));
                let (status, body) =
                    tdh::send(tdh::router_anon(super::router(), state.clone()), request).await;
                served.push((status, String::from_utf8_lossy(&body).into_owned()));
            }
        }
        for (id, dir) in [(gated, gated_dir), (open, open_dir), (local, local_dir)] {
            tdh::cleanup_member_repo(&fx.pool, id, &dir).await;
        }
        fx.teardown().await;

        let expected = ["open-copy", "hosted-copy", "open-copy", "hosted-copy"]
            .map(|body| (StatusCode::OK, body.to_string()));
        assert_eq!(served, expected);
        gated_up.verify().await;
    }

    /// #4365 item 4: every known asset type is matched ignoring ASCII case and
    /// mapped to one canonical spelling; only the package is `Package`, only
    /// the allowlist is `Display`, everything else is `Other`.
    #[test]
    fn gallery_asset_types_classify_case_insensitively_to_one_spelling() {
        let cases: &[(&str, &str, GalleryAssetKind)] = &[
            (
                GALLERY_VSIX_ASSET_TYPE,
                GALLERY_VSIX_ASSET_TYPE,
                GalleryAssetKind::Package,
            ),
            (
                "microsoft.visualstudio.services.vsixpackage",
                GALLERY_VSIX_ASSET_TYPE,
                GalleryAssetKind::Package,
            ),
            (
                "MICROSOFT.VISUALSTUDIO.SERVICES.VSIXPACKAGE",
                GALLERY_VSIX_ASSET_TYPE,
                GalleryAssetKind::Package,
            ),
            (
                "microsoft.visualstudio.services.icons.default",
                "Microsoft.VisualStudio.Services.Icons.Default",
                GalleryAssetKind::Display,
            ),
            (
                "Microsoft.VisualStudio.Services.Content.Changelog",
                "Microsoft.VisualStudio.Services.Content.Changelog",
                GalleryAssetKind::Display,
            ),
            (
                "Microsoft.VisualStudio.Code.WebResources",
                "Microsoft.VisualStudio.Code.WebResources",
                GalleryAssetKind::Other,
            ),
            ("README.md", "README.md", GalleryAssetKind::Other),
            // Language-pack translations are display metadata; the prefix is
            // canonicalized, the language id kept.
            (
                "Microsoft.VisualStudio.Code.Translation.de",
                "Microsoft.VisualStudio.Code.Translation.de",
                GalleryAssetKind::Display,
            ),
            (
                "microsoft.visualstudio.code.translation.zh-cn",
                "Microsoft.VisualStudio.Code.Translation.zh-cn",
                GalleryAssetKind::Display,
            ),
            // The bare prefix names no language.
            (
                "Microsoft.VisualStudio.Code.Translation.",
                "Microsoft.VisualStudio.Code.Translation.",
                GalleryAssetKind::Other,
            ),
            // Near misses are not the package and not display metadata.
            (
                "Microsoft.VisualStudio.Services.VSIXPackage2",
                "Microsoft.VisualStudio.Services.VSIXPackage2",
                GalleryAssetKind::Other,
            ),
        ];
        for (requested, canonical, kind) in cases {
            let (got, got_kind) = classify_gallery_asset_type(requested);
            assert_eq!((got.as_ref(), got_kind), (*canonical, *kind), "{requested}");
        }
        // Every type the synthesized listing advertises is a known type.
        for advertised in GALLERY_SYNTHESIZED_ASSET_TYPES {
            assert_ne!(
                classify_gallery_asset_type(advertised).1,
                GalleryAssetKind::Other,
                "{advertised}"
            );
        }
    }

    /// #4365 item 4: on a scanning repository a re-capitalised package asset
    /// type goes through the gate (and is fetched under the canonical
    /// spelling), and an asset type outside the allowlist is 404 without an
    /// upstream request.
    /// #4365 item 3: a `;`, a stray `%` or a raw space in a client-sent
    /// coordinate is a 400 on every gallery route (asset, vspackage, legacy
    /// download), before any upstream request. Before, each was
    /// percent-encoded into the upstream URL. The display-asset fetch at the
    /// end is the positive control that the upstream is reachable.
    #[tokio::test]
    async fn gallery_routes_refuse_ambiguous_coordinates_before_the_upstream() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"icon".to_vec()))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let key = &fx.repo_key;
        let mut refused = Vec::new();
        for bad in ["yaml%3Bjsessionid=1", "yaml%25zz", "yaml%20x"] {
            for uri in [
                format!(
                    "/{key}/asset/RedHat/{bad}/1.0.0/universal/Microsoft.VisualStudio.Services.VSIXPackage"
                ),
                format!(
                    "/{key}/asset/RedHat/yaml/1.0.0/universal/Microsoft.VisualStudio.Services.VSIXPackage{}",
                    &bad[4..]
                ),
                format!("/{key}/gallery/publishers/RedHat/vsextensions/{bad}/1.0.0/vspackage"),
                format!("/{key}/extensions/RedHat/{bad}/1.0.0/download"),
            ] {
                let (status, _) =
                    tdh::send(tdh::router_anon(super::router(), state.clone()), tdh::get(uri.clone()))
                        .await;
                refused.push((uri, status));
            }
        }
        let hits_after_refusals = server.received_requests().await.unwrap().len();
        let (control, _) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{key}/asset/RedHat/yaml/1.0.0/universal/Microsoft.VisualStudio.Services.Icons.Default"
            )),
        )
        .await;
        let hits_after_control = server.received_requests().await.unwrap().len();
        drop(server);
        fx.teardown().await;

        for (uri, status) in refused {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        }
        assert_eq!(
            hits_after_refusals, 0,
            "refused before any upstream request"
        );
        assert_eq!(control, StatusCode::OK, "positive control");
        assert!(hits_after_control > 0, "the control reaches the upstream");
    }

    #[tokio::test]
    async fn gallery_asset_scans_recapitalised_package_and_refuses_unknown_types() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_scan_service::ProxyScanService;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let vsix = b"item4-vulnerable-vsix-bytes";
        Mock::given(method("GET"))
            .and(path(
                "/vscode/asset/RedHat/VSCode-YAML/1.0.0/Microsoft.VisualStudio.Services.VSIXPackage",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix.to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/vscode/asset/RedHat/VSCode-YAML/1.0.0/Microsoft.VisualStudio.Code.WebResources",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vsix.to_vec()))
            .expect(0)
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        let digest = proxy_helpers::sha256_hex(&Bytes::from_static(vsix));
        ProxyScanService::new(fx.pool.clone())
            .record_verdict(
                &digest,
                "grype",
                "vulnerable",
                1,
                1,
                0,
                0,
                0,
                Some("critical"),
                Some("grype-0.99.0-test"),
                Some(fx.repo_id),
            )
            .await
            .expect("seed vulnerable verdict");

        let get = |asset: &str| {
            tdh::get(format!(
                "/{}/asset/RedHat/VSCode-YAML/1.0.0/universal/{asset}",
                fx.repo_key
            ))
        };
        let (status, _) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            get("microsoft.visualstudio.services.vsixpackage"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a re-capitalised package asset type must reach the scan gate"
        );
        let (status, _) = tdh::send(
            tdh::router_anon(super::router(), state),
            get("Microsoft.VisualStudio.Code.WebResources"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
            .bind(&digest)
            .execute(&fx.pool)
            .await
            .expect("cleanup proxy_scan_results");
        drop(server);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn gallery_asset_uses_openvsx_sibling_endpoint_with_platform() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let body = b"# extension readme\n";
        Mock::given(method("GET"))
            .and(path(
                "/vscode/asset/publisher/extension/1.2.3/Microsoft.VisualStudio.Services.Content.Details",
            ))
            .and(query_param("targetPlatform", "linux-x64"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .expect(1)
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (state, _cache) = rewire_remote_gallery(&fx, &gallery_root).await;
        let (status, received) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{}/asset/publisher/extension/1.2.3/linux-x64/Microsoft.VisualStudio.Services.Content.Details",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&received[..], body);
        drop(server);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_remote_vsix_download_streams_upstream_blob_1608() {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        let server = MockServer::start().await;
        // A small deterministic body stands in for a large artifact; the point
        // is to exercise the streaming pull-through branch (proxy_fetch_streaming)
        // added in #1608 Phase 4, not the body size.
        let blob: &[u8] = b"\x00\x01\x02 #1608 phase4 streamed proxy blob \x03\x04\x05";
        Mock::given(method("GET"))
            .and(path("/extensions/ms-python/python/1.0.0/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        let app = tdh::router_anon(super::router(), state);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{key}/extensions/ms-python/python/1.0.0/download",
                key = fx.repo_key
            )),
        )
        .await;

        let teardown = || async { fx.teardown().await };
        if status != axum::http::StatusCode::OK {
            teardown().await;
            panic!("expected 200 from streamed remote download, got {status}");
        }
        assert_eq!(&body[..], blob, "streamed body must equal upstream bytes");
        teardown().await;
    }

    /// #5685: an extension publish (`publish_extension`'s `storage.put`)
    /// against a store that is down answers `503` with `Retry-After`, and
    /// against one that is full `507` without it; the legacy VSIX download of
    /// a published extension (`download_vsix`'s `get_stream`) answers the
    /// outage `503`. Neither body echoes the backend error. Both sites
    /// answered a hard-coded `500`.
    #[tokio::test]
    async fn extension_publish_and_download_maps_storage_outage_and_full_without_echoing_the_error_5685(
    ) {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::header::RETRY_AFTER;

        let publish = |version: &'static str, body: &'static [u8], key: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/{key}/api/extensions"))
                .header("x-publisher", "outage5685")
                .header("x-extension-name", "tools")
                .header("x-extension-version", version)
                .body(axum::body::Body::from(body))
                .unwrap()
        };

        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let (status, body) = tdh::send(
            fx.router_with_auth(super::router()),
            publish("1.0.0", b"vsix-bytes-5685", &fx.repo_key),
        )
        .await;
        assert!(
            status.is_success(),
            "publish while storage works: {status} {}",
            String::from_utf8_lossy(&body)
        );

        for (message, want) in [
            (
                tdh::minio_unreachable_error(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                tdh::minio_quota_exceeded_error(),
                axum::http::StatusCode::INSUFFICIENT_STORAGE,
            ),
        ] {
            let state =
                tdh::route_repo_to_failing_storage(&fx.pool, &fx.state, fx.repo_id, &message).await;
            let app = tdh::router_with_auth(
                super::router(),
                state.clone(),
                tdh::make_auth(fx.user_id, &fx.username),
            );
            let (status, body, headers) =
                tdh::send_with_headers(app, publish("2.0.0", b"vsix-bytes-outage", &fx.repo_key))
                    .await;
            assert_eq!(status, want, "publish: {}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(RETRY_AFTER),
                want == axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            tdh::assert_no_storage_backend_text("vscode publish", &body);

            if want == axum::http::StatusCode::SERVICE_UNAVAILABLE {
                let app = tdh::router_with_auth(
                    super::router(),
                    state.clone(),
                    tdh::make_auth(fx.user_id, &fx.username),
                );
                let (status, body, headers) = tdh::send_with_headers(
                    app,
                    tdh::get(format!(
                        "/{}/extensions/outage5685/tools/1.0.0/download",
                        fx.repo_key
                    )),
                )
                .await;
                assert_eq!(status, want, "download: {}", String::from_utf8_lossy(&body));
                assert!(headers.contains_key(RETRY_AFTER));
                tdh::assert_no_storage_backend_text("vscode download", &body);
            }
        }
        fx.teardown().await;
    }
    use super::*;

    // -----------------------------------------------------------------------
    // extract_credentials — Bearer token
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // extract_credentials — Basic auth
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // extract_credentials — edge cases
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // build_extension_id
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_extension_id() {
        assert_eq!(
            build_extension_id("ms-python", "python"),
            "ms-python.python"
        );
    }

    #[test]
    fn test_build_extension_id_complex() {
        assert_eq!(
            build_extension_id("esbenp", "prettier-vscode"),
            "esbenp.prettier-vscode"
        );
    }

    #[test]
    fn test_build_extension_id_single_char() {
        assert_eq!(build_extension_id("a", "b"), "a.b");
    }

    // -----------------------------------------------------------------------
    // build_vsix_filename
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_vsix_filename() {
        assert_eq!(
            build_vsix_filename("ms-python", "python", "2024.1.0"),
            "ms-python.python-2024.1.0.vsix"
        );
    }

    #[test]
    fn test_build_vsix_filename_prerelease() {
        assert_eq!(
            build_vsix_filename("ms-vscode", "cpptools", "1.18.0-insiders"),
            "ms-vscode.cpptools-1.18.0-insiders.vsix"
        );
    }

    #[test]
    fn test_build_vsix_filename_ends_with_vsix() {
        let f = build_vsix_filename("a", "b", "1.0.0");
        assert!(f.ends_with(".vsix"));
    }

    // -----------------------------------------------------------------------
    // build_vscode_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_vscode_artifact_path() {
        assert_eq!(
            build_vscode_artifact_path("ms-python", "python", "2024.1.0"),
            "ms-python/python/ms-python.python-2024.1.0.vsix"
        );
    }

    #[test]
    fn test_build_vscode_artifact_path_contains_publisher() {
        let path = build_vscode_artifact_path("esbenp", "prettier-vscode", "10.1.0");
        assert!(path.starts_with("esbenp/"));
    }

    #[test]
    fn test_build_vscode_artifact_path_contains_name() {
        let path = build_vscode_artifact_path("redhat", "vscode-yaml", "1.14.0");
        assert!(path.contains("/vscode-yaml/"));
    }

    // -----------------------------------------------------------------------
    // build_vscode_storage_key
    // -----------------------------------------------------------------------

    /// The key on a filesystem backend, which keeps the legacy flat layout.
    fn fs_vscode_storage_key(publisher: &str, name: &str, version: &str) -> String {
        build_vscode_storage_key(
            crate::storage::StorageKeyScheme::RepoScoped,
            "filesystem",
            uuid::Uuid::new_v4(),
            publisher,
            name,
            version,
        )
    }

    #[test]
    fn test_build_vscode_storage_key() {
        assert_eq!(
            fs_vscode_storage_key("esbenp", "prettier-vscode", "10.1.0"),
            "vscode/esbenp/prettier-vscode/esbenp.prettier-vscode-10.1.0.vsix"
        );
    }

    #[test]
    fn test_build_vscode_storage_key_starts_with_vscode() {
        let key = fs_vscode_storage_key("ms-python", "python", "1.0.0");
        assert!(key.starts_with("vscode/"));
    }

    #[test]
    fn test_build_vscode_storage_key_ends_with_vsix() {
        let key = fs_vscode_storage_key("ms-vscode", "cpptools", "1.18.0");
        assert!(key.ends_with(".vsix"));
    }

    #[test]
    fn vscode_storage_key_is_repo_scoped_on_cloud_5662() {
        use crate::storage::StorageKeyScheme;
        let repo_id = uuid::Uuid::new_v4();
        let key = |scheme, backend| {
            build_vscode_storage_key(
                scheme,
                backend,
                repo_id,
                "esbenp",
                "prettier-vscode",
                "10.1.0",
            )
        };
        let path = "esbenp/prettier-vscode/esbenp.prettier-vscode-10.1.0.vsix";
        for backend in ["s3", "gcs", "azure"] {
            assert_eq!(
                key(StorageKeyScheme::RepoScoped, backend),
                format!("vscode/{repo_id}/{path}"),
                "{backend}"
            );
            assert_eq!(
                key(StorageKeyScheme::Flat, backend),
                format!("vscode/{path}"),
                "{backend}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // build_vscode_download_url
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_vscode_download_url() {
        assert_eq!(
            build_vscode_download_url("vscode-local", "ms-vscode", "cpptools", "1.18.0", None)
                .unwrap(),
            "/vscode/vscode-local/extensions/ms-vscode/cpptools/1.18.0/download"
        );
    }

    #[test]
    fn legacy_download_url_preserves_known_hosted_targets() {
        let path = "/vscode/repo/extensions/pub/ext/1/download";
        for (stored, suffix) in [
            (" Darwin-ARM64 ", "?targetPlatform=darwin-arm64"),
            ("universal", ""),
            (" ", ""),
        ] {
            let metadata = serde_json::json!({"target_platform": stored});
            assert_eq!(
                build_vscode_download_url("repo", "pub", "ext", "1", Some(&metadata)).unwrap(),
                format!("{path}{suffix}")
            );
        }
    }

    #[test]
    fn legacy_download_url_omits_unsupported_targets() {
        for target in [
            serde_json::json!("linux-x64&other"),
            serde_json::json!("future-arm64"),
            serde_json::json!(42),
        ] {
            let metadata = serde_json::json!({"target_platform": target});
            assert!(
                build_vscode_download_url("repo", "pub", "ext", "1", Some(&metadata)).is_none()
            );
        }
    }

    #[test]
    fn test_build_vscode_download_url_starts_with_vscode() {
        let url = build_vscode_download_url("repo", "pub", "ext", "1.0.0", None).unwrap();
        assert!(url.starts_with("/vscode/"));
    }

    #[test]
    fn test_build_vscode_download_url_ends_with_download() {
        let url = build_vscode_download_url("repo", "pub", "ext", "1.0.0", None).unwrap();
        assert!(url.ends_with("/download"));
    }

    // -----------------------------------------------------------------------
    // build_vsix_download_filename
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_vsix_download_filename() {
        assert_eq!(
            build_vsix_download_filename("redhat", "vscode-yaml", "1.14.0"),
            "redhat.vscode-yaml-1.14.0.vsix"
        );
    }

    #[test]
    fn test_build_vsix_download_filename_contains_publisher() {
        let f = build_vsix_download_filename("ms-python", "python", "2024.1.0");
        assert!(f.starts_with("ms-python."));
    }

    #[test]
    fn test_build_vsix_download_filename_ends_with_vsix() {
        let f = build_vsix_download_filename("a", "b", "1.0.0");
        assert!(f.ends_with(".vsix"));
    }

    // -----------------------------------------------------------------------
    // build_vscode_metadata
    // -----------------------------------------------------------------------

    fn legacy_manifest(publisher: &str, name: &str, version: &str) -> VsixMetadata {
        vscode_extensions::legacy_vsix_metadata(publisher, name, version)
            .expect("test coordinates are safe")
    }

    #[test]
    fn test_build_vscode_metadata() {
        let meta = build_vscode_metadata(&legacy_manifest("ms-python", "python", "2024.1.0"));
        assert_eq!(meta["publisher"], "ms-python");
        assert_eq!(meta["extension_name"], "python");
        assert_eq!(meta["version"], "2024.1.0");
        assert_eq!(meta["filename"], "ms-python.python-2024.1.0.vsix");
    }

    /// A legacy-path row and a pre-#3961 row must be indistinguishable.
    #[test]
    fn test_build_vscode_metadata_has_four_keys() {
        let meta = build_vscode_metadata(&legacy_manifest("a", "b", "1.0.0"));
        assert_eq!(meta.as_object().unwrap().len(), 4);
    }

    #[test]
    fn test_build_vscode_metadata_has_all_keys() {
        let meta = build_vscode_metadata(&legacy_manifest("pub", "ext", "1.0.0"));
        let obj = meta.as_object().unwrap();
        assert!(obj.contains_key("publisher"));
        assert!(obj.contains_key("extension_name"));
        assert!(obj.contains_key("version"));
        assert!(obj.contains_key("filename"));
    }

    /// Everything the archive adds reaches the stored row, which is all a later
    /// gallery query can answer from.
    #[test]
    fn vsix_metadata_row_carries_every_gallery_visible_field() {
        let manifest = VsixMetadata {
            publisher: "acme".to_string(),
            name: "demo".to_string(),
            version: "1.0.0".to_string(),
            display_name: Some("Acme Demo".to_string()),
            description: Some("Demonstrates things.".to_string()),
            engine: Some("^1.75.0".to_string()),
            target_platform: Some("darwin-arm64".to_string()),
            icon: Some("images/icon.png".to_string()),
            categories: vec!["Linters".to_string()],
            extension_dependencies: vec!["acme.core".to_string()],
            extension_pack: vec!["acme.extra".to_string()],
            prerelease: true,
        };
        let meta = build_vscode_metadata(&manifest);
        assert_eq!(meta["engine"], "^1.75.0");
        assert_eq!(meta["display_name"], "Acme Demo");
        assert_eq!(meta["description"], "Demonstrates things.");
        assert_eq!(meta["target_platform"], "darwin-arm64");
        assert_eq!(meta["icon"], "images/icon.png");
        assert_eq!(meta["categories"], serde_json::json!(["Linters"]));
        assert_eq!(
            meta["extension_dependencies"],
            serde_json::json!(["acme.core"])
        );
        assert_eq!(meta["extension_pack"], serde_json::json!(["acme.extra"]));
        assert_eq!(meta["prerelease"], true);
        // The legacy keys are still there, unchanged.
        assert_eq!(meta["filename"], "acme.demo-1.0.0.vsix");
    }

    /// An absent field is an absent key, never an explicit null.
    #[test]
    fn vsix_metadata_row_omits_what_the_manifest_did_not_say() {
        let meta = build_vscode_metadata(&VsixMetadata {
            publisher: "acme".to_string(),
            name: "demo".to_string(),
            version: "1.0.0".to_string(),
            engine: Some("^1.75.0".to_string()),
            ..VsixMetadata::default()
        });
        let object = meta.as_object().expect("an object");
        for absent in [
            "display_name",
            "description",
            "target_platform",
            "icon",
            "categories",
            "extension_dependencies",
            "extension_pack",
            "prerelease",
        ] {
            assert!(
                !object.contains_key(absent),
                "{absent} must be absent, not null"
            );
        }
    }

    /// Silence asserts nothing; a disagreement is a client error.
    #[test]
    fn publish_headers_are_checked_against_the_archive() {
        let manifest = VsixMetadata {
            publisher: "acme".to_string(),
            name: "demo".to_string(),
            version: "1.0.0".to_string(),
            engine: Some("^1.75.0".to_string()),
            ..VsixMetadata::default()
        };
        let headers = |pairs: &[(&str, &str)]| {
            let mut headers = HeaderMap::new();
            for (key, value) in pairs {
                headers.insert(
                    axum::http::HeaderName::from_bytes(key.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                );
            }
            headers
        };

        assert_eq!(vsix_header_conflict(&HeaderMap::new(), &manifest), None);
        // Differing case is the same extension.
        assert_eq!(
            vsix_header_conflict(
                &headers(&[("x-publisher", "ACME"), ("x-extension-name", "Demo")]),
                &manifest
            ),
            None
        );
        // A version differing at all is a different version.
        assert!(
            vsix_header_conflict(&headers(&[("x-extension-version", "1.0.1")]), &manifest)
                .is_some_and(|message| message.contains("1.0.1")),
            "a version mismatch must name the asserted version"
        );
        assert!(
            vsix_header_conflict(&headers(&[("x-publisher", "evilcorp")]), &manifest).is_some()
        );
        // Whitespace-only asserts nothing.
        assert_eq!(
            vsix_header_conflict(&headers(&[("x-publisher", "  ")]), &manifest),
            None
        );
    }

    /// The legacy path needs a complete header set, and its coordinates are now
    /// validated before they become a storage key.
    #[test]
    fn legacy_publish_needs_all_three_headers() {
        let mut headers = HeaderMap::new();
        assert!(legacy_publish_manifest(&headers).is_none());
        headers.insert("x-publisher", "acme".parse().unwrap());
        assert!(legacy_publish_manifest(&headers).is_none());
        headers.insert("x-extension-name", "demo".parse().unwrap());
        assert!(legacy_publish_manifest(&headers).is_none());
        headers.insert("x-extension-version", "1.0.0".parse().unwrap());
        let manifest = legacy_publish_manifest(&headers)
            .expect("a complete header set")
            .expect("safe coordinates");
        assert_eq!(manifest.publisher, "acme");
        assert_eq!(manifest.engine, None);

        headers.insert("x-publisher", "../../etc".parse().unwrap());
        assert!(legacy_publish_manifest(&headers)
            .expect("a complete header set")
            .is_err());
    }

    // -----------------------------------------------------------------------
    // build_vscode_publish_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_vscode_publish_response() {
        let resp = build_vscode_publish_response("ms-python", "python", "2024.1.0");
        assert_eq!(resp["publisher"], "ms-python");
        assert_eq!(resp["name"], "python");
        assert_eq!(resp["version"], "2024.1.0");
        assert_eq!(resp["message"], "Successfully published extension");
    }

    #[test]
    fn test_build_vscode_publish_response_has_message() {
        let resp = build_vscode_publish_response("a", "b", "1.0.0");
        assert!(resp["message"].as_str().unwrap().contains("published"));
    }

    #[test]
    fn test_build_vscode_publish_response_four_keys() {
        let resp = build_vscode_publish_response("a", "b", "1.0.0");
        assert_eq!(resp.as_object().unwrap().len(), 4);
    }

    // -----------------------------------------------------------------------
    // SHA256 computation
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256_computation() {
        let data = b"fake VSIX content";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let hash = format!("{:x}", hasher.finalize());

        assert_eq!(hash.len(), 64);

        // Same data produces same hash
        let mut hasher2 = Sha256::new();
        hasher2.update(data);
        let hash2 = format!("{:x}", hasher2.finalize());
        assert_eq!(hash, hash2);
    }

    /// #3813: the private refusal body is unchanged from before the
    /// visibility axis existed; only `internal` gets the new wording.
    #[tokio::test]
    async fn non_public_gallery_forbidden_keeps_the_private_body_verbatim() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: "vsx".to_string(),
            storage_path: "/data/vsx".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: None,
            format: "vscode".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        #[allow(clippy::disallowed_methods)]
        // streaming-invariant: test helper exempt — buffering a small error body in a test assertion is not an artifact path (#1608)
        async fn body(resp: Response) -> (StatusCode, String) {
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }

        let (status, private) = body(non_public_gallery_forbidden(
            &repo,
            RepositoryVisibility::Private,
        ))
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            private,
            "VS Code gallery routes are public-only: repository vsx is private. Gallery clients \
             cannot present a credential, so private galleries are not supported. Make the \
             repository public or use the /vscode/vsx/extensions/... routes."
        );

        let (status, internal) = body(non_public_gallery_forbidden(
            &repo,
            RepositoryVisibility::Internal,
        ))
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            internal.contains("repository vsx is internal"),
            "{internal}"
        );
        assert!(!internal.contains("is private"), "{internal}");
    }

    // -----------------------------------------------------------------------
    // RepoInfo struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_repo_info_hosted() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/data/vscode-local".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "hosted".to_string(),
            upstream_url: None,
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.storage_path, "/data/vscode-local");
        assert_eq!(repo.repo_type, "hosted");
        assert!(repo.upstream_url.is_none());
    }

    #[test]
    fn test_repo_info_remote() {
        let repo = RepoInfo {
            id: uuid::Uuid::new_v4(),
            key: String::new(),
            storage_path: "/data/vscode-remote".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "remote".to_string(),
            upstream_url: Some(
                "https://marketplace.visualstudio.com/_apis/public/gallery".to_string(),
            ),
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(repo.repo_type, "remote");
        assert!(repo.upstream_url.is_some());
    }
}

// ---------------------------------------------------------------------------
// #3956: a hosted repository answers the gallery protocol from its own rows.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod hosted_gallery_tests {
    use super::*;

    fn row(
        id: &str,
        version: &str,
        published: &str,
        metadata: serde_json::Value,
    ) -> HostedGalleryRow {
        (
            id.to_string(),
            Some(version.to_string()),
            gallery_parse_last_updated(published).expect("test timestamp"),
            Some(metadata),
        )
    }

    fn metadata(publisher: &str, name: &str, target_platform: Option<&str>) -> serde_json::Value {
        let mut metadata = serde_json::json!({
            "publisher": publisher,
            "extension_name": name,
            "display_name": "Acme Demo",
            "description": "Demonstrates things.",
            "engine": "^1.75.0",
            "categories": ["Linters"],
        });
        if let Some(target_platform) = target_platform {
            metadata["target_platform"] = serde_json::json!(target_platform);
        }
        metadata
    }

    fn demo() -> Vec<HostedExtension> {
        hosted_extensions(vec![
            row(
                "acme.demo",
                "1.0.0",
                "2024-01-01T00:00:00Z",
                metadata("acme", "demo", None),
            ),
            row(
                "acme.demo",
                "2.0.0",
                "2024-02-01T00:00:00Z",
                metadata("acme", "demo", Some("linux-x64")),
            ),
            row(
                "other.tool",
                "0.1.0",
                "2024-03-01T00:00:00Z",
                metadata("other", "tool", None),
            ),
        ])
    }

    fn base_url() -> RequestBaseUrl {
        RequestBaseUrl("https://ak.example".to_string())
    }

    fn query_body(criteria: serde_json::Value, flags: u32) -> HostedGalleryQuery {
        let body = Bytes::from(
            serde_json::json!({
                "filters": [{ "criteria": criteria, "pageNumber": 1, "pageSize": 10 }],
                "flags": flags,
            })
            .to_string(),
        );
        hosted_gallery_query(
            serde_json::from_slice::<GalleryQueryRequest>(&body)
                .ok()
                .as_ref(),
        )
    }

    /// Rows collapse into extensions, newest version first.
    #[test]
    fn rows_group_into_extensions_newest_first() {
        let extensions = demo();
        assert_eq!(extensions.len(), 2);
        let demo = &extensions[0];
        assert_eq!(demo.publisher, "acme");
        assert_eq!(demo.name, "demo");
        assert_eq!(demo.display_name.as_deref(), Some("Acme Demo"));
        assert_eq!(
            demo.versions
                .iter()
                .map(|version| version.version.as_str())
                .collect::<Vec<_>>(),
            vec!["2.0.0", "1.0.0"]
        );
        assert_eq!(demo.versions[0].target_platform, "linux-x64");
        assert_eq!(demo.versions[1].target_platform, DEFAULT_TARGET_PLATFORM);

        // No metadata row: the extension id still carries `publisher.name`.
        let bare = hosted_extensions(vec![(
            "acme.demo".to_string(),
            Some("1.0.0".to_string()),
            Utc::now(),
            None,
        )]);
        assert_eq!(bare.len(), 1);
        assert_eq!(bare[0].publisher, "acme");
        assert_eq!(bare[0].engine_of_first(), None);

        // Unusable: no publisher/name to address it by, or no version.
        assert!(hosted_extensions(vec![(
            "nodots".to_string(),
            Some("1.0.0".to_string()),
            Utc::now(),
            None
        )])
        .is_empty());
        assert!(
            hosted_extensions(vec![("acme.demo".to_string(), None, Utc::now(), None)]).is_empty()
        );
    }

    /// The file entry is what installs the extension.
    #[test]
    fn version_entry_carries_the_package_engine_and_platform() {
        let extensions = demo();
        let json = hosted_extension_json(
            &extensions[0],
            &base_url(),
            "vscode-internal",
            GALLERY_LATEST_VERSION_QUERY_FLAGS,
        );
        let version = &json["versions"][0];
        assert_eq!(version["version"], "2.0.0");
        assert_eq!(version["targetPlatform"], "linux-x64");
        assert_eq!(
            version["files"][0]["assetType"], GALLERY_VSIX_ASSET_TYPE,
            "without a VSIXPackage file entry there is no install"
        );
        assert_eq!(
            version["files"][0]["source"],
            "https://ak.example/vscode/vscode-internal/extensions/acme/demo/2.0.0/download?targetPlatform=linux-x64"
        );
        assert_eq!(
            version["assetUri"],
            "https://ak.example/vscode/vscode-internal/asset/acme/demo/2.0.0/linux-x64"
        );
        assert_eq!(version["fallbackAssetUri"], version["assetUri"]);
        assert_eq!(
            version["properties"][0]["key"], GALLERY_ENGINE_PROPERTY,
            "a client cannot decide compatibility without the engine range"
        );
        assert_eq!(version["properties"][0]["value"], "^1.75.0");
        assert!(version["lastUpdated"].is_string());
        assert_eq!(json["displayName"], "Acme Demo");
        assert_eq!(json["shortDescription"], "Demonstrates things.");
        assert_eq!(
            json["flags"], "public",
            "#6514: clients read `flags` as a string, null fails their search"
        );
        assert_eq!(json["categories"], serde_json::json!(["Linters"]));

        // A platform-independent build omits `targetPlatform`.
        let platformless = hosted_extension_json(
            &extensions[1],
            &base_url(),
            "vscode-internal",
            GALLERY_LATEST_VERSION_QUERY_FLAGS,
        );
        assert_eq!(
            platformless["versions"][0]["files"][0]["source"],
            "https://ak.example/vscode/vscode-internal/extensions/other/tool/0.1.0/download"
        );
        assert!(platformless["versions"][0].get("targetPlatform").is_none());
        assert_eq!(
            platformless["versions"][0]["assetUri"],
            "https://ak.example/vscode/vscode-internal/asset/other/tool/0.1.0/universal"
        );
        assert_eq!(
            platformless["versions"][0]["fallbackAssetUri"],
            platformless["versions"][0]["assetUri"]
        );
    }

    #[test]
    fn invalid_hosted_target_has_no_package_link() {
        let mut extensions = demo();
        for target in ["linux-x64&other", "unknown-x64"] {
            extensions[0].versions[0].target_platform = target.into();
            let entry = hosted_extension_json(
                &extensions[0],
                &base_url(),
                "repo",
                GALLERY_LATEST_VERSION_QUERY_FLAGS,
            );
            let version = &entry["versions"][0];
            assert_eq!(version["targetPlatform"], target);
            assert_eq!(version["properties"][0]["value"], "^1.75.0");
            for field in ["files", "assetUri", "fallbackAssetUri"] {
                assert!(version.get(field).is_none(), "{target} exposed {field}");
            }
        }
    }

    /// A client gets only what its flags asked for.
    #[test]
    fn flags_decide_what_a_version_carries() {
        let extensions = demo();
        let json = hosted_extension_json(&extensions[0], &base_url(), "repo", 0);
        assert_eq!(json["versions"].as_array().map(Vec::len), Some(1));
        assert!(json["versions"][0].get("files").is_none());
        assert!(json["versions"][0].get("properties").is_none());
        assert!(json["versions"][0].get("assetUri").is_none());
        assert!(json["versions"][0].get("fallbackAssetUri").is_none());
        assert!(json.get("categories").is_none());

        let all = hosted_extension_json(
            &extensions[0],
            &base_url(),
            "repo",
            GALLERY_INCLUDE_VERSIONS_FLAG,
        );
        assert_eq!(all["versions"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn latest_keeps_one_build_per_normalized_platform() {
        let build = |version, date, platform| {
            row(
                "acme.demo",
                version,
                date,
                metadata("acme", "demo", platform),
            )
        };
        let extensions = hosted_extensions(vec![
            build("1.0.0", "2024-01-01T00:00:00Z", Some("linux-x64")),
            build("2.0.0", "2024-03-01T00:00:00Z", Some("darwin-arm64")),
            build("1.0.0", "2024-01-02T00:00:00Z", None),
            build("2.0.0", "2024-02-01T00:00:00Z", Some("universal")),
            build("2.0.0", "2024-04-01T00:00:00Z", Some("Linux-X64")),
        ]);
        let render = |flags| hosted_extension_json(&extensions[0], &base_url(), "repo", flags);
        for flags in [
            GALLERY_LATEST_VERSION_ONLY_FLAG,
            GALLERY_LATEST_VERSION_QUERY_FLAGS,
        ] {
            let json = render(flags);
            let versions = json["versions"].as_array().unwrap();
            assert_eq!(versions.len(), 3);
            assert!(versions.iter().all(|v| v["version"] == "2.0.0"));
            assert_eq!(versions[0]["targetPlatform"], "linux-x64");
            assert_eq!(versions[1]["targetPlatform"], "darwin-arm64");
            assert!(versions[2].get("targetPlatform").is_none());
            for version in versions {
                assert_eq!(
                    version.get("files").is_some(),
                    flags & GALLERY_INCLUDE_FILES_FLAG != 0
                );
            }
        }
        let history = render(GALLERY_INCLUDE_VERSIONS_FLAG);
        assert_eq!(history["versions"].as_array().unwrap().len(), 5);
    }

    /// `TotalCount` is the count of every match, not the page length, and an
    /// empty page is still a well-formed envelope. Selection and paging run in
    /// SQL; `hosted_gallery_db_tests` covers them.
    #[test]
    fn page_envelope_counts_every_match() {
        let extensions = demo();
        let json = hosted_gallery_page(&extensions[..1], 7, &base_url(), "repo", 0);
        assert_eq!(
            json["results"][0]["extensions"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(json["results"][0]["extensions"][0]["extensionName"], "demo");
        assert_eq!(
            json["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"],
            7
        );

        let empty = hosted_gallery_page(&[], 0, &base_url(), "repo", 0);
        assert_eq!(empty["results"][0]["extensions"], serde_json::json!([]));
        assert_eq!(
            empty["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"],
            0
        );
    }

    /// Mistaking a qualifier for an identity would answer every VS Code search
    /// with an empty page.
    #[test]
    fn qualifier_criteria_do_not_select() {
        let query = query_body(
            serde_json::json!([
                { "filterType": 8, "value": "Microsoft.VisualStudio.Code" },
                { "filterType": 12, "value": "4096" },
            ]),
            0,
        );
        assert_eq!(
            query,
            HostedGalleryQuery {
                identities: Vec::new(),
                search: None,
                page_number: 1,
                page_size: 10,
            }
        );
    }

    /// A page number too large for an `i64` is a page past the end, not a
    /// negative OFFSET.
    #[test]
    fn hosted_gallery_offset_is_never_negative() {
        let offset = |page_number: usize| {
            hosted_gallery_offset(&HostedGalleryQuery {
                page_number,
                page_size: 10,
                ..HostedGalleryQuery::default()
            })
        };
        assert_eq!(offset(0), 0);
        assert_eq!(offset(1), 0);
        assert_eq!(offset(3), 20);
        assert_eq!(offset(1 << 63), i64::MAX);
        assert_eq!(offset(usize::MAX), i64::MAX);
    }

    impl HostedExtension {
        fn engine_of_first(&self) -> Option<&str> {
            self.versions.first()?.engine.as_deref()
        }
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod virtual_gallery_tests {
    use super::*;

    fn extension(publisher: &str, name: &str, marker: &str) -> serde_json::Value {
        serde_json::json!({
            "publisher": { "publisherName": publisher },
            "extensionName": name,
            "displayName": marker,
            "versions": [{ "version": "1.0.0" }],
        })
    }

    /// The first member that knows an extension describes it, which is how an
    /// operator shadows a public extension with an internal one.
    #[test]
    fn first_member_wins_and_totals_sum() {
        let (merged, total) = merge_virtual_gallery_extensions(vec![
            VirtualGalleryPage {
                extensions: vec![extension("acme", "demo", "hosted")],
                total: 1,
                withheld: vec!["acme.held".to_string()],
            },
            VirtualGalleryPage {
                extensions: vec![
                    extension("ACME", "Demo", "upstream"),
                    extension("Acme", "Held", "upstream"),
                    extension("other", "tool", "upstream"),
                ],
                total: 40,
                withheld: Vec::new(),
            },
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0]["displayName"], "hosted",
            "the higher-priority member describes a shared identity"
        );
        assert_eq!(merged[1]["extensionName"], "tool");
        assert_eq!(total, 41);
    }

    /// An unaddressable entry must not shadow a usable one.
    #[test]
    fn unaddressable_entries_are_dropped() {
        let (merged, _) = merge_virtual_gallery_extensions(vec![VirtualGalleryPage {
            extensions: vec![
                serde_json::json!({ "extensionName": "no-publisher" }),
                extension("acme", "demo", "hosted"),
            ],
            total: 2,
            withheld: Vec::new(),
        }]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["extensionName"], "demo");
    }
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod virtual_gallery_db_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    /// A hosted member holding one extension, at `priority`.
    pub(super) async fn hosted_member(
        fx: &tdh::Fixture,
        publisher: &str,
        name: &str,
        display_name: &str,
        public: bool,
        priority: i32,
    ) -> String {
        let (member_id, member_key, storage_dir) =
            tdh::create_repo(&fx.pool, "local", "vscode").await;
        if public {
            tdh::publish_repo(&fx.pool, member_id).await;
        }
        let repo_info = tdh::make_repo_info(member_id, &member_key, &storage_dir, "local", None);
        seed_member_extension(fx, &repo_info, publisher, name, display_name).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, priority).await;
        member_key
    }

    /// One `1.0.0` extension in a hosted member.
    async fn seed_member_extension(
        fx: &tdh::Fixture,
        repo_info: &crate::api::handlers::proxy_helpers::RepoInfo,
        publisher: &str,
        name: &str,
        display_name: &str,
    ) {
        let id = format!("{publisher}.{name}");
        let artifact_id = tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            repo_info,
            &format!("vscode/{publisher}/{name}/{id}-1.0.0.vsix"),
            &format!("{publisher}/{name}/{id}-1.0.0.vsix"),
            &id,
            "1.0.0",
            "application/vsix",
            axum::body::Bytes::from_static(b"vsix"),
            fx.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata)
             VALUES ($1, 'vscode', $2)",
        )
        .bind(artifact_id)
        .bind(serde_json::json!({
            "publisher": publisher,
            "extension_name": name,
            "version": "1.0.0",
            "engine": "^1.75.0",
            "target_platform": "linux-x64",
            "display_name": display_name,
        }))
        .execute(&fx.pool)
        .await
        .expect("seed artifact_metadata");
    }

    /// A public Remote member proxying `gallery_root`, linked at `priority`,
    /// and a state whose proxy service can reach it.
    pub(super) async fn remote_member(
        fx: &tdh::Fixture,
        gallery_root: &str,
        priority: i32,
    ) -> (String, crate::api::SharedState, tempfile::TempDir) {
        let (member_id, member_key, _) = tdh::create_repo(&fx.pool, "remote", "vscode").await;
        tdh::publish_repo(&fx.pool, member_id).await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(gallery_root)
            .bind(member_id)
            .execute(&fx.pool)
            .await
            .expect("point the member at its gallery");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, priority).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), dir.path().to_str().unwrap(), proxy);
        (member_key, state, dir)
    }

    /// An unfiltered query for page `page_number` of `page_size`.
    pub(super) fn page_body(page_number: u32, page_size: u32) -> serde_json::Value {
        serde_json::json!({
            "filters": [{
                "criteria": [{ "filterType": 8, "value": "Microsoft.VisualStudio.Code" }],
                "pageNumber": page_number,
                "pageSize": page_size,
            }],
            "flags": 950,
        })
    }

    async fn query(fx: &tdh::Fixture) -> (StatusCode, serde_json::Value) {
        query_via(
            fx.router_anon(super::router()),
            &fx.repo_key,
            page_body(1, 10),
        )
        .await
    }

    pub(super) async fn query_via(
        app: axum::Router,
        repo_key: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let body = body.to_string();
        let (status, response) = tdh::send(
            app,
            tdh::post(
                format!("/{repo_key}/gallery/extensionquery"),
                "application/json",
                axum::body::Bytes::from(body),
            ),
        )
        .await;
        (
            status,
            serde_json::from_slice(&response).unwrap_or(serde_json::Value::Null),
        )
    }

    fn extension_names(json: &serde_json::Value) -> Vec<String> {
        json["results"][0]["extensions"]
            .as_array()
            .map(|extensions| {
                extensions
                    .iter()
                    .filter_map(|extension| extension["extensionName"].as_str())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// V1: a remote member whose upstream fails contributes nothing, and the
    /// hosted member's entries are still served.
    #[tokio::test]
    async fn a_failing_remote_member_does_not_fail_the_aggregate() {
        use wiremock::matchers::method;
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        hosted_member(&fx, "acme", "demo", "hosted", true, 1).await;
        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let (_, state, _cache) = remote_member(&fx, &gallery_root, 2).await;

        let (status, json) = query_via(
            tdh::router_anon(super::router(), state),
            &fx.repo_key,
            page_body(1, 10),
        )
        .await;
        let upstream_calls = server
            .received_requests()
            .await
            .map_or(0, |calls| calls.len());
        drop(server);
        fx.teardown().await;

        assert!(upstream_calls > 0, "the remote member must have been asked");
        assert_eq!(status, StatusCode::OK, "got: {json}");
        assert_eq!(extension_names(&json), vec!["demo"]);
    }

    /// V3: a hosted member is paged by the client's own `pageNumber` and
    /// `pageSize`, so page 2 does not repeat page 1's hits.
    #[tokio::test]
    async fn hosted_members_are_paged_like_a_hosted_repository() {
        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let (member_id, member_key, storage_dir) =
            tdh::create_repo(&fx.pool, "local", "vscode").await;
        tdh::publish_repo(&fx.pool, member_id).await;
        let repo_info = tdh::make_repo_info(member_id, &member_key, &storage_dir, "local", None);
        for name in ["alpha", "beta", "gamma"] {
            seed_member_extension(&fx, &repo_info, "acme", name, name).await;
        }
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, 1).await;

        let (_, first) = query_via(
            fx.router_anon(super::router()),
            &fx.repo_key,
            page_body(1, 2),
        )
        .await;
        let (_, second) = query_via(
            fx.router_anon(super::router()),
            &fx.repo_key,
            page_body(2, 2),
        )
        .await;
        fx.teardown().await;

        assert_eq!(extension_names(&first), vec!["alpha", "beta"]);
        assert_eq!(extension_names(&second), vec!["gamma"]);
        for page in [&first, &second] {
            assert_eq!(
                page["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"],
                3
            );
        }
    }

    /// V4: an aggregation waits for the gallery's composition admission, so
    /// anonymous callers cannot accumulate multi-member pages without bound.
    #[tokio::test]
    async fn virtual_aggregation_waits_for_composition_admission() {
        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        hosted_member(&fx, "acme", "demo", "hosted", true, 1).await;

        let held = super::gallery_composition_admission()
            .acquire_many(super::GALLERY_COMPOSITION_ADMISSION as u32)
            .await
            .expect("admission semaphore is never closed");
        let blocked = tokio::time::timeout(std::time::Duration::from_millis(300), query(&fx)).await;
        drop(held);
        let (status, json) = query(&fx).await;
        fx.teardown().await;

        assert!(
            blocked.is_err(),
            "an aggregation must not proceed while every admission permit is held"
        );
        assert_eq!(status, StatusCode::OK);
        assert_eq!(extension_names(&json), vec!["demo"]);
    }

    /// Each entry's package URL points at the member holding the bytes.
    #[tokio::test]
    async fn virtual_gallery_aggregates_hosted_members() {
        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let member_key = hosted_member(&fx, "acme", "demo", "hosted", true, 1).await;

        let (status, json) = query(&fx).await;
        let (latest_status, latest) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/acme/demo/latest", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(latest_status, StatusCode::OK);
        let extension = &json["results"][0]["extensions"][0];
        assert_eq!(extension["extensionName"], "demo");
        let latest: serde_json::Value = serde_json::from_slice(&latest).expect("extension JSON");
        let path =
            format!("/{member_key}/extensions/acme/demo/1.0.0/download?targetPlatform=linux-x64");
        for entry in [extension, &latest] {
            let source = entry["versions"][0]["files"][0]["source"].as_str().unwrap();
            assert!(source.ends_with(&format!("/vscode{path}")), "{source}");
        }
        let (status, bytes) = tdh::send(fx.router_anon(super::router()), tdh::get(path)).await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes.as_ref(), b"vsix");
        assert_eq!(latest["versions"][0]["version"], "1.0.0");
    }

    /// A gallery client is anonymous, so a private member contributes nothing
    /// (#1804).
    #[tokio::test]
    async fn private_members_are_not_aggregated_for_an_anonymous_client() {
        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        hosted_member(&fx, "acme", "secret", "private", false, 1).await;

        let (status, json) = query(&fx).await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            json["results"][0]["extensions"],
            serde_json::json!([]),
            "a private member must not reach an anonymous caller through a virtual parent"
        );
    }

    /// Priority decides which member describes a shared identity.
    #[tokio::test]
    async fn member_priority_decides_a_shared_identity() {
        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        hosted_member(&fx, "acme", "demo", "first", true, 1).await;
        hosted_member(&fx, "acme", "demo", "second", true, 2).await;

        let (status, json) = query(&fx).await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            json["results"][0]["extensions"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(json["results"][0]["extensions"][0]["displayName"], "first");
    }

    /// Nothing a virtual page emits points at the byte-serving routes.
    #[tokio::test]
    async fn virtual_package_routes_remain_unimplemented() {
        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        for uri in [
            format!(
                "/{}/gallery/publishers/acme/vsextensions/demo/1.0.0/vspackage",
                fx.repo_key
            ),
            format!(
                "/{}/asset/acme/demo/1.0.0/universal/Microsoft.VisualStudio.Services.VSIXPackage",
                fx.repo_key
            ),
        ] {
            let (status, _) = tdh::send(fx.router_anon(super::router()), tdh::get(uri)).await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        }
        fx.teardown().await;
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod hosted_gallery_db_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    /// A literal row's label, quarantine status and expiry, and whether the
    /// gallery lists it.
    type GateRow = (
        String,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        bool,
    );

    /// #6819: the gallery's quarantine clause lists a row exactly when
    /// `check_download_allowed` would serve it, for NULL, every known status,
    /// timed holds either side of their expiry, and unrecognised values.
    /// Evaluated over literal rows, so the column's CHECK constraint does not
    /// get in the way.
    #[tokio::test]
    async fn hosted_gallery_listed_matches_the_download_gate() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let repo = uuid::Uuid::new_v4();
        let rows: Vec<GateRow> = sqlx::query_as(concat!(
            "SELECT a.label, a.quarantine_status, a.quarantine_until, (",
            hosted_gallery_listed!(),
            ") IS TRUE FROM (SELECT v.*, $1::uuid AS repository_id, false AS is_deleted, \
                                    '1.0.0'::text AS version FROM (VALUES \
               ('null', NULL::text, NULL::timestamptz), \
               ('released', 'released', NULL), \
               ('clean', 'clean', NULL), \
               ('unscanned', 'unscanned', NULL), \
               ('flagged', 'flagged', NULL), \
               ('rejected', 'rejected', NULL), \
               ('rejected expired', 'rejected', NOW() - INTERVAL '1 hour'), \
               ('permanent', 'quarantined', NULL), \
               ('live timed', 'quarantined', NOW() + INTERVAL '1 hour'), \
               ('expired timed', 'quarantined', NOW() - INTERVAL '1 hour'), \
               ('unrecognised', 'pending_review', NULL), \
               ('unrecognised expired', 'pending_review', NOW() - INTERVAL '1 hour'), \
               ('wrong case', 'CLEAN', NULL), \
               ('empty', '', NULL) \
             ) AS v(label, quarantine_status, quarantine_until)) a"
        ))
        .bind(repo)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 14);
        let now = chrono::Utc::now();
        for (label, status, until, listed) in &rows {
            let served = crate::services::quarantine_service::check_download_allowed(
                status.as_deref(),
                *until,
                now,
            )
            .is_ok();
            assert_eq!(*listed, served, "{label}");
        }
    }

    /// One artifact plus the `artifact_metadata` row a publish writes.
    async fn seed_extension(
        fx: &tdh::Fixture,
        publisher: &str,
        name: &str,
        version: &str,
    ) -> uuid::Uuid {
        seed_build(fx, publisher, name, version, "linux-x64").await
    }

    async fn seed_build(
        fx: &tdh::Fixture,
        publisher: &str,
        name: &str,
        version: &str,
        platform: &'static str,
    ) -> uuid::Uuid {
        let id = format!("{publisher}.{name}");
        let bytes = axum::body::Bytes::from_static(platform.as_bytes());
        let checksum = super::proxy_helpers::sha256_hex(&bytes);
        let artifact_id = tdh::seed_artifact_with_checksum(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            &format!("vscode/{publisher}/{name}/{id}-{version}-{platform}.vsix"),
            &format!("{publisher}/{name}/{id}-{version}-{platform}.vsix"),
            &id,
            version,
            "application/vsix",
            bytes,
            fx.user_id,
            &checksum,
        )
        .await;
        sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata)
             VALUES ($1, 'vscode', $2)",
        )
        .bind(artifact_id)
        .bind(serde_json::json!({
            "publisher": publisher,
            "extension_name": name,
            "version": version,
            "engine": "^1.75.0",
            "display_name": "Widget Tools",
            "target_platform": platform,
        }))
        .execute(&fx.pool)
        .await
        .expect("seed artifact_metadata");
        artifact_id
    }

    async fn download(fx: &tdh::Fixture, path: &str) -> (StatusCode, axum::body::Bytes) {
        tdh::send(
            fx.router_anon(super::router()),
            tdh::get(path.strip_prefix("/vscode").unwrap().to_owned()),
        )
        .await
    }

    async fn follow_package(fx: &tdh::Fixture, route: &str, expected: &str, bytes: &[u8]) {
        let (status, _, headers) = tdh::send_with_headers(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/{route}", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        let location = headers["location"].to_str().unwrap();
        assert_eq!(location, expected);
        let (status, body) = download(fx, location).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref(), bytes);
    }

    #[tokio::test]
    async fn legacy_unknown_target_never_links_to_universal_bytes() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        seed_build(&fx, "acme", "demo", "1", "universal").await;
        let unknown = seed_build(&fx, "acme", "demo", "1", "future-arm64").await;
        let checksum =
            super::proxy_helpers::sha256_hex(&axum::body::Bytes::from_static(b"future-arm64"));
        sqlx::query("UPDATE artifacts SET created_at = now() + interval '1 minute' WHERE id = $1")
            .bind(unknown)
            .execute(&fx.pool)
            .await
            .unwrap();

        for (route, pointer) in [
            ("extensions/acme/demo/latest", "/downloadUrl"),
            (
                "extensionquery",
                "/results/0/extensions/0/versions/0/assetUri",
            ),
        ] {
            let (status, body) = tdh::send(
                fx.router_anon(super::router()),
                tdh::get(format!("/{}/api/{route}", fx.repo_key)),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if route == "extensionquery" {
                assert_eq!(
                    json["results"][0]["extensions"][0]["versions"][0]["version"],
                    "1"
                );
            } else {
                assert_eq!(json["sha256"], checksum);
            }
            assert!(json.pointer(pointer).is_none(), "{json}");
        }
        fx.teardown().await;
    }

    #[tokio::test]
    async fn legacy_links_select_a_build_when_no_universal_exists() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        for platform in ["linux-x64", "darwin-arm64"] {
            seed_build(&fx, "acme", "demo", "1", platform).await;
        }
        for (route, pointer) in [
            (
                "extensionquery",
                "/results/0/extensions/0/versions/0/assetUri",
            ),
            ("extensions/acme/demo/latest", "/downloadUrl"),
        ] {
            let (status, body) = tdh::send(
                fx.router_anon(super::router()),
                tdh::get(format!("/{}/api/{route}", fx.repo_key)),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let url = json.pointer(pointer).unwrap().as_str().unwrap();
            let (_, target) = url.split_once("?targetPlatform=").unwrap();
            assert!(matches!(target, "linux-x64" | "darwin-arm64"));
            let (status, body) = download(&fx, url).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body.as_ref(), target.as_bytes());
            if pointer == "/downloadUrl" {
                assert_eq!(json["sha256"], super::proxy_helpers::sha256_hex(&body));
            }
        }
        fx.teardown().await;
    }

    #[tokio::test]
    async fn hosted_platform_downloads_select_the_requested_bytes() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let mut platforms = ["linux-x64", "darwin-arm64"];
        for version in ["3.1.4", "3.1.5"] {
            for platform in platforms {
                seed_build(&fx, "acme", "widget-tools", version, platform).await;
            }
            let page = query(
                &fx,
                serde_json::json!([]),
                1,
                10,
                super::GALLERY_INCLUDE_VERSIONS_FLAG | super::GALLERY_INCLUDE_FILES_FLAG,
            )
            .await;
            let versions = page["results"][0]["extensions"][0]["versions"]
                .as_array()
                .unwrap();
            let builds: Vec<_> = versions
                .iter()
                .filter(|v| v["version"] == version)
                .collect();
            assert_eq!(builds.len(), platforms.len());
            let base = format!(
                "/vscode/{}/extensions/acme/widget-tools/{version}/download",
                fx.repo_key
            );
            let mut observed = Vec::new();
            for platform in platforms {
                let build = builds
                    .iter()
                    .find(|v| v["targetPlatform"] == platform)
                    .unwrap();
                let file = &build["files"][0];
                assert_eq!(file["assetType"], super::GALLERY_VSIX_ASSET_TYPE);
                let source: axum::http::Uri = file["source"].as_str().unwrap().parse().unwrap();
                let path = source.path_and_query().unwrap().as_str();
                assert_eq!(path, format!("{base}?targetPlatform={platform}"));
                let (status, body) = download(&fx, path).await;
                assert_eq!(status, StatusCode::OK);
                observed.push(String::from_utf8(body.to_vec()).unwrap());
            }
            assert_eq!(observed, platforms);
            assert_eq!(download(&fx, &base).await.0, StatusCode::NOT_FOUND);
            for platform in platforms {
                let expected = format!("{base}?targetPlatform={platform}");
                for route in [
                    format!("asset/acme/widget-tools/{version}/{platform}/{}", super::GALLERY_VSIX_ASSET_TYPE),
                    format!("gallery/publishers/acme/vsextensions/widget-tools/{version}/vspackage?targetPlatform={platform}"),
                ] {
                    follow_package(&fx, &route, &expected, platform.as_bytes()).await;
                }
            }
            platforms.reverse();
        }
        fx.teardown().await;
    }

    #[tokio::test]
    async fn hosted_download_normalizes_unicode_whitespace_like_the_gallery() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let exact = seed_build(&fx, "acme", "demo", "1", "darwin-arm64").await;
        let universal = seed_build(&fx, "acme", "demo", "1", "universal").await;
        for (id, value) in [
            (exact, "\u{a0}Darwin-ARM64\u{3000}"),
            (universal, "\u{2003}\u{202f}"),
        ] {
            sqlx::query(
                "UPDATE artifact_metadata
                 SET metadata = jsonb_set(metadata, '{target_platform}', to_jsonb($2::text))
                 WHERE artifact_id = $1",
            )
            .bind(id)
            .bind(value)
            .execute(&fx.pool)
            .await
            .unwrap();
        }

        let page = query(
            &fx,
            serde_json::json!([]),
            1,
            10,
            super::GALLERY_INCLUDE_VERSIONS_FLAG | super::GALLERY_INCLUDE_FILES_FLAG,
        )
        .await;
        let builds = page["results"][0]["extensions"][0]["versions"]
            .as_array()
            .unwrap();
        let darwin = builds
            .iter()
            .find(|v| v["targetPlatform"] == "darwin-arm64")
            .unwrap();
        let source: axum::http::Uri = darwin["files"][0]["source"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let (status, bytes) = download(&fx, source.path_and_query().unwrap().as_str()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes.as_ref(), b"darwin-arm64");
        let (status, bytes) =
            download(&fx, &format!("{}?targetPlatform=linux-x64", source.path())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes.as_ref(), b"universal");
        fx.teardown().await;
    }

    #[tokio::test]
    async fn hosted_fallback_never_bypasses_an_exact_build() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let exact = seed_extension(&fx, "acme", "demo", "1.0.0").await;
        let universal = seed_build(&fx, "acme", "demo", "1.0.0", "universal").await;
        let base = format!(
            "/vscode/{}/extensions/ACME/Demo/1.0.0/download",
            fx.repo_key
        );
        let linux = format!("{base}?targetPlatform=%20Linux-X64%20");
        assert_eq!(download(&fx, &linux).await.1.as_ref(), b"linux-x64");
        follow_package(
            &fx,
            &format!(
                "asset/ACME/Demo/1.0.0/universal/{}",
                super::GALLERY_VSIX_ASSET_TYPE
            ),
            &format!("{base}?targetPlatform=universal"),
            b"universal",
        )
        .await;
        for suffix in [
            "",
            "?targetPlatform=universal",
            "?targetPlatform=",
            "?targetPlatform=darwin-arm64",
        ] {
            assert_eq!(
                download(&fx, &format!("{base}{suffix}")).await.1.as_ref(),
                b"universal"
            );
        }
        sqlx::query("UPDATE artifacts SET storage_key = 'missing.vsix' WHERE id = $1")
            .bind(exact)
            .execute(&fx.pool)
            .await
            .unwrap();
        assert!(!download(&fx, &linux).await.0.is_success());
        for (set, deleted, expected) in [
            ("quarantined", false, StatusCode::CONFLICT),
            ("rejected", false, StatusCode::FORBIDDEN),
            ("rejected", true, StatusCode::OK),
        ] {
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2, is_deleted = $3 WHERE id = $1",
            )
            .bind(exact)
            .bind(set)
            .bind(deleted)
            .execute(&fx.pool)
            .await
            .unwrap();
            let (status, body) = download(&fx, &linux).await;
            assert_eq!(status, expected, "{set}");
            if status.is_success() {
                assert_eq!(body.as_ref(), b"universal");
            }
        }
        for change in [
            r#"UPDATE artifact_metadata SET metadata = '{"target_platform": " "}' WHERE artifact_id = $1"#,
            "UPDATE artifact_metadata SET metadata = '{}' WHERE artifact_id = $1",
            "DELETE FROM artifact_metadata WHERE artifact_id = $1",
        ] {
            sqlx::query(change)
                .bind(universal)
                .execute(&fx.pool)
                .await
                .unwrap();
            assert_eq!(download(&fx, &linux).await.1.as_ref(), b"universal");
        }
        assert_eq!(
            tdh::download_count_eventually(&fx.pool, universal, 9).await,
            9
        );
        assert_eq!(tdh::download_count_eventually(&fx.pool, exact, 1).await, 1);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn invalid_hosted_platform_is_rejected_before_redirect_or_fallback() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        seed_build(&fx, "acme", "demo", "1", "universal").await;
        for bad in ["linux-riscv64", "linux%3Fx"] {
            for route in [
                format!("asset/acme/demo/1/{bad}/{}", super::GALLERY_VSIX_ASSET_TYPE),
                format!(
                    "gallery/publishers/acme/vsextensions/demo/1/vspackage?targetPlatform={bad}"
                ),
                format!("extensions/acme/demo/1/download?targetPlatform={bad}"),
            ] {
                let (status, _, headers) = tdh::send_with_headers(
                    fx.router_anon(super::router()),
                    tdh::get(format!("/{}/{route}", fx.repo_key)),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{route}");
                assert!(!headers.contains_key("location"));
            }
        }
        fx.teardown().await;
    }

    /// POST an `extensionquery` and return the parsed envelope.
    async fn query(
        fx: &tdh::Fixture,
        criteria: serde_json::Value,
        page_number: u32,
        page_size: u32,
        flags: u32,
    ) -> serde_json::Value {
        let body = serde_json::json!({
            "filters": [{
                "criteria": criteria,
                "pageNumber": page_number,
                "pageSize": page_size,
            }],
            "flags": flags,
        })
        .to_string();
        let (status, response) = tdh::send(
            fx.router_anon(super::router()),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                axum::body::Bytes::from(body),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&response).expect("gallery JSON")
    }

    fn names(json: &serde_json::Value) -> Vec<String> {
        json["results"][0]["extensions"]
            .as_array()
            .expect("extensions array")
            .iter()
            .map(|extension| {
                extension["extensionName"]
                    .as_str()
                    .unwrap_or("")
                    .to_string()
            })
            .collect()
    }

    fn total(json: &serde_json::Value) -> i64 {
        json["results"][0]["resultMetadata"][0]["metadataItems"][0]["count"]
            .as_i64()
            .expect("TotalCount")
    }

    /// One extension with a long history must not starve the rest: paging
    /// runs over extension ids, not over a capped read of version rows, so an
    /// extension sorting after 2,000 versions of another is still listed and
    /// counted.
    #[tokio::test]
    async fn hosted_listing_is_not_truncated_by_one_long_history() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let newest = seed_extension(&fx, "acme", "big", "9.9.9").await;
        // 2,000 older versions of the same extension, straight into the table.
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes,
                 checksum_sha256, content_type, storage_key, uploaded_by, created_at, origin)
             SELECT a.repository_id, 'acme/big/acme.big-0.0.' || g || '.vsix',
                 a.name, '0.0.' || g, a.size_bytes, a.checksum_sha256, a.content_type,
                 'vscode/acme/big/acme.big-0.0.' || g || '.vsix', a.uploaded_by,
                 a.created_at - make_interval(mins => g), a.origin
             FROM artifacts a, generate_series(1, 2000) g
             WHERE a.id = $1",
        )
        .bind(newest)
        .execute(&fx.pool)
        .await
        .expect("seed a long version history");
        // A platform whose only build predates the entire history window.
        let darwin = seed_extension(&fx, "acme", "big", "0.0.0").await;
        sqlx::query("UPDATE artifacts SET created_at = NOW() - INTERVAL '1 week' WHERE id = $1")
            .bind(darwin)
            .execute(&fx.pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE artifact_metadata
             SET metadata = jsonb_set(metadata, '{target_platform}', to_jsonb($2::text))
             WHERE artifact_id = $1",
        )
        .bind(darwin)
        .bind("\u{a0}Darwin-ARM64\u{3000}")
        .execute(&fx.pool)
        .await
        .unwrap();
        seed_extension(&fx, "zeta", "tool", "1.0.0").await;

        let all = query(&fx, serde_json::json!([]), 1, 50, 0).await;
        let second_page = query(&fx, serde_json::json!([]), 2, 1, 0).await;
        let search = query(
            &fx,
            serde_json::json!([{ "filterType": 10, "value": "ZETA" }]),
            1,
            50,
            0,
        )
        .await;
        let versions = query(
            &fx,
            serde_json::json!([{ "filterType": 7, "value": "acme.big" }]),
            1,
            50,
            super::GALLERY_INCLUDE_VERSIONS_FLAG,
        )
        .await;
        let latest = query(
            &fx,
            serde_json::json!([{ "filterType": 7, "value": "acme.big" }]),
            1,
            50,
            super::GALLERY_LATEST_VERSION_QUERY_FLAGS,
        )
        .await;
        let (status, body) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/acme/big/latest", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let direct: serde_json::Value = serde_json::from_slice(&body).unwrap();
        fx.teardown().await;

        assert_eq!(names(&all), vec!["big", "tool"]);
        assert_eq!(total(&all), 2);
        assert_eq!(names(&second_page), vec!["tool"]);
        assert_eq!(total(&second_page), 2, "TotalCount counts every match");
        assert_eq!(names(&search), vec!["tool"]);
        assert_eq!(total(&search), 1);
        let listed = versions["results"][0]["extensions"][0]["versions"]
            .as_array()
            .expect("versions");
        assert_eq!(
            listed.len() as i64,
            super::HOSTED_GALLERY_VERSIONS_PER_EXTENSION,
            "versions are bounded per extension, newest first"
        );
        assert_eq!(listed[0]["version"], "9.9.9");
        assert_eq!(listed[1]["version"], "0.0.1");
        for entry in [&direct, &latest["results"][0]["extensions"][0]] {
            let builds = entry["versions"].as_array().unwrap();
            assert_eq!(builds.len(), 3);
            assert_eq!(builds[0]["version"], "9.9.9");
            assert_eq!(builds[0]["targetPlatform"], "linux-x64");
            assert_eq!(builds[1]["version"], "0.0.1");
            assert!(builds[1].get("targetPlatform").is_none());
            assert_eq!(builds[2]["version"], "0.0.0");
            assert_eq!(builds[2]["targetPlatform"], "darwin-arm64");
        }
    }

    /// A version the download gate refuses is not advertised: installing it
    /// would fail. An expired hold, which the gate serves again, is listed, as
    /// in conda's repodata (#4059).
    #[tokio::test]
    async fn hosted_listing_hides_versions_the_download_gate_refuses() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let older = seed_extension(&fx, "acme", "demo", "1.0.0").await;
        let newer = seed_extension(&fx, "acme", "demo", "2.0.0").await;
        let rejected = seed_extension(&fx, "other", "gone", "1.0.0").await;
        let set = |id: uuid::Uuid, status: Option<&'static str>, until: Option<&'static str>| {
            let pool = fx.pool.clone();
            async move {
                sqlx::query(
                    "UPDATE artifacts SET quarantine_status = $2,
                         quarantine_until = NOW() + $3::interval
                     WHERE id = $1",
                )
                .bind(id)
                .bind(status)
                .bind(until)
                .execute(&pool)
                .await
                .expect("set quarantine state");
            }
        };
        sqlx::query(
            "UPDATE artifacts SET created_at = created_at - interval '1 day' WHERE id = $1",
        )
        .bind(older)
        .execute(&fx.pool)
        .await
        .expect("age the older version");
        set(newer, Some("quarantined"), None).await;
        set(rejected, Some("rejected"), None).await;

        let listing = query(&fx, serde_json::json!([]), 1, 50, 0).await;
        let (_, held) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/acme/demo/latest", fx.repo_key)),
        )
        .await;
        let (gone_status, _) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/other/gone/latest", fx.repo_key)),
        )
        .await;

        set(newer, Some("quarantined"), Some("-1 hour")).await;
        let (_, expired) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/acme/demo/latest", fx.repo_key)),
        )
        .await;
        fx.teardown().await;

        assert_eq!(
            names(&listing),
            vec!["demo"],
            "a rejected-only extension is not listed"
        );
        assert_eq!(total(&listing), 1);
        let held: serde_json::Value = serde_json::from_slice(&held).expect("extension JSON");
        assert_eq!(
            held["versions"][0]["version"], "1.0.0",
            "a held version must not be offered as latest"
        );
        assert_eq!(gone_status, StatusCode::NOT_FOUND);
        let expired: serde_json::Value = serde_json::from_slice(&expired).expect("extension JSON");
        assert_eq!(expired["versions"][0]["version"], "2.0.0");
    }

    /// The #3956 reproduction: an editor's query returns the extension.
    #[tokio::test]
    async fn hosted_extensionquery_returns_published_extensions() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        seed_extension(&fx, "acme", "widget-tools", "3.1.4").await;

        let body = serde_json::json!({
            "filters": [{
                "criteria": [{ "filterType": 8, "value": "Microsoft.VisualStudio.Code" }],
                "pageNumber": 1,
                "pageSize": 10,
            }],
            "flags": 950,
        })
        .to_string();
        let (status, response) = tdh::send(
            fx.router_anon(super::router()),
            tdh::post(
                format!("/{}/gallery/extensionquery", fx.repo_key),
                "application/json",
                axum::body::Bytes::from(body),
            ),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&response).expect("gallery JSON");
        let extension = &json["results"][0]["extensions"][0];
        assert_eq!(extension["publisher"]["publisherName"], "acme");
        assert_eq!(extension["extensionName"], "widget-tools");
        assert_eq!(extension["versions"][0]["version"], "3.1.4");
        assert_eq!(extension["versions"][0]["targetPlatform"], "linux-x64");
        assert_eq!(
            extension["versions"][0]["files"][0]["assetType"],
            super::GALLERY_VSIX_ASSET_TYPE
        );
        assert!(extension["versions"][0]["files"][0]["source"]
            .as_str()
            .is_some_and(|source| source.ends_with(&format!(
                "/vscode/{}/extensions/acme/widget-tools/3.1.4/download?targetPlatform=linux-x64",
                fx.repo_key
            ))));
    }

    /// Manifest, latest and package all answer, so one `serviceUrl` covers
    /// discovery, resolution and install.
    #[tokio::test]
    async fn hosted_gallery_serves_manifest_latest_and_package() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        seed_extension(&fx, "acme", "widget-tools", "3.1.4").await;

        let (status, manifest) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/manifest", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&manifest).contains("ExtensionQueryService"));

        let (status, latest) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/acme/widget-tools/latest", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let latest: serde_json::Value = serde_json::from_slice(&latest).expect("extension JSON");
        assert_eq!(latest["versions"][0]["version"], "3.1.4");

        let base = format!(
            "/vscode/{}/extensions/acme/widget-tools/3.1.4/download",
            fx.repo_key
        );
        let expected = format!("{base}?targetPlatform=linux-x64");
        assert!(latest["versions"][0]["files"][0]["source"]
            .as_str()
            .unwrap()
            .ends_with(&expected));
        let route = "gallery/publishers/acme/vsextensions/widget-tools/3.1.4/vspackage";
        follow_package(&fx, route, &base, b"linux-x64").await;
        follow_package(
            &fx,
            &format!("{route}?targetPlatform=%20Linux-X64%20"),
            &expected,
            b"linux-x64",
        )
        .await;
        for platform in ["universal", "darwin-arm64"] {
            assert_eq!(
                download(&fx, &format!("{base}?targetPlatform={platform}"))
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
        }

        // The asset route answers for the package and nothing else.
        let (status, _) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!(
                "/{}/asset/acme/widget-tools/3.1.4/universal/Microsoft.VisualStudio.Services.Icons.Default",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(format!("/{}/gallery/acme/nothing-here/latest", fx.repo_key)),
        )
        .await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Public-only is unchanged for hosted (#3257).
    #[tokio::test]
    async fn private_hosted_gallery_is_forbidden() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        use crate::api::middleware::auth::{repo_visibility_middleware, RepoVisibilityState};
        use crate::services::auth_service::AuthService;
        use std::sync::Arc;

        seed_extension(&fx, "acme", "demo", "1").await;
        seed_build(&fx, "acme", "demo", "1", "universal").await;
        let visibility = RepoVisibilityState {
            db: fx.pool.clone(),
            auth_service: Arc::new(AuthService::new(
                fx.pool.clone(),
                Arc::new(fx.state.config.clone()),
            )),
            repo_cache: fx.state.repo_cache.clone(),
            repo_miss_cache: fx.state.repo_miss_cache.clone(),
            permission_service: fx.state.permission_service.clone(),
        };
        let app = axum::Router::new()
            .nest("/vscode", fx.router_anon(super::router()))
            .layer(axum::middleware::from_fn_with_state(
                visibility,
                repo_visibility_middleware,
            ));
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/vscode/{}/extensions/acme/demo/1/download?targetPlatform=linux-x64",
                fx.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{}/gallery/manifest", fx.repo_key)),
        )
        .await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod db_cov_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    // Exercises the DB-query happy paths so the sweep's db_err/db_status
    // call-site lines are covered by cargo llvm-cov --lib (#2083).
    #[tokio::test]
    async fn test_vscode_db_query_paths_smoke() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let uris: Vec<String> = vec![
            format!("/{k}/extensions/pub/name/1.0.0/download"),
            format!("/{k}/api/extensions/pub/name/latest"),
        ];
        for uri in uris {
            let app = fx.router_with_auth(super::router());
            let _ = tdh::send(app, tdh::get(uri)).await;
        }
        fx.teardown().await;
    }
}

// ---------------------------------------------------------------------------
// #3659: the native publish path must register the package catalog row.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod catalog_registration_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    fn publish_request(
        key: &str,
        publisher: &str,
        body: &'static str,
    ) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{key}/api/extensions"))
            .header("x-publisher", publisher)
            .header("x-extension-name", "prooftool")
            .header("x-extension-version", "1.0.0")
            .body(axum::body::Body::from(body))
            .unwrap()
    }

    /// GHSA-2f3m-rx6c-qp6f: extension ids are case-insensitive, so a case
    /// variant of a live version with other bytes is refused, and latest and
    /// the download keep serving the original. Before, it got 201 and a second
    /// live row, and latest pointed at the variant.
    #[tokio::test]
    async fn case_variant_of_live_version_is_refused() {
        use sha2::Digest;
        let fx = tdh::Fixture::setup("local", "vscode")
            .await
            .expect("database required");
        const A: &str = "original vsix bytes A";
        const B: &str = "case-variant vsix bytes B!";
        let k = fx.repo_key.clone();
        let (s1, r1) = tdh::send(
            fx.router_with_auth(super::router()),
            publish_request(&k, "Acme", A),
        )
        .await;
        assert!(
            s1.is_success(),
            "first publish: {s1} {}",
            String::from_utf8_lossy(&r1)
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (s2, r2) = tdh::send(
            fx.router_with_auth(super::router()),
            publish_request(&k, "acme", B),
        )
        .await;
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND NOT is_deleted \
             AND LOWER(name) = 'acme.prooftool' AND version = '1.0.0'",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        let (sl, latest) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{k}/api/extensions/Acme/prooftool/latest")),
        )
        .await;
        let (sd, dl) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{k}/extensions/Acme/prooftool/1.0.0/download")),
        )
        .await;
        fx.teardown().await;
        let latest_json: serde_json::Value = serde_json::from_slice(&latest).unwrap_or_default();
        let latest_sha = latest_json["sha256"].as_str().unwrap_or("").to_string();
        assert_eq!(
            s2,
            axum::http::StatusCode::CONFLICT,
            "case-variant republish must be refused: {}",
            String::from_utf8_lossy(&r2)
        );
        assert_eq!(live, 1, "one live row per version");
        assert_eq!(sl, axum::http::StatusCode::OK, "latest still resolves");
        assert_eq!(
            sd,
            axum::http::StatusCode::OK,
            "the original still downloads"
        );
        assert_eq!(dl.as_ref(), A.as_bytes(), "the original bytes are served");
        assert_eq!(
            latest_sha,
            format!("{:x}", sha2::Sha256::digest(A.as_bytes())),
            "latest resolves to the original bytes"
        );
        assert_ne!(
            dl.as_ref(),
            B.as_bytes(),
            "download must not serve the case-variant bytes"
        );
    }

    /// GHSA-2f3m-rx6c-qp6f round 2: a trashed version published again with
    /// its own bytes under its own id comes back (the restore-by-republish
    /// path the other-path check leaves open).
    #[tokio::test]
    async fn trashed_version_with_own_bytes_republishes() {
        let fx = tdh::Fixture::setup("local", "vscode")
            .await
            .expect("database required");
        let k = fx.repo_key.clone();
        const A: &str = "original vsix bytes A";
        let outcome = tdh::republish_over_trashed_release(
            &fx,
            super::router,
            &|_| publish_request(&k, "Acme", A),
            A.as_bytes(),
            A.as_bytes(),
        )
        .await;
        fx.teardown().await;
        assert!(outcome.status.is_success(), "{outcome:?}");
    }

    /// An extension publish must register the catalog row under the
    /// `publisher.name` extension id and its version.
    #[tokio::test]
    async fn extension_publish_registers_catalog_row() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .header("x-publisher", "acme")
            .header("x-extension-name", "widget-tools")
            .header("x-extension-version", "3.1.4")
            .body(axum::body::Body::from("vsix-bytes"))
            .unwrap();
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), req).await;
        assert!(
            status.is_success(),
            "extension publish failed: {status} {}",
            String::from_utf8_lossy(&body)
        );

        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "acme.widget-tools").await;
        fx.teardown().await;

        let row = row.expect("a vscode publish must write a packages row (#3659)");
        assert_eq!(row.version, "3.1.4");
        assert_eq!(row.versions, vec!["3.1.4".to_string()]);
    }

    /// #6230: an extension publish whose repository's ingest bucket is full
    /// waits for a permit instead of shedding 503 at once, and succeeds once
    /// one frees.
    #[tokio::test]
    async fn extension_publish_waits_for_ingest_permit_6230() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .header("x-publisher", "acme")
            .header("x-extension-name", "queued-tools")
            .header("x-extension-version", "1.0.0")
            .body(axum::body::Body::from("vsix-bytes"))
            .unwrap();
        let ((status, body), queued) =
            crate::util::bounded_archive::test_support::run_queued_behind_full_tenant(
                crate::util::bounded_archive::TenantKey::Repo(fx.repo_id),
                tdh::send(fx.router_with_auth(super::router()), req),
            )
            .await;
        fx.teardown().await;
        assert!(queued, "the publish must have waited for a permit");
        assert!(
            status.is_success(),
            "a queued extension publish must succeed once a permit frees: {status} {}",
            String::from_utf8_lossy(&body)
        );
    }

    /// #4725: an extension publish to a hosted repository must queue a push
    /// sync task for a subscribed push peer, and a publish that arrives as
    /// peer replication must not be fanned back out. Fails on `main`
    /// (nothing queued).
    #[tokio::test]
    async fn vscode_publish_queues_push_sync_task_4725() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "vscode").await;

        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .header("x-publisher", "acme")
            .header("x-extension-name", "widget-tools")
            .header("x-extension-version", "3.1.4")
            .body(axum::body::Body::from("vsix-bytes"))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "extension publish must succeed: {status} {}",
            String::from_utf8_lossy(&body[..])
        );

        // A replicated publish (as the sync worker sends it) stores the
        // extension but must not queue another task.
        let app = fx.router_with_auth(super::router());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .header("x-publisher", "acme")
            .header("x-extension-name", "widget-tools")
            .header("x-extension-version", "3.1.5")
            .header("x-artifact-keeper-replication", "true")
            .body(axum::body::Body::from("vsix-bytes-2"))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "replicated extension publish must succeed: {status} {}",
            String::from_utf8_lossy(&body[..])
        );

        let queued = tdh::queued_push_paths(&fx.pool, peer_id, fx.repo_id).await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;
        assert_eq!(
            queued,
            vec!["acme/widget-tools/acme.widget-tools-3.1.4.vsix".to_string()],
            "only the client publish queues a push task; the replicated one must not"
        );
    }
}

// ---------------------------------------------------------------------------
// #3961: a publish must record what the archive says, not what a header claims.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod vsix_manifest_publish_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    /// A `vsce package` archive, minus the compiled extension itself.
    fn vsix(publisher: &str, name: &str, version: &str, target_platform: &str) -> Vec<u8> {
        vsix_with(publisher, name, version, target_platform, &[])
    }

    /// [`vsix`] plus `extra` entries.
    fn vsix_with(
        publisher: &str,
        name: &str,
        version: &str,
        target_platform: &str,
        extra: &[&str],
    ) -> Vec<u8> {
        use std::io::Write;
        let package_json = serde_json::json!({
            "publisher": publisher,
            "name": name,
            "version": version,
            "displayName": "Widget Tools",
            "description": "Tools for widgets.",
            "engines": { "vscode": "^1.75.0" },
            "categories": ["Other"],
        })
        .to_string();
        let vsixmanifest = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
            <PackageManifest Version="2.0.0">
              <Metadata>
                <Identity Id="{name}" Version="{version}" Publisher="{publisher}" TargetPlatform="{target_platform}"/>
              </Metadata>
            </PackageManifest>"#
        );
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (entry, bytes) in [
                ("extension/package.json", package_json.as_bytes()),
                ("extension.vsixmanifest", vsixmanifest.as_bytes()),
            ] {
                writer.start_file(entry, options).unwrap();
                writer.write_all(bytes).unwrap();
            }
            for entry in extra {
                writer.start_file(*entry, options).unwrap();
                writer.write_all(b"payload").unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    /// #4673: an otherwise valid VSIX carrying a hostile entry name is refused
    /// with 400 VALIDATION_ERROR and nothing is stored; a `..` inside a name
    /// (not a whole segment) is not hostile and still publishes.
    #[tokio::test]
    async fn publish_rejects_traversal_entry_names() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let mut refused = Vec::new();
        for hostile in [
            "../../etc/passwd",
            "extension/../../escape.js",
            "/tmp/x",
            "\\windows\\system32\\x.dll",
            "extension\\..\\..\\x.js",
            "C:/x.js",
        ] {
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(format!("/{}/api/extensions", fx.repo_key))
                .body(axum::body::Body::from(vsix_with(
                    "acme",
                    "widget-tools",
                    "3.1.4",
                    "universal",
                    &[hostile],
                )))
                .unwrap();
            let (status, body) = tdh::send(fx.router_with_auth(super::router()), request).await;
            refused.push((hostile, status, String::from_utf8_lossy(&body).into_owned()));
        }
        let stored = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await;
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .body(axum::body::Body::from(vsix_with(
                "acme",
                "widget-tools",
                "3.1.5",
                "universal",
                &["extension/dist/a..b.js"],
            )))
            .unwrap();
        let (ok_status, ok_body) = tdh::send(fx.router_with_auth(super::router()), request).await;
        fx.teardown().await;

        for (hostile, status, body) in refused {
            assert_eq!(
                status,
                axum::http::StatusCode::BAD_REQUEST,
                "{hostile}: {body}"
            );
            assert!(body.contains("VALIDATION_ERROR"), "{hostile}: {body}");
            assert!(
                body.contains("escapes the archive root"),
                "{hostile}: {body}"
            );
        }
        assert_eq!(stored.expect("count artifacts"), 0, "nothing may be stored");
        assert!(
            ok_status.is_success(),
            "a benign name must still publish: {ok_status} {}",
            String::from_utf8_lossy(&ok_body)
        );
    }

    /// #5662: the same extension version publishes into two VS Code
    /// repositories on a shared cloud namespace (on main the second answered
    /// 409).
    #[tokio::test]
    async fn same_extension_publishes_to_two_cloud_repositories_5662() {
        let package = vsix("acme", "shared5662", "1.0.0", "universal");
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "vscode",
            key_prefix: "vscode",
            router: super::router,
            publish: &|key| {
                vec![tdh::post(
                    format!("/{key}/api/extensions"),
                    "application/octet-stream",
                    bytes::Bytes::from(package.clone()),
                )]
            },
            download: &|key| tdh::get(format!("/{key}/extensions/acme/shared5662/1.0.0/download")),
            expected: &package,
        })
        .await;
    }

    /// `vsce package` output publishes with no `x-*` header and its fields are
    /// persisted.
    #[tokio::test]
    async fn publish_persists_manifest_metadata_without_headers() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .body(axum::body::Body::from(vsix(
                "acme",
                "widget-tools",
                "3.1.4",
                "linux-x64",
            )))
            .unwrap();
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), request).await;
        assert!(
            status.is_success(),
            "a headerless vsce package publish must succeed: {status} {}",
            String::from_utf8_lossy(&body)
        );

        let metadata = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT am.metadata FROM artifact_metadata am
             JOIN artifacts a ON a.id = am.artifact_id
             WHERE a.repository_id = $1 AND a.is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await;
        let catalog = tdh::catalog_row(&fx.pool, fx.repo_id, "acme.widget-tools").await;
        fx.teardown().await;

        let metadata = metadata.expect("a publish must write an artifact_metadata row");
        assert_eq!(metadata["publisher"], "acme");
        assert_eq!(metadata["extension_name"], "widget-tools");
        assert_eq!(metadata["version"], "3.1.4");
        assert_eq!(metadata["engine"], "^1.75.0");
        assert_eq!(metadata["display_name"], "Widget Tools");
        assert_eq!(
            metadata["target_platform"], "linux-x64",
            "a platform-specific build must keep its platform"
        );
        let catalog = catalog.expect("a vscode publish must write a packages row");
        assert_eq!(catalog.version, "3.1.4");
    }

    /// A header contradicting the archive is refused.
    #[tokio::test]
    async fn publish_rejects_headers_that_contradict_the_archive() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .header("x-publisher", "evilcorp")
            .body(axum::body::Body::from(vsix(
                "acme",
                "widget-tools",
                "3.1.4",
                "universal",
            )))
            .unwrap();
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), request).await;
        fx.teardown().await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert!(
            String::from_utf8_lossy(&body).contains("x-publisher"),
            "the rejection must name the header that disagreed"
        );
    }

    /// Opaque bytes plus the three headers keep publishing, with the same
    /// minimal record they always produced.
    #[tokio::test]
    async fn publish_still_accepts_opaque_bytes_with_legacy_headers() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .header("x-publisher", "acme")
            .header("x-extension-name", "legacy")
            .header("x-extension-version", "0.1.0")
            .body(axum::body::Body::from("not-a-zip"))
            .unwrap();
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), request).await;
        let metadata = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT am.metadata FROM artifact_metadata am
             JOIN artifacts a ON a.id = am.artifact_id
             WHERE a.repository_id = $1 AND a.is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await;
        fx.teardown().await;

        assert!(
            status.is_success(),
            "a legacy header-only publish must keep working: {status} {}",
            String::from_utf8_lossy(&body)
        );
        let metadata = metadata.expect("a publish must write an artifact_metadata row");
        assert_eq!(metadata["publisher"], "acme");
        assert_eq!(
            metadata.as_object().map(|row| row.len()),
            Some(4),
            "an unreadable archive has no gallery metadata to record"
        );
    }

    /// A real VSIX whose manifest fails validation is a 400 even when all
    /// three headers are sent: falling back to them would publish it under
    /// the header identity and skip the header-vs-archive check.
    #[tokio::test]
    async fn publish_rejects_broken_manifest_despite_legacy_headers() {
        use std::io::Write;
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        // `vsce package` refuses to build this; nothing but the manifest's
        // missing `engines.vscode` is wrong with it.
        let package_json = serde_json::json!({
            "publisher": "acme",
            "name": "widget-tools",
            "version": "3.1.4",
        })
        .to_string();
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer
                .start_file("extension/package.json", options)
                .unwrap();
            writer.write_all(package_json.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .header("x-publisher", "acme")
            .header("x-extension-name", "widget-tools")
            .header("x-extension-version", "3.1.4")
            .body(axum::body::Body::from(cursor.into_inner()))
            .unwrap();
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), request).await;
        let stored = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await;
        fx.teardown().await;

        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "got: {body}");
        assert!(body.contains("engines.vscode"), "got: {body}");
        assert_eq!(stored.expect("count artifacts"), 0, "nothing may be stored");
    }

    /// Neither a readable archive nor headers: a 400 naming both ways out.
    #[tokio::test]
    async fn publish_rejects_opaque_bytes_without_headers() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("/{}/api/extensions", fx.repo_key))
            .body(axum::body::Body::from("not-a-zip"))
            .unwrap();
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), request).await;
        fx.teardown().await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("vsce package"), "got: {body}");
        assert!(body.contains("x-publisher"), "got: {body}");
    }
}

/// #4365 item 1: VS Code gallery `(cache_key, scannable)` decisions. The key
/// is the one the gallery routes already used; scannable is exactly the
/// package.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn gallery_serve_key_table() {
        let coord = ("Red Hat", "vscode-yaml", "1.0.0", "linux-x64");
        let package = gallery_asset_serve_key(coord, "vspackage", GalleryAssetKind::Package);
        assert_eq!(
            package.cache_key,
            "gallery/Red%20Hat/vscode-yaml/1.0.0/linux-x64/vspackage"
        );
        assert!(package.scannable);
        for (requested, scannable) in [
            ("Microsoft.VisualStudio.Services.VSIXPackage", true),
            ("microsoft.visualstudio.services.vsixpackage", true),
            ("Microsoft.VisualStudio.Services.Icons.Default", false),
            ("MICROSOFT.VISUALSTUDIO.CODE.MANIFEST", false),
            ("Microsoft.VisualStudio.Code.WebResources", false),
        ] {
            let (canonical, kind) = classify_gallery_asset_type(requested);
            let leaf = format!("asset-{:x}", Sha256::digest(canonical.as_bytes()));
            let got = gallery_asset_serve_key(coord, &leaf, kind);
            assert_eq!(
                got.cache_key,
                format!("gallery/Red%20Hat/vscode-yaml/1.0.0/linux-x64/{leaf}"),
                "{requested}"
            );
            assert_eq!(got.scannable, scannable, "{requested}");
        }
        // Every capitalisation of the package shares one cache entry.
        let leaf = |t: &str| {
            let (canonical, _) = classify_gallery_asset_type(t);
            format!("asset-{:x}", Sha256::digest(canonical.as_bytes()))
        };
        assert_eq!(
            leaf("microsoft.visualstudio.services.vsixpackage"),
            leaf(GALLERY_VSIX_ASSET_TYPE)
        );
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod curation_version_order_tests {
    use crate::api::handlers::test_db_helpers::assert_block_rule_covers_prerelease;

    #[tokio::test]
    async fn a_block_rule_below_a_release_covers_its_prereleases() {
        assert_block_rule_covers_prerelease(
            "vscode",
            super::router,
            "acme.widget",
            |key, version| format!("/{key}/extensions/acme/widget/{version}/download"),
            "2.0.0",
            "2.0.0-beta.1",
        )
        .await;
    }
}

/// A VSIX row the scanning Remote holds itself passes the scan gate.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod stored_row_scan_tests {
    use crate::api::handlers::proxy_scan_archive::test_support::{
        stored_row_is_gated, ArchiveCase, StoredRowSeed,
    };

    const PATH: &str = "extensions/acme/storedrow/1.0.0/download";
    const FILE: &str = "acme.storedrow-1.0.0.vsix";

    fn case(_mock: &str) -> ArchiveCase {
        ArchiveCase {
            format: "vscode",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/{PATH}")),
            package_path: format!("/{PATH}"),
            extra: Vec::new(),
            // Random, so every fixture's digest is unique.
            body: format!("stored-vsix-{}", uuid::Uuid::new_v4()).into_bytes(),
            recorded_path: PATH.to_string(),
            file: FILE.to_string(),
            pin: None,
        }
    }

    #[tokio::test]
    async fn a_stored_row_of_a_scanning_remote_is_gated() {
        stored_row_is_gated(
            case,
            StoredRowSeed {
                path: format!("acme.storedrow/1.0.0/{FILE}"),
                name: "acme.storedrow".to_string(),
                version: "1.0.0".to_string(),
            },
        )
        .await;
    }

    /// A stored VSIX that is no longer the one its row records is refused before
    /// the scan gate decides, so a scan that lets files through on error does not
    /// let this one through. The intact row shows that the gate is on: it is
    /// served while its verdict is pending, and withheld under `fail_closed`.
    #[tokio::test]
    async fn a_changed_object_of_a_scanning_remote_is_not_served() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        // Random, so no other test's verdict applies. The two differ in one byte.
        let id = uuid::Uuid::new_v4();
        let recorded: &'static [u8] = Box::leak(format!("vsix-{id}-a").into_boxed_str()).as_bytes();
        let changed: &'static [u8] = Box::leak(format!("vsix-{id}-b").into_boxed_str()).as_bytes();
        let Some(fx) = tdh::Fixture::setup("remote", "vscode").await else {
            return;
        };
        for (name, stored) in [("intact", recorded), ("changed", changed)] {
            tdh::seed_corrupt_artifact(
                &fx,
                &format!("acme.{name}/1.0.0/acme.{name}-1.0.0.vsix"),
                &format!("acme.{name}"),
                "1.0.0",
                "application/vsix",
                recorded,
                stored,
            )
            .await;
        }
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let get = |name: &str| {
            tdh::send(
                fx.router_with_auth(super::router()),
                tdh::get(format!(
                    "/{}/extensions/acme/{name}/1.0.0/download",
                    fx.repo_key
                )),
            )
        };
        let open = (get("intact").await, get("changed").await);
        sqlx::query(
            "UPDATE scan_configs SET proxy_scan_action = 'fail_closed' WHERE repository_id = $1",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("fail closed");
        let closed = (get("intact").await, get("changed").await);
        let digests = [recorded, changed]
            .map(|object| super::proxy_helpers::sha256_hex(&bytes::Bytes::from_static(object)));
        tdh::drop_proxy_verdicts(&fx.pool, &digests).await;
        fx.teardown().await;

        assert_eq!(open.0 .0, StatusCode::OK, "control: the intact row");
        assert_eq!(&open.0 .1[..], recorded, "control: the intact row");
        assert_eq!(closed.0 .0, StatusCode::LOCKED, "control: scanning is on");
        for (status, body) in [open.1, closed.1] {
            tdh::assert_integrity_refusal(status, &body, changed);
        }
    }
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod gallery_cors_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::{HeaderName, Request};
    use tower_http::cors::{AllowOrigin, CorsLayer};

    const VSCODE_ORIGIN: &str = "vscode-file://vscode-app";

    fn build_test_vsix(publisher: &str, name: &str, version: &str) -> Vec<u8> {
        use std::io::Write;
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            let pkg = serde_json::json!({
                "publisher": publisher,
                "name": name,
                "version": version,
                "displayName": name,
                "description": "Test extension",
                "engines": { "vscode": "^1.80.0" },
            })
            .to_string();
            writer
                .start_file("extension/package.json", options)
                .unwrap();
            writer.write_all(pkg.as_bytes()).unwrap();
            let vsixmanifest = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0">
  <Metadata>
    <Identity Id="{name}" Version="{version}" Publisher="{publisher}"/>
  </Metadata>
</PackageManifest>"#
            );
            writer
                .start_file("extension.vsixmanifest", options)
                .unwrap();
            writer.write_all(vsixmanifest.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn preflight_request(uri: &str, request_method: &str, request_headers: &str) -> Request<Body> {
        Request::builder()
            .method(Method::OPTIONS)
            .uri(uri)
            .header(header::ORIGIN, VSCODE_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, request_method)
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, request_headers)
            .body(Body::empty())
            .unwrap()
    }

    fn assert_preflight_headers(headers: &HeaderMap, context: &str) {
        assert_eq!(
            headers
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*"),
            "{context}: Access-Control-Allow-Origin"
        );
        assert!(
            headers
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none(),
            "{context}: gallery CORS must not allow credentials"
        );
        let methods = headers
            .get(header::ACCESS_CONTROL_ALLOW_METHODS)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_uppercase();
        for method in ["GET", "POST", "OPTIONS"] {
            assert!(
                methods.contains(method),
                "{context}: missing method {method} in {methods}"
            );
        }
        let allow_headers = headers
            .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        for required in [
            "content-type",
            "authorization",
            "accept",
            "x-market-client-id",
            "x-market-user-id",
            "vscode-sessionid",
            "x-market-search-activity-id",
            "x-client-commit",
            "x-client-name",
            "x-client-version",
            "x-machine-id",
        ] {
            assert!(
                allow_headers.contains(required),
                "{context}: missing header {required} in {allow_headers}"
            );
        }
    }

    #[test]
    fn gallery_cors_path_and_preflight_classification() {
        for path in [
            "/vscode/devin-vscode-remote/gallery/extensionquery",
            "/vscode/devin-vscode-remote/gallery/redhat/vscode-yaml/latest",
            "/vscode/devin-vscode-remote/gallery/vscode/redhat/vscode-yaml/latest",
            "/vscode/devin-vscode-remote/gallery/manifest",
            "/vscode/devin-vscode-remote/gallery/publishers/redhat/vsextensions/vscode-yaml/1.0.0/vspackage",
            "/vscode/devin-vscode-remote/asset/redhat/vscode-yaml/1.0.0/universal/Microsoft.VisualStudio.Services.VSIXPackage",
        ] {
            assert!(is_vscode_gallery_cors_path(path), "expected match: {path}");
        }

        for path in [
            "/vscode/local-repo/extensions/acme/demo/1.0.0/download",
            "/vscode/local-repo/api/extensions",
            "/vscode/local-repo/api/extensionquery",
            "/vscode//gallery/extensionquery",
            "/vscode/only-repo",
            "/api/v1/repositories",
            "/health",
        ] {
            assert!(
                !is_vscode_gallery_cors_path(path),
                "expected no match: {path}"
            );
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("POST"),
        );
        assert!(is_vscode_gallery_preflight(
            &Method::OPTIONS,
            "/vscode/r/gallery/extensionquery",
            &headers
        ));
        assert!(!is_vscode_gallery_preflight(
            &Method::POST,
            "/vscode/r/gallery/extensionquery",
            &headers
        ));
        assert!(!is_vscode_gallery_preflight(
            &Method::OPTIONS,
            "/vscode/r/api/extensions",
            &headers
        ));
        headers.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("GET"),
        );
        assert!(!is_vscode_gallery_preflight(
            &Method::OPTIONS,
            "/vscode/r/extensions/acme/demo/1.0.0/download",
            &headers
        ));

        headers.insert(
            header::ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("DELETE"),
        );
        assert!(!is_vscode_gallery_preflight(
            &Method::OPTIONS,
            "/vscode/r/gallery/extensionquery",
            &headers
        ));
    }

    /// Reproduces the production CORS setup (`CORS_ORIGINS=https://registry.example.com`)
    /// and development CORS setup (`allow_credentials(true)`) from `main.rs`,
    /// verifying Electron's `Origin: vscode-file://vscode-app` receives
    /// `Access-Control-Allow-Origin: *` (with no credentials) on preflights and
    /// actual gallery/asset requests, and on VSIX downloads only when marked
    /// with [`PublicVsixDownload`], while unmarked downloads and non-gallery
    /// routes remain bound to `CORS_ORIGINS`.
    #[tokio::test]
    async fn gallery_cors_allows_vscode_electron_origin_in_production_and_dev() {
        let base_routes = || {
            Router::new()
                .route(
                    "/vscode/:repo/gallery/extensionquery",
                    post(|| async { (StatusCode::OK, "{}") }),
                )
                .route(
                    "/vscode/:repo/gallery/:pub/:name/latest",
                    get(|| async { (StatusCode::OK, "{}") }),
                )
                .route(
                    "/vscode/:repo/asset/:pub/:name/:ver/:plat/:asset",
                    get(|Path((repo, _, _, _, _, _)): Path<(String, String, String, String, String, String)>| async move {
                        if repo == "public-repo" {
                            (
                                StatusCode::TEMPORARY_REDIRECT,
                                [(
                                    header::LOCATION,
                                    "/vscode/public-repo/extensions/acme/demo/1.0.0/download",
                                )],
                            )
                                .into_response()
                        } else {
                            (StatusCode::OK, "asset-bytes").into_response()
                        }
                    }),
                )
                .route(
                    "/vscode/:repo/gallery/manifest",
                    get(|| async {
                        (
                            StatusCode::FORBIDDEN,
                            "VS Code gallery routes are public-only: repository private-repo is private.",
                        )
                    }),
                )
                .route(
                    "/vscode/public-repo/extensions/:pub/:name/:ver/download",
                    get(|| async {
                        let mut resp = (StatusCode::OK, "vsix-bytes").into_response();
                        resp.extensions_mut().insert(PublicVsixDownload);
                        resp
                    }),
                )
                .route(
                    "/vscode/private-repo/extensions/:pub/:name/:ver/download",
                    get(|| async { (StatusCode::OK, "private-vsix-bytes") }),
                )
                .route(
                    "/vscode/:repo/api/extensions",
                    post(|| async { (StatusCode::CREATED, "ok") }),
                )
                .route("/health", get(|| async { (StatusCode::OK, "ok") }))
        };

        let prod_instance_cors = CorsLayer::new()
            .allow_origin(AllowOrigin::list([HeaderValue::from_static(
                "https://registry.example.com",
            )]))
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::CONTENT_TYPE,
                header::AUTHORIZATION,
                header::ACCEPT,
                HeaderName::from_static("x-market-client-id"),
                HeaderName::from_static("x-market-user-id"),
                HeaderName::from_static("vscode-sessionid"),
                HeaderName::from_static("x-market-search-activity-id"),
            ]);

        let dev_instance_cors = CorsLayer::new()
            .allow_origin(AllowOrigin::predicate(|_, _| true))
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
            .allow_credentials(true);

        for (label, instance_cors) in [
            ("production", prod_instance_cors),
            ("development", dev_instance_cors),
        ] {
            let app = base_routes()
                .layer(instance_cors)
                .layer(axum::middleware::from_fn(vscode_gallery_cors));

            for (uri, method) in [
                ("/vscode/devin-vscode-remote/gallery/extensionquery", "POST"),
                (
                    "/vscode/devin-vscode-remote/gallery/redhat/vscode-yaml/latest",
                    "GET",
                ),
                (
                    "/vscode/devin-vscode-remote/asset/redhat/vscode-yaml/1.0.0/universal/Microsoft.VisualStudio.Services.VSIXPackage",
                    "GET",
                ),
            ] {
                let (status, _, headers) = tdh::send_with_headers(
                    app.clone(),
                    preflight_request(
                        uri,
                        method,
                        "content-type, x-market-client-id, x-client-name, x-client-version",
                    ),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{label} preflight {uri}");
                assert_preflight_headers(&headers, &format!("{label} preflight {uri}"));
            }

            let (status, _, headers) = tdh::send_with_headers(
                app.clone(),
                Request::builder()
                    .method(Method::POST)
                    .uri("/vscode/devin-vscode-remote/gallery/extensionquery")
                    .header(header::ORIGIN, VSCODE_ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label} POST extensionquery");
            assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
            assert!(headers
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none());

            for (uri, expected_status) in [
                (
                    "/vscode/devin-vscode-remote/gallery/redhat/vscode-yaml/latest",
                    StatusCode::OK,
                ),
                (
                    "/vscode/devin-vscode-remote/asset/redhat/vscode-yaml/1.0.0/universal/Microsoft.VisualStudio.Services.VSIXPackage",
                    StatusCode::OK,
                ),
                (
                    "/vscode/public-repo/asset/acme/demo/1.0.0/universal/Microsoft.VisualStudio.Services.VSIXPackage",
                    StatusCode::TEMPORARY_REDIRECT,
                ),
                (
                    "/vscode/public-repo/extensions/acme/demo/1.0.0/download",
                    StatusCode::OK,
                ),
            ] {
                let (status, _, headers) = tdh::send_with_headers(
                    app.clone(),
                    Request::builder()
                        .method(Method::GET)
                        .uri(uri)
                        .header(header::ORIGIN, VSCODE_ORIGIN)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
                assert_eq!(status, expected_status, "{label} GET {uri}");
                assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
                assert!(headers
                    .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                    .is_none());
            }

            if label == "production" {
                for (method, uri) in [
                    (Method::GET, "/vscode/private-repo/gallery/manifest"),
                    (
                        Method::GET,
                        "/vscode/private-repo/extensions/acme/demo/1.0.0/download",
                    ),
                    (Method::POST, "/vscode/local-repo/api/extensions"),
                    (Method::GET, "/health"),
                ] {
                    let (_, _, headers) = tdh::send_with_headers(
                        app.clone(),
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header(header::ORIGIN, VSCODE_ORIGIN)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await;
                    assert!(
                        headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
                        "non-gallery, refused gallery, or unmarked download route {uri} must not allow {VSCODE_ORIGIN}"
                    );
                }
            }
        }
    }

    /// End-to-end virtual gallery test: anonymous VS Code / Devin Desktop
    /// client (`Origin: vscode-file://vscode-app`) queries a virtual repo
    /// merging a hosted member and a remote member, resolves `/latest` for
    /// both, and downloads both the hosted VSIX (via `fallbackAssetUri`) and a
    /// remote asset.
    #[tokio::test]
    async fn virtual_gallery_merges_hosted_and_remote_with_cors_and_downloads() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;

        let (local_id, local_key, local_dir) = tdh::create_repo(&fx.pool, "local", "vscode").await;
        tdh::publish_repo(&fx.pool, local_id).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, local_id, 1).await;

        let (server, _ssrf_allowlist) = tdh::non_loopback_mock_server().await;
        let gallery_root = format!("{}/vscode/gallery", server.uri());
        let remote_ext = serde_json::json!({
            "publisher": { "publisherName": "redhat", "displayName": "Red Hat" },
            "extensionName": "vscode-yaml",
            "displayName": "YAML",
            "shortDescription": "YAML support",
            "flags": "public",
            "versions": [{
                "version": "1.15.0",
                "lastUpdated": "2025-01-01T00:00:00Z",
                "assetUri": format!("{}/vscode/asset/redhat/vscode-yaml/1.15.0", server.uri()),
                "fallbackAssetUri": format!("{}/vscode/asset/redhat/vscode-yaml/1.15.0", server.uri()),
                "files": [
                    {
                        "assetType": GALLERY_VSIX_ASSET_TYPE,
                        "source": format!("{}/vscode/asset/redhat/vscode-yaml/1.15.0/Microsoft.VisualStudio.Services.VSIXPackage", server.uri()),
                    },
                    {
                        "assetType": "Microsoft.VisualStudio.Services.Content.Details",
                        "source": format!("{}/vscode/asset/redhat/vscode-yaml/1.15.0/Microsoft.VisualStudio.Services.Content.Details", server.uri()),
                    },
                ],
            }],
            "statistics": [],
            "tags": [],
        });
        Mock::given(method("POST"))
            .and(path("/vscode/gallery/extensionquery"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "results": [{
                    "extensions": [remote_ext],
                    "resultMetadata": [{
                        "metadataType": "ResultCount",
                        "metadataItems": [{ "name": "TotalCount", "count": 1 }],
                    }],
                }],
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/vscode/asset/redhat/vscode-yaml/1.15.0/Microsoft.VisualStudio.Services.Content.Details",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/markdown")
                    .set_body_string("# YAML README"),
            )
            .mount(&server)
            .await;

        let (remote_id, remote_key, _) = tdh::create_repo(&fx.pool, "remote", "vscode").await;
        tdh::publish_repo(&fx.pool, remote_id).await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(&gallery_root)
            .bind(remote_id)
            .execute(&fx.pool)
            .await
            .expect("point remote member at mock gallery");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 2).await;
        let cache_dir = tempfile::tempdir().expect("tempdir");
        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), cache_dir.path().to_str().unwrap(), proxy);

        // Publish a real `.vsix` to the local hosted member via the publish route.
        let local_vsix = build_test_vsix("acme", "internal-tools", "1.2.3");
        let pub_app = tdh::router_with_auth(
            Router::new().nest("/vscode", super::router()),
            state.clone(),
            tdh::make_auth(fx.user_id, "publisher"),
        );
        let (pub_status, pub_body) = tdh::send(
            pub_app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/vscode/{local_key}/api/extensions"))
                .body(Body::from(local_vsix.clone()))
                .unwrap(),
        )
        .await;
        assert!(
            pub_status.is_success(),
            "publish failed: {pub_status} {}",
            String::from_utf8_lossy(&pub_body)
        );
        let _ = local_dir;

        // Anonymous router wrapped in production CORS + `vscode_gallery_cors`.
        let prod_cors = CorsLayer::new()
            .allow_origin(AllowOrigin::list([HeaderValue::from_static(
                "https://registry.example.com",
            )]))
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::ACCEPT]);
        let anon_app = tdh::router_anon(Router::new().nest("/vscode", super::router()), state)
            // What `repo_visibility_middleware` records for these public repos.
            .layer(Extension(RepositoryVisibility::Public))
            .layer(prod_cors)
            .layer(axum::middleware::from_fn(vscode_gallery_cors));

        // 1. Preflight + merged extensionquery on the virtual repo.
        let (pf_status, _, pf_headers) = tdh::send_with_headers(
            anon_app.clone(),
            preflight_request(
                &format!("/vscode/{}/gallery/extensionquery", fx.repo_key),
                "POST",
                "content-type, accept, x-market-client-id, x-client-name",
            ),
        )
        .await;
        assert_eq!(pf_status, StatusCode::OK);
        assert_preflight_headers(&pf_headers, "virtual extensionquery preflight");

        let query_body = serde_json::json!({
            "filters": [{
                "criteria": [{ "filterType": 8, "value": "Microsoft.VisualStudio.Code" }],
                "pageNumber": 1,
                "pageSize": 50,
            }],
            "flags": 950,
        })
        .to_string();
        let (q_status, q_body, q_headers) = tdh::send_with_headers(
            anon_app.clone(),
            Request::builder()
                .method(Method::POST)
                .uri(format!("/vscode/{}/gallery/extensionquery", fx.repo_key))
                .header(header::ORIGIN, VSCODE_ORIGIN)
                .header(header::HOST, "registry.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(query_body))
                .unwrap(),
        )
        .await;
        assert_eq!(q_status, StatusCode::OK);
        assert_eq!(q_headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let q_json: serde_json::Value = serde_json::from_slice(&q_body).unwrap();
        let exts = q_json["results"][0]["extensions"].as_array().unwrap();
        assert_eq!(
            exts.len(),
            2,
            "must merge local and remote members: {q_json}"
        );

        let hosted = exts
            .iter()
            .find(|e| e["extensionName"] == "internal-tools")
            .expect("hosted extension present");
        let hosted_fallback = hosted["versions"][0]["fallbackAssetUri"]
            .as_str()
            .expect("hosted version carries fallbackAssetUri for VS Code install");
        assert!(
            hosted_fallback.contains(&format!(
                "/vscode/{local_key}/asset/acme/internal-tools/1.2.3/universal"
            )),
            "unexpected hosted fallbackAssetUri: {hosted_fallback}"
        );

        let remote = exts
            .iter()
            .find(|e| e["extensionName"] == "vscode-yaml")
            .expect("remote extension present");
        let remote_asset_uri = remote["versions"][0]["assetUri"]
            .as_str()
            .expect("remote version carries rewritten assetUri");
        assert!(
            remote_asset_uri.contains(&format!(
                "/vscode/{remote_key}/asset/redhat/vscode-yaml/1.15.0/universal"
            )),
            "unexpected remote assetUri: {remote_asset_uri}"
        );

        // 2. `/latest` on the virtual repo resolves the hosted extension with CORS.
        let (l_status, l_body, l_headers) = tdh::send_with_headers(
            anon_app.clone(),
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/vscode/{}/gallery/acme/internal-tools/latest",
                    fx.repo_key
                ))
                .header(header::ORIGIN, VSCODE_ORIGIN)
                .header(header::HOST, "registry.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(l_status, StatusCode::OK);
        assert_eq!(l_headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let l_json: serde_json::Value = serde_json::from_slice(&l_body).unwrap();
        assert_eq!(l_json["versions"][0]["version"], "1.2.3");

        // 3. Download hosted VSIX the exact way VS Code does (`fallbackAssetUri/VSIXPackage?redirect=true`).
        let hosted_asset_path = format!(
            "{}/{}?redirect=true",
            hosted_fallback
                .strip_prefix("http://registry.example.com")
                .unwrap(),
            GALLERY_VSIX_ASSET_TYPE
        );
        let (a_status, _, a_headers) = tdh::send_with_headers(
            anon_app.clone(),
            Request::builder()
                .method(Method::GET)
                .uri(hosted_asset_path)
                .header(header::ORIGIN, VSCODE_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(a_status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(a_headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let redirect_loc = a_headers[header::LOCATION].to_str().unwrap().to_string();

        let (dl_status, dl_body, dl_headers) = tdh::send_with_headers(
            anon_app.clone(),
            Request::builder()
                .method(Method::GET)
                .uri(redirect_loc)
                .header(header::ORIGIN, VSCODE_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(dl_status, StatusCode::OK);
        assert_eq!(dl_headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(dl_body.as_ref(), local_vsix.as_slice());

        // 4. Fetch remote README asset via the rewritten `assetUri` with CORS.
        let remote_readme_path = format!(
            "{}/Microsoft.VisualStudio.Services.Content.Details",
            remote_asset_uri
                .strip_prefix("http://registry.example.com")
                .unwrap(),
        );
        let (r_status, r_body, r_headers) = tdh::send_with_headers(
            anon_app,
            Request::builder()
                .method(Method::GET)
                .uri(remote_readme_path)
                .header(header::ORIGIN, VSCODE_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        drop(server);
        fx.teardown().await;

        assert_eq!(r_status, StatusCode::OK);
        assert_eq!(r_headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(r_body.as_ref(), b"# YAML README");
    }

    /// The download is marked by the visibility the request was admitted under,
    /// with no lookup of its own: not without one, and not when it differs from
    /// the row.
    #[tokio::test]
    async fn vsix_download_cors_follows_the_admitting_visibility() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let (published, body) = tdh::send(
            fx.router_with_auth(super::router()),
            Request::builder()
                .method(Method::POST)
                .uri(format!("/{}/api/extensions", fx.repo_key))
                .body(Body::from(build_test_vsix("acme", "marked", "1.0.0")))
                .unwrap(),
        )
        .await;

        let mut got = Vec::new();
        for admitted_as in [
            None,
            Some(RepositoryVisibility::Private),
            Some(RepositoryVisibility::Internal),
            Some(RepositoryVisibility::Public),
        ] {
            let mut app = fx
                .router_anon(super::router())
                .layer(axum::middleware::from_fn(vscode_gallery_cors));
            if let Some(visibility) = admitted_as {
                app = app.layer(Extension(visibility));
            }
            let (status, _, headers) = tdh::send_with_headers(
                app,
                tdh::get(format!(
                    "/{}/extensions/acme/marked/1.0.0/download",
                    fx.repo_key
                )),
            )
            .await;
            let open = headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN);
            got.push((admitted_as, status, open));
        }
        fx.teardown().await;

        assert!(published.is_success(), "{published} {body:?}");
        for (admitted_as, status, open) in got {
            assert_eq!(status, StatusCode::OK, "{admitted_as:?}");
            assert_eq!(
                open,
                admitted_as == Some(RepositoryVisibility::Public),
                "{admitted_as:?}"
            );
        }
    }

    /// Through the full `create_router` stack (so `client_ip_context_middleware`
    /// and `repo_visibility_middleware` run), a private repository admitted to
    /// an anonymous caller via an IP-restricted anonymous read rule (#1849)
    /// serves the VSIX but MUST NOT emit `Access-Control-Allow-Origin`, while a
    /// public repository emits `Access-Control-Allow-Origin: *`.
    #[tokio::test]
    async fn private_vsix_download_with_anonymous_ip_rule_omits_cors_through_create_router() {
        let Some(fx) = tdh::Fixture::setup("local", "vscode").await else {
            return;
        };
        let (public_id, public_key, _public_dir) =
            tdh::create_repo(&fx.pool, "local", "vscode").await;
        tdh::publish_repo(&fx.pool, public_id).await;

        let secret_vsix = build_test_vsix("acme", "secret-tools", "1.0.0");
        let public_vsix = build_test_vsix("acme", "public-tools", "1.0.0");
        for (repo_key, bytes) in [(&fx.repo_key, &secret_vsix), (&public_key, &public_vsix)] {
            let (status, body) = tdh::send(
                fx.router_with_auth(super::router()),
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/{repo_key}/api/extensions"))
                    .body(Body::from(bytes.clone()))
                    .unwrap(),
            )
            .await;
            assert!(
                status.is_success(),
                "publish to {repo_key} failed: {status} {}",
                String::from_utf8_lossy(&body)
            );
        }

        // Grant an IP-conditioned anonymous read rule (#1849) on the private repo.
        sqlx::query(
            "INSERT INTO permissions \
               (principal_type, principal_id, target_type, target_id, actions, conditions) \
             VALUES ('anonymous', $1, 'repository', $2, ARRAY['read'], $3)",
        )
        .bind(uuid::Uuid::nil())
        .bind(fx.repo_id)
        .bind(serde_json::json!({"allowed_cidrs": ["10.40.0.0/16"]}))
        .execute(&fx.pool)
        .await
        .expect("insert anonymous CIDR read rule");

        let prod_cors = CorsLayer::new()
            .allow_origin(AllowOrigin::list([HeaderValue::from_static(
                "https://registry.example.com",
            )]))
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::ACCEPT]);
        let app = crate::api::routes::create_router(fx.state.clone())
            .layer(prod_cors)
            .layer(axum::middleware::from_fn(vscode_gallery_cors));

        let download_from = |uri: String, peer: &str| {
            let mut req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::ORIGIN, VSCODE_ORIGIN)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                    peer.parse().unwrap(),
                ));
            tdh::send_with_headers(app.clone(), req)
        };

        // Inside allowed_cidrs on the private repo: admitted (200), but NO wildcard CORS.
        let private_uri = format!(
            "/vscode/{}/extensions/acme/secret-tools/1.0.0/download",
            fx.repo_key
        );
        let (priv_status, priv_body, priv_headers) =
            download_from(private_uri.clone(), "10.40.1.1:50000").await;

        // Inside allowed_cidrs on the private repo's gallery route: gallery_gate
        // refuses with 403, and refusal responses MUST NOT emit wildcard CORS.
        let private_gallery_uri = format!("/vscode/{}/gallery/manifest", fx.repo_key);
        let (priv_gal_status, _, priv_gal_headers) =
            download_from(private_gallery_uri, "10.40.1.1:50000").await;

        // Outside allowed_cidrs on the private repo: rejected (401) and NO wildcard CORS.
        let (out_status, _, out_headers) = download_from(private_uri, "192.0.2.9:50000").await;

        // Public repo: admitted (200) AND carries Access-Control-Allow-Origin: *.
        let public_uri =
            format!("/vscode/{public_key}/extensions/acme/public-tools/1.0.0/download");
        let (pub_status, pub_body, pub_headers) =
            download_from(public_uri, "192.0.2.9:50000").await;

        sqlx::query("DELETE FROM permissions WHERE target_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .ok();
        fx.teardown().await;

        assert_eq!(
            priv_status,
            StatusCode::OK,
            "anonymous caller inside allowed_cidrs must be admitted to download"
        );
        assert_eq!(priv_body.as_ref(), secret_vsix.as_slice());
        assert!(
            priv_headers
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "private VSIX download admitted via IP rule must not emit Access-Control-Allow-Origin"
        );

        assert_eq!(priv_gal_status, StatusCode::FORBIDDEN);
        assert!(
            priv_gal_headers
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "refused gallery response on a private repo must not emit Access-Control-Allow-Origin"
        );

        assert_eq!(out_status, StatusCode::UNAUTHORIZED);
        assert!(out_headers
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none());

        assert_eq!(pub_status, StatusCode::OK);
        assert_eq!(pub_body.as_ref(), public_vsix.as_slice());
        assert_eq!(pub_headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert!(pub_headers
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .is_none());
    }
}
