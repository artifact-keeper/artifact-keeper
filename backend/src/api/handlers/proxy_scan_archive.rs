//! Scan-on-proxy for the archive ecosystems (#4097, 1.12.0): the shared
//! per-format half of the generic gate for Go, RubyGems, Composer and the
//! other archive formats that adopt it.
//!
//! Each of those handlers serves a proxied package file through
//! [`proxy_helpers::serve_scanned_proxy_file`] with a [`ScannedArchive`]: the
//! format supplies only the identity rule ([`ArchiveKind::identity`]) and its
//! content type, and everything else (buffered capped fetch, digest-keyed
//! verdict, fail-open / fail-closed / record-only, the `X-AK-Scan` header, the
//! over-cap stream, download recording) is the gate's. The Virtual walk is
//! [`walk_scanned_archive_members`], on
//! [`proxy_helpers::walk_virtual_members_with_scan`].
//!
//! **What the scan grades.** RubyGems (`Gemfile.lock`, #3603) and, since
//! #4952, Go (`go.mod` require), Composer (`composer.lock`) and Conan
//! (`conan.lock`) have a component pin, so the file is graded as the
//! coordinate the request names as well as on what it bundles. Pub, CocoaPods
//! and Swift have no pin and are graded on their CONTENTS (Pub's
//! `pubspec.yaml` is cataloged as the package itself), the same rule conda
//! follows (#4594). The identity check still runs first: bytes whose own
//! metadata names another coordinate than the request, or that are not a
//! readable package of that kind, are inconclusive and never scanned (no
//! verdict row), exactly like a Cargo crate whose `Cargo.toml` disagrees
//! with its request.

use axum::body::Body;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;

use crate::api::handlers::proxy_helpers::{
    self, MemberScanPolicy, ProxyScanIdentity, ScannedProxyBody, ScannedProxyRequest,
};
use crate::api::middleware::download_telemetry::DownloadContext;
use crate::api::SharedState;
use crate::models::repository::Repository;
use crate::services::proxy_service::ProxyService;
use crate::services::scanner_service::ExpectedComponent;
use crate::storage::StorageLocation;

// The operating-system package readers live in the domain layer (#6740): the
// scanner grades hosted uploads with them.
pub(crate) use crate::services::os_package_metadata::*;

/// What a proxied package archive says about itself, against the coordinate
/// the request names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ArchiveIdentity {
    /// The archive names the requested coordinate, and the scanner has a pin
    /// for this ecosystem: the engine must catalog exactly this component
    /// before a `clean` verdict is trusted.
    Pinned(ExpectedComponent),
    /// The archive names the requested coordinate (or names nothing that
    /// contradicts it) and the scanner has no pin for this ecosystem: the
    /// bytes are graded on their contents.
    ContentGraded,
    /// The archive names another coordinate than the request.
    Disagrees(String),
    /// Not a readable package of this kind.
    Unreadable(String),
}

impl ArchiveIdentity {
    /// The identity of an archive whose own metadata agreed with the request:
    /// pinned as the REQUEST coordinate (#4952), so the scanner grades the
    /// requested version itself and not only what the archive bundles.
    /// `Unreadable` when the coordinate is outside what a pin can carry
    /// exactly, the same refusal RubyGems makes.
    pub(crate) fn coordinate_pinned(
        ecosystem: crate::services::scanner_service::ComponentEcosystem,
        name: &str,
        version: &str,
    ) -> Self {
        match ExpectedComponent::coordinate_pin(ecosystem, name, version) {
            Some(pin) => ArchiveIdentity::Pinned(pin),
            None => ArchiveIdentity::Unreadable(format!("{name} {version} cannot be pinned")),
        }
    }

    /// The gate's view of this identity. Anything that does not establish the
    /// requested coordinate is [`ProxyScanIdentity::Unestablished`]:
    /// fail-closed withholds it (423) and fail-open serves it pending, both
    /// without scanning, so no verdict is recorded for bytes served under a
    /// coordinate they do not claim.
    pub(crate) fn into_gate_identity(
        self,
        label: &str,
        req: &ScannedProxyRequest<'_>,
        digest: &str,
        requested: &str,
    ) -> ProxyScanIdentity {
        match self {
            ArchiveIdentity::Pinned(pin) => ProxyScanIdentity::Established(pin),
            ArchiveIdentity::ContentGraded => ProxyScanIdentity::NotApplicable,
            ArchiveIdentity::Disagrees(why) | ArchiveIdentity::Unreadable(why) => {
                tracing::warn!(
                    repo_id = %req.repo_id, file = %req.filename, digest = %digest,
                    requested = %requested, reason = %why, format = %label,
                    "proxied package does not declare the identity it is served as"
                );
                ProxyScanIdentity::Unestablished
            }
        }
    }
}

/// The per-format rule of a [`ScannedArchive`].
pub(crate) trait ArchiveKind: Send + Sync {
    /// Short name for log lines, e.g. `"go module zip"`.
    const LABEL: &'static str;
    /// Content type served when the upstream sent none.
    const CONTENT_TYPE: &'static str;

    /// The requested coordinate, for log lines (`module@version`, ...).
    fn requested(&self) -> String;

    /// What these bytes say about themselves against the requested
    /// coordinate. Must come from the REQUEST coordinate and the archive's
    /// own metadata, never from an upstream index.
    fn identity(&self, filename: &str, bytes: &Bytes) -> ArchiveIdentity;

    /// The SHA-256 an index the repository already verified records for
    /// this file (Debian's `Packages` index, #2459 Tier B), when known. Bytes
    /// that do not match are evicted from the proxy cache and refused with
    /// `502`, never scanned or served, as Cargo refuses a crate that
    /// disagrees with its index `cksum`.
    fn expected_sha256(&self) -> Option<&str> {
        None
    }

    /// The SHA-1 the upstream published for this file, for a format whose
    /// client no longer checks it (Composer, #6767). Bytes that match neither
    /// it nor [`Self::cached_sha256`] are refused with `502` and never cached.
    fn expected_sha1(&self) -> Option<&str> {
        None
    }

    /// The SHA-256 of the entry the proxy cache held for this file when the
    /// request began, which was checked when it was committed (#6767): those
    /// bytes are served even after the upstream publishes another SHA-1 for
    /// the same file. Bytes refetched because the entry went away in between
    /// do not have it, so they are checked against [`Self::expected_sha1`].
    fn cached_sha256(&self) -> Option<&str> {
        None
    }
}

/// One proxied package file of an archive format, served through the generic
/// gate (#4097).
pub(crate) struct ScannedArchive<'a, K: ArchiveKind> {
    pub proxy: &'a ProxyService,
    pub kind: K,
    /// `Content-Disposition` file name, when the format's unscanned path sends
    /// one (it is kept identical so a client sees the same headers).
    pub disposition: Option<&'a str>,
}

#[async_trait::async_trait]
impl<K: ArchiveKind> proxy_helpers::ScannedProxyFile for ScannedArchive<'_, K> {
    const LABEL: &'static str = K::LABEL;

    fn synthetic_content_type(_filename: &str) -> String {
        K::CONTENT_TYPE.to_string()
    }

    fn identity(
        &self,
        req: &ScannedProxyRequest<'_>,
        bytes: &Bytes,
        digest: &str,
    ) -> ProxyScanIdentity {
        self.kind.identity(req.filename, bytes).into_gate_identity(
            K::LABEL,
            req,
            digest,
            &self.kind.requested(),
        )
    }

    async fn after_buffered_fetch(
        &self,
        _state: &SharedState,
        req: &ScannedProxyRequest<'_>,
        bytes: &Bytes,
        digest: &str,
    ) -> Result<(), Response> {
        if let Some(expected) = self
            .kind
            .expected_sha1()
            .filter(|_| self.kind.cached_sha256() != Some(digest))
        {
            use sha1::Digest as _;
            let actual = hex::encode(sha1::Sha1::digest(bytes));
            if actual != expected {
                tracing::warn!(
                    target: "security",
                    repo_id = %req.repo_id, file = %req.filename, actual_sha1 = %actual,
                    expected_sha1 = %expected, format = %K::LABEL,
                    "proxied package does not match the sha1 its upstream published; refusing it, nothing cached"
                );
                return Err(crate::error::AppError::BadGateway(format!(
                    "upstream {} does not match its published checksum",
                    req.filename
                ))
                .into_response());
            }
        }
        let Some(expected) = self
            .kind
            .expected_sha256()
            .and_then(proxy_helpers::normalize_expected_sha256)
        else {
            return Ok(());
        };
        if expected == digest {
            return Ok(());
        }
        tracing::warn!(
            repo_id = %req.repo_id, file = %req.filename, digest = %digest,
            expected = %expected, format = %K::LABEL,
            "proxied package disagrees with the verified index digest; evicting it and refusing the pull"
        );
        if let Err(e) = self
            .proxy
            .invalidate_cache_by_key(req.repo_key, req.cache_path)
            .await
        {
            tracing::warn!(
                repo_id = %req.repo_id, file = %req.filename, error = %e,
                "failed to evict a digest-mismatched package from the proxy cache"
            );
        }
        Err(crate::error::AppError::BadGateway(format!(
            "upstream {} does not match the repository index checksum",
            req.filename
        ))
        .into_response())
    }

    async fn serve_unscanned_stream(
        &self,
        _state: &SharedState,
        req: &ScannedProxyRequest<'_>,
    ) -> Result<Response, Response> {
        // UNRECORDED-PROXY-SERVE: counted by the caller,
        // `proxy_helpers::serve_scanned_proxy_file`, which records this
        // fail-open over-cap fallback after it resolves (#4098). Needed because
        // the #3446 gate attributes this call to the impl method around it.
        let result = match self.kind.expected_sha1() {
            Some(sha1) => {
                proxy_helpers::proxy_fetch_streaming_with_cache_key_sha1(
                    self.proxy,
                    req.repo_id,
                    req.repo_key,
                    req.fetch_base,
                    req.source_path,
                    req.cache_path,
                    sha1,
                    self.kind.cached_sha256(),
                    req.format.clone(),
                    req.is_head(),
                )
                .await?
            }
            None => {
                proxy_helpers::proxy_fetch_streaming_with_cache_key(
                    self.proxy,
                    req.repo_id,
                    req.repo_key,
                    req.fetch_base,
                    req.source_path,
                    req.cache_path,
                    req.format.clone(),
                    req.is_head(),
                )
                .await?
            }
        };
        proxy_helpers::stream_fetch_result(result, K::CONTENT_TYPE, self.disposition)
    }

    fn scanned_response(
        &self,
        _req: &ScannedProxyRequest<'_>,
        body: ScannedProxyBody,
        pending: bool,
    ) -> Response {
        scanned_archive_response(K::CONTENT_TYPE, self.disposition, body, pending)
    }
}

/// The 200 for buffered archive bytes the gate let through: the same headers
/// the format's streaming path sends (the upstream content type when it
/// declared one, the coding the bytes arrived under, the attachment name),
/// plus `Cache-Control: no-store` on a fail-open serve before the verdict, so
/// a shared cache does not keep bytes nothing has vouched for.
pub(crate) fn scanned_archive_response(
    default_content_type: &str,
    disposition: Option<&str>,
    body: ScannedProxyBody,
    pending: bool,
) -> Response {
    let content_type = body
        .content_type
        .clone()
        .unwrap_or_else(|| default_content_type.to_string());
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, body.bytes.len().to_string());
    // Buffered bytes are forwarded verbatim, so their coding is declared.
    if let Some(ref encoding) = body.content_encoding {
        builder = builder.header(CONTENT_ENCODING, encoding);
    }
    if let Some(name) = disposition {
        builder = builder.header(
            CONTENT_DISPOSITION,
            crate::api::download_response::content_disposition_attachment(name),
        );
    }
    if pending {
        builder = builder.header("cache-control", "no-store");
    }
    builder.body(Body::from(body.bytes)).unwrap()
}

/// How the unscanned runs of a scan-aware Virtual walk resolve: the format's
/// existing member resolver path and local lookup, and how the winner is
/// served.
pub(crate) struct UnscannedArchiveRuns<'a, L> {
    pub proxy: &'a ProxyService,
    /// The path the member resolver fetches and caches under.
    pub path: &'a str,
    /// Absolute upstream URLs for Remote members whose download URL cannot be
    /// derived from `member.upstream_url` + `path` (#3952), keyed by member id.
    pub member_fetch_urls: &'a std::collections::HashMap<uuid::Uuid, String>,
    /// A walk whose Remote members serve only the dist URL, and the SHA-1,
    /// their own metadata names (#6767).
    pub verified: Option<&'a proxy_helpers::VerifiedMemberFetch<'a>>,
    pub local_fetch: L,
    pub default_content_type: &'a str,
    pub disposition: Option<&'a str>,
    pub ctx: &'a DownloadContext,
    /// Read a Remote member's credentialed upstream refusal as unavailable
    /// rather than a miss (#6214, the Go module-zip walk).
    pub report_refusals: bool,
}

/// A Virtual download walk with scan-on-proxy for an archive format (#4097).
///
/// `None` when no member scans under the stricter-of-two policy: the caller
/// then takes its untouched resolver. Otherwise members are walked in strict
/// priority order ([`proxy_helpers::walk_virtual_members_with_scan`]): each
/// run of members that do not scan resolves through the format's existing
/// resolver, and each scanning Remote member is served by `scanned` (the
/// format's gate call, under that member's id and upstream). A member's 403,
/// 409 or 423 ends the walk; any other failure moves on.
pub(crate) async fn walk_scanned_archive_members<L, LFut, S, SFut>(
    state: &SharedState,
    virtual_id: uuid::Uuid,
    members: Vec<Repository>,
    runs: UnscannedArchiveRuns<'_, L>,
    scanned: S,
) -> Option<Result<Response, Response>>
where
    L: Fn(uuid::Uuid, StorageLocation) -> LFut,
    LFut: std::future::Future<
        Output = Result<crate::services::proxy_service::StreamingFetchResult, Response>,
    >,
    S: FnMut(Repository, MemberScanPolicy) -> SFut,
    SFut: std::future::Future<Output = Result<Response, Response>>,
{
    let runs = &runs;
    let db = &state.db;
    let unscanned_run = |run: Vec<Repository>, fallback| async move {
        let resolved = if runs.report_refusals {
            proxy_helpers::resolve_virtual_download_from_members_reporting_refusals(
                db,
                run,
                fallback,
                Some(runs.proxy),
                runs.path,
                runs.member_fetch_urls,
                Some(runs.ctx),
                &runs.local_fetch,
            )
            .await
        } else if let Some(verified) = runs.verified {
            proxy_helpers::resolve_virtual_download_from_members_with_verified_fetch_urls(
                run,
                fallback,
                Some(runs.proxy),
                runs.path,
                runs.member_fetch_urls,
                verified,
                Some(runs.ctx),
                &runs.local_fetch,
            )
            .await
        } else {
            proxy_helpers::resolve_virtual_download_from_members_with_fetch_urls(
                run,
                fallback,
                Some(runs.proxy),
                runs.path,
                runs.member_fetch_urls,
                Some(runs.ctx),
                &runs.local_fetch,
            )
            .await
        };
        match resolved {
            Ok(result) => Some(proxy_helpers::stream_fetch_result(
                result,
                runs.default_content_type,
                runs.disposition,
            )),
            Err(resp) => proxy_helpers::unscanned_run_failure(resp),
        }
    };
    proxy_helpers::walk_virtual_members_with_scan(
        &state.db,
        virtual_id,
        members,
        unscanned_run,
        scanned,
    )
    .await
}

/// One Remote repository a scanned download is served from:
/// `(id, key, upstream_url)`.
pub(crate) type ScannedRemote = (uuid::Uuid, String, String);

/// How a Virtual's hosted members are looked up for a package file, the
/// lookup the format's unscanned resolver already uses.
#[derive(Clone, Copy)]
pub(crate) enum LocalLookup<'a> {
    /// By trailing file name (RubyGems).
    PathSuffix(&'a str),
    /// By exact artifact path (Conan).
    ExactPath(&'a str),
    /// By `(name, version)` (Pub, CocoaPods, Swift).
    NameVersion { name: &'a str, version: &'a str },
}

/// The package file one scan-aware download route serves.
pub(crate) struct ScannedRoute<'a> {
    /// Upstream path a Remote (and each member) fetches and caches under.
    pub upstream_path: &'a str,
    pub lookup: LocalLookup<'a>,
    /// Content type of an unscanned member serve that declared none.
    pub default_content_type: &'a str,
    /// Attachment name the Virtual's responses carry, when the format sends
    /// one.
    pub virtual_disposition: Option<&'a str>,
}

/// The scan-on-proxy arms of a package download route that proxies
/// `route.upstream_path` from a Remote and walks a Virtual's members (the
/// shape of [`proxy_helpers::try_remote_or_virtual_download`]).
///
/// `Ok(None)` when nothing scans (a Remote with scanning off, a Virtual none
/// of whose Remote members scans, or a Virtual whose Remote members the
/// format's shadowing guard suppressed), so the caller keeps its untouched
/// path. Otherwise `scanned` (the format's gate call) serves the Remote, or
/// each scanning Remote member of the Virtual walk with the Virtual's
/// attachment name; the members that do not scan resolve as before.
pub(crate) async fn serve_scanned_package_download<S, SFut>(
    state: &SharedState,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    repo: &proxy_helpers::RepoInfo,
    route: ScannedRoute<'_>,
    suppress_upstream: bool,
    ctx: &DownloadContext,
    scanned: S,
) -> Result<Option<Result<Response, Response>>, Response>
where
    S: Fn(ScannedRemote, MemberScanPolicy, Option<String>) -> SFut,
    SFut: std::future::Future<Output = Result<Response, Response>>,
{
    serve_scanned_package_download_over(
        state,
        auth,
        repo,
        route,
        suppress_upstream,
        ctx,
        |_| std::future::ready(true),
        scanned,
    )
    .await
}

/// [`serve_scanned_package_download`] for a format that narrows a Virtual's
/// members before the walk (Debian's per-member pool allowlist, #2727):
/// `keep` is asked once per authorized member, in priority order, and a
/// member it refuses is left out exactly as the format's unscanned resolver
/// leaves it out.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_scanned_package_download_over<K, KFut, S, SFut>(
    state: &SharedState,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    repo: &proxy_helpers::RepoInfo,
    route: ScannedRoute<'_>,
    suppress_upstream: bool,
    ctx: &DownloadContext,
    keep: K,
    scanned: S,
) -> Result<Option<Result<Response, Response>>, Response>
where
    K: Fn(&Repository) -> KFut,
    KFut: std::future::Future<Output = bool>,
    S: Fn(ScannedRemote, MemberScanPolicy, Option<String>) -> SFut,
    SFut: std::future::Future<Output = Result<Response, Response>>,
{
    use crate::models::repository::RepositoryType;
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    if repo.repo_type == RepositoryType::Remote {
        let Some(upstream_url) = repo.upstream_url.clone() else {
            return Ok(None);
        };
        let Some(policy) = proxy_helpers::remote_scan_policy(&state.db, repo.id).await? else {
            return Ok(None);
        };
        let served = scanned((repo.id, repo.key.clone(), upstream_url), policy, None).await;
        return Ok(Some(served));
    }
    if repo.repo_type != RepositoryType::Virtual || suppress_upstream {
        return Ok(None);
    }
    let authorized = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;
    let mut members = Vec::with_capacity(authorized.len());
    for member in authorized {
        if keep(&member).await {
            members.push(member);
        }
    }
    let lookup = route.lookup;
    let local_fetch = |member_id: uuid::Uuid, location: StorageLocation| async move {
        match lookup {
            LocalLookup::PathSuffix(suffix) => {
                proxy_helpers::local_fetch_by_path_suffix(
                    &state.db, state, member_id, &location, suffix,
                )
                .await
            }
            LocalLookup::ExactPath(path) => {
                proxy_helpers::local_fetch_by_path(&state.db, state, member_id, &location, path)
                    .await
            }
            LocalLookup::NameVersion { name, version } => {
                proxy_helpers::local_fetch_by_name_version(
                    &state.db, state, member_id, &location, name, version,
                )
                .await
            }
        }
    };
    let no_fetch_urls = std::collections::HashMap::new();
    let runs = UnscannedArchiveRuns {
        proxy,
        path: route.upstream_path,
        member_fetch_urls: &no_fetch_urls,
        verified: None,
        local_fetch,
        default_content_type: route.default_content_type,
        disposition: route.virtual_disposition,
        ctx,
        report_refusals: false,
    };
    let scanned = &scanned;
    let disposition = route.virtual_disposition;
    let member_scanned = |member: Repository, policy| async move {
        let upstream_url = member.upstream_url.clone().unwrap_or_default();
        scanned(
            (member.id, member.key.clone(), upstream_url),
            policy,
            disposition.map(str::to_string),
        )
        .await
    };
    Ok(walk_scanned_archive_members(state, repo.id, members, runs, member_scanned).await)
}

/// The names in a zip's central directory, nothing opened or inflated, or
/// `None` when the bytes are not a readable zip (or exceed
/// [`ARCHIVE_IDENTITY_MAX_ENTRIES`]).
pub(crate) fn zip_entry_names(bytes: &Bytes) -> Option<Vec<String>> {
    let archive = zip::ZipArchive::new(std::io::Cursor::new(&bytes[..])).ok()?;
    if archive.len() as u64 > ARCHIVE_IDENTITY_MAX_ENTRIES {
        return None;
    }
    (0..archive.len())
        .map(|i| {
            archive
                .name_for_index(i)
                .and_then(|name| name.ok().map(|n| n.to_string()))
        })
        .collect()
}

/// The one zip entry named exactly `entry`, read under
/// [`ARCHIVE_IDENTITY_MAX_ENTRY_BYTES`]: `Ok(None)` when absent, `Err` when
/// the bytes are not a readable zip or the entry is oversized.
pub(crate) fn read_zip_entry(bytes: &Bytes, entry: &str) -> Result<Option<Vec<u8>>, String> {
    crate::util::bounded_archive::read_metadata_from_zip_limited(
        std::io::Cursor::new(&bytes[..]),
        |name| name == entry,
        ARCHIVE_IDENTITY_MAX_ENTRIES,
        ARCHIVE_IDENTITY_MAX_ENTRY_BYTES,
    )
    .map_err(|e| e.to_string())
}

/// The first entry of a gzipped tar whose path `matches`, read under the
/// identity caps: `Ok(None)` when none matches (every header was walked, so
/// the bytes are a readable gzipped tar), `Err` when they are not one or a cap
/// is breached.
pub(crate) fn read_tar_gz_entry(
    bytes: &Bytes,
    matches: impl Fn(&std::path::Path) -> bool,
) -> Result<Option<Vec<u8>>, String> {
    crate::util::bounded_archive::read_metadata_from_tar_gz_limited(
        &bytes[..],
        matches,
        crate::services::scanner_service::PROXY_SCAN_MAX_BYTES as u64 * 8,
        ARCHIVE_IDENTITY_MAX_ENTRIES,
        ARCHIVE_IDENTITY_MAX_ENTRY_BYTES,
    )
    .map_err(|e| e.to_string())
}

/// An OS package's identity against its request (#4111, #4112, #4113):
/// `Pinned` when the package's own metadata names the requested package
/// and a release is known, `Unestablished` otherwise (via `Disagrees` /
/// `Unreadable`).
pub(crate) fn os_package_identity(
    ecosystem: crate::services::scanner_service::ComponentEcosystem,
    name: &str,
    version: &str,
    arch: &str,
    source: Option<String>,
    release: Option<crate::services::scanner_service::OsRelease>,
) -> ArchiveIdentity {
    let Some(release) = release else {
        return ArchiveIdentity::Unreadable(format!(
            "no distribution release the scanner grades could be determined for {name} {version}"
        ));
    };
    let context = crate::services::scanner_service::OsPackageContext {
        release,
        arch: arch.to_string(),
        source,
    };
    match ExpectedComponent::os_package(ecosystem, name, version, context) {
        Some(pin) => ArchiveIdentity::Pinned(pin),
        None => ArchiveIdentity::Unreadable(format!("{name} {version} cannot be pinned")),
    }
}

/// Shared DB-backed scenarios for the archive formats' scan-on-proxy suites
/// (#4097). Holds no tests itself; each format's suite drives these with its
/// own route and fixture, so the per-format suites stay a few lines each.
///
/// The state carries NO scanner service, so a first-pull scan is
/// inconclusive (fail-closed 423, fail-open served `pending`); clean and
/// vulnerable outcomes come from verdicts seeded for the content digest, the
/// same way the Cargo, npm and PyPI suites drive the gate.
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
pub(crate) mod test_support {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;
    use axum::http::{HeaderMap, StatusCode};
    use axum::Router;
    use bytes::Bytes;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// One format's fixture, built once the mock upstream's address is known
    /// (a Composer dist URL names it).
    pub(crate) struct ArchiveCase {
        /// `repository_format` of both Remotes and the Virtual.
        pub format: &'static str,
        /// The handler's router, mounted at the root as its own tests do.
        pub router: fn() -> Router<SharedState>,
        /// The client URI of the package file for a repository key.
        pub uri: Box<dyn Fn(&str) -> String + Send + Sync>,
        /// Upstream path the package bytes are fetched from.
        pub package_path: String,
        /// Other upstream documents the route reads first (metadata).
        pub extra: Vec<(String, Vec<u8>)>,
        /// The package bytes.
        pub body: Vec<u8>,
        /// The proxy-cache path the pull is recorded under.
        pub recorded_path: String,
        /// The `file` a 403 / 423 body names.
        pub file: String,
        /// The pin the gate grades this file as (#4952, #3396): a seeded
        /// verdict records it, as a verdict the gate graded would. `None` for
        /// a format the gate grades on contents, with no pin.
        pub pin: Option<crate::services::scanner_service::ExpectedComponent>,
    }

    pub(crate) type CaseFn = fn(&str) -> ArchiveCase;

    /// An [`ArchiveKind`](super::ArchiveKind)'s own identity for `bytes`
    /// served as `filename`, and the one the gate acts on
    /// ([`proxy_helpers::gate_identity`](crate::api::handlers::proxy_helpers::gate_identity)).
    pub(crate) fn archive_identities<K: super::ArchiveKind>(
        kind: K,
        format: crate::models::repository::RepositoryFormat,
        filename: &str,
        bytes: &[u8],
    ) -> (
        crate::api::handlers::proxy_helpers::ProxyScanIdentity,
        crate::api::handlers::proxy_helpers::ProxyScanIdentity,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let proxy =
            tdh::build_proxy_service_with_fs(tdh::lazy_pool(), dir.path().to_str().unwrap());
        let file = super::ScannedArchive {
            proxy: &proxy,
            kind,
            disposition: None,
        };
        crate::api::handlers::proxy_helpers::identities_for_test(&file, format, filename, bytes)
    }

    /// A Remote repository and a Virtual over a second Remote member, both
    /// proxying one mock upstream (non-loopback, so a dist URL the upstream
    /// names passes the SSRF guard), each with scan-on-proxy at `action`.
    pub(crate) struct Rig {
        pub fx: tdh::Fixture,
        pub state: SharedState,
        _cache_dir: tempfile::TempDir,
        pub server: MockServer,
        _ssrf: tdh::SsrfTestAllowlistGuard,
        pub member_id: uuid::Uuid,
        pub virtual_id: uuid::Uuid,
        pub virtual_key: String,
        pub case: ArchiveCase,
    }

    impl Rig {
        pub(crate) async fn new(case: CaseFn, action: Option<&str>) -> Option<Self> {
            let (server, ssrf) = tdh::non_loopback_mock_server().await;
            let case = case(&server.uri());
            let fx = tdh::Fixture::setup("remote", case.format).await?;
            let (state, cache_dir) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
            let (member_id, _member_key, virtual_id, virtual_key) =
                tdh::create_remote_and_virtual(&fx.pool, case.format, &server.uri()).await;
            tdh::publish_repo(&fx.pool, virtual_id).await;
            if let Some(action) = action {
                tdh::enable_proxy_scan(&fx.pool, fx.repo_id, action).await;
                tdh::enable_proxy_scan(&fx.pool, member_id, action).await;
            }
            for (doc_path, doc) in &case.extra {
                Mock::given(method("GET"))
                    .and(path(doc_path.clone()))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(doc.clone()))
                    .mount(&server)
                    .await;
            }
            Mock::given(method("GET"))
                .and(path(case.package_path.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(case.body.clone()))
                .mount(&server)
                .await;
            Some(Self {
                fx,
                state,
                _cache_dir: cache_dir,
                server,
                _ssrf: ssrf,
                member_id,
                virtual_id,
                virtual_key,
                case,
            })
        }

        pub(crate) async fn get(&self, repo_key: &str) -> (StatusCode, Bytes, HeaderMap) {
            tdh::send_with_headers(
                tdh::router_anon((self.case.router)(), self.state.clone()),
                tdh::get((self.case.uri)(repo_key)),
            )
            .await
        }

        pub(crate) async fn pull_remote(&self) -> (StatusCode, Bytes, HeaderMap) {
            self.get(&self.fx.repo_key.clone()).await
        }

        pub(crate) async fn pull_virtual(&self) -> (StatusCode, Bytes, HeaderMap) {
            self.get(&self.virtual_key.clone()).await
        }

        pub(crate) fn digest(&self) -> String {
            crate::services::storage_service::StorageService::calculate_hash(&self.case.body)
        }

        /// Seed `verdict` for the package's digest (`clean` / `vulnerable`).
        pub(crate) async fn seed(&self, verdict: &str) {
            let vulnerable = verdict == "vulnerable";
            let pin = self
                .case
                .pin
                .as_ref()
                .map(crate::services::scanner_service::ExpectedComponent::pin_identity);
            crate::services::proxy_scan_service::ProxyScanService::new(self.fx.pool.clone())
                .record_verdict_with_catalog(
                    &self.digest(),
                    "grype",
                    verdict,
                    i32::from(vulnerable),
                    i32::from(vulnerable),
                    0,
                    0,
                    0,
                    vulnerable.then_some("critical"),
                    Some("grype-4097-test"),
                    Some(self.fx.repo_id),
                    None,
                    pin.as_deref(),
                )
                .await
                .expect("seed verdict");
        }

        /// Proxy downloads recorded for the package on `repo_id` (#3446).
        pub(crate) async fn recorded(&self, repo_id: uuid::Uuid) -> i64 {
            let path = self.case.recorded_path.clone();
            crate::services::proxy_catalog::download_counts_by_paths(
                &self.fx.pool,
                repo_id,
                std::slice::from_ref(&path),
            )
            .await
            .unwrap()
            .get(&path)
            .copied()
            .unwrap_or(0)
        }

        /// Upstream GETs of the package file so far.
        pub(crate) async fn package_fetches(&self) -> usize {
            self.server
                .received_requests()
                .await
                .unwrap_or_default()
                .iter()
                .filter(|r| r.url.path() == self.case.package_path)
                .count()
        }

        pub(crate) async fn teardown(self) {
            let pool = self.fx.pool.clone();
            for id in [self.virtual_id, self.member_id] {
                for sql in [
                    "DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1 OR member_repo_id = $1",
                    "DELETE FROM scan_configs WHERE repository_id = $1",
                    "DELETE FROM repositories WHERE id = $1",
                ] {
                    let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                        .bind(id)
                        .execute(&pool)
                        .await;
                }
            }
            let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
                .bind(self.fx.repo_id)
                .execute(&pool)
                .await;
            self.fx.teardown().await;
        }
    }

    pub(crate) fn scan_header(headers: &HeaderMap) -> Option<String> {
        headers
            .get("X-AK-Scan")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    fn json(body: &Bytes) -> serde_json::Value {
        serde_json::from_slice(body).unwrap_or_default()
    }

    /// A clean verdict serves the upstream bytes with `X-AK-Scan: clean`;
    /// the second pull reuses the verdict and the proxy cache (one upstream
    /// fetch) and each pull is counted once.
    pub(crate) async fn clean_is_served_and_the_verdict_reused(case: CaseFn) {
        // fail_open: a cached CLEAN verdict serves without a live scanner
        // (the #2976 unknown-live-version re-scan is fail_closed-only).
        let Some(rig) = Rig::new(case, Some("fail_open")).await else {
            return;
        };
        rig.seed("clean").await;
        for pull in 1..=2 {
            let (status, served, headers) = rig.pull_remote().await;
            assert_eq!(status, StatusCode::OK, "pull {pull}");
            assert_eq!(
                scan_header(&headers).as_deref(),
                Some("clean"),
                "pull {pull}"
            );
            assert_eq!(&served[..], &rig.case.body[..], "pull {pull}");
            assert_eq!(rig.recorded(rig.fx.repo_id).await, pull, "pull {pull}");
        }
        assert_eq!(
            rig.package_fetches().await,
            1,
            "the second pull is a cache hit"
        );
        rig.teardown().await;
    }

    /// A vulnerable verdict refuses the pull: 403 `scan_blocked` naming the
    /// file, nothing recorded.
    pub(crate) async fn vulnerable_is_blocked(case: CaseFn) {
        let Some(rig) = Rig::new(case, Some("fail_open")).await else {
            return;
        };
        rig.seed("vulnerable").await;
        let (status, body, _) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json(&body)["error"], "scan_blocked");
        assert_eq!(json(&body)["file"], rig.case.file.as_str());
        assert_eq!(rig.recorded(rig.fx.repo_id).await, 0);
        rig.teardown().await;
    }

    /// Fail-closed with no verdict and no scanner: 423, never the bytes.
    pub(crate) async fn fail_closed_without_a_verdict_is_locked(case: CaseFn) {
        let Some(rig) = Rig::new(case, Some("fail_closed")).await else {
            return;
        };
        let (status, body, _) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::LOCKED);
        assert_eq!(json(&body)["error"], "scan_pending");
        assert_eq!(rig.recorded(rig.fx.repo_id).await, 0);
        rig.teardown().await;
    }

    /// Fail-open with no verdict: served loudly pending, not kept by shared
    /// caches, counted once.
    pub(crate) async fn fail_open_first_pull_is_served_pending(case: CaseFn) {
        let Some(rig) = Rig::new(case, Some("fail_open")).await else {
            return;
        };
        let (status, served, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(scan_header(&headers).as_deref(), Some("pending"));
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(&served[..], &rig.case.body[..]);
        assert_eq!(rig.recorded(rig.fx.repo_id).await, 1);
        rig.teardown().await;
    }

    /// Record-only: a vulnerable verdict is recorded, not enforced.
    pub(crate) async fn record_only_serves_a_vulnerable_verdict(case: CaseFn) {
        let Some(rig) = Rig::new(case, Some("record_only")).await else {
            return;
        };
        rig.seed("vulnerable").await;
        let (status, served, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(scan_header(&headers).as_deref(), Some("recorded"));
        assert_eq!(&served[..], &rig.case.body[..]);
        rig.teardown().await;
    }

    /// The control: scan-on-proxy off streams the bytes through the
    /// untouched path, no verdict consulted.
    pub(crate) async fn without_scan_on_proxy_streams_unscanned(case: CaseFn) {
        let Some(rig) = Rig::new(case, None).await else {
            return;
        };
        rig.seed("vulnerable").await;
        let (status, served, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(scan_header(&headers), None);
        assert_eq!(&served[..], &rig.case.body[..]);
        let (status, _, headers) = rig.pull_virtual().await;
        assert_eq!(status, StatusCode::OK, "virtual over an unscanned member");
        assert_eq!(scan_header(&headers), None);
        rig.teardown().await;
    }

    /// The `artifacts` row [`stored_row_is_gated`] seeds in the Remote: the
    /// coordinate the format route looks the row up by.
    pub(crate) struct StoredRowSeed {
        pub path: String,
        pub name: String,
        pub version: String,
    }

    /// #5076: an `artifacts` row the scanning Remote holds itself (from
    /// replication, or a publish into the remote) is served through the scan
    /// gate exactly as the same file proxied would be: a vulnerable verdict
    /// for its bytes is 403, fail-closed with no verdict is 423, fail-open
    /// serves it `pending`, and with scan-on-proxy off it streams as before.
    /// Every answer comes from the row: the upstream is never asked.
    pub(crate) async fn stored_row_is_gated(case: CaseFn, seed: StoredRowSeed) {
        let Some(rig) = Rig::new(case, Some("fail_open")).await else {
            return;
        };
        let pool = rig.fx.pool.clone();
        let repo = crate::api::handlers::proxy_helpers::resolve_repo_by_key(
            &pool,
            &rig.fx.repo_key,
            &[rig.case.format],
            "a",
        )
        .await
        .unwrap_or_else(|_| panic!("resolve the {} remote", rig.case.format));
        tdh::seed_artifact_with_checksum(
            &rig.state,
            &pool,
            &repo,
            &format!("rows-5076/{}", uuid::Uuid::new_v4()),
            &seed.path,
            &seed.name,
            &seed.version,
            "application/octet-stream",
            Bytes::from(rig.case.body.clone()),
            rig.fx.user_id,
            &rig.digest(),
        )
        .await;
        // The rig pulls anonymously, and some routes check that themselves.
        tdh::publish_repo(&pool, rig.fx.repo_id).await;
        let set_action = |action: &'static str| {
            let pool = pool.clone();
            let repo_id = rig.fx.repo_id;
            async move {
                sqlx::query(
                    "UPDATE scan_configs SET proxy_scan_action = $2 WHERE repository_id = $1",
                )
                .bind(repo_id)
                .bind(action)
                .execute(&pool)
                .await
                .expect("set proxy_scan_action");
            }
        };

        rig.seed("vulnerable").await;
        let (blocked, blocked_body, _) = rig.pull_remote().await;

        tdh::drop_proxy_verdicts(&pool, &[rig.digest()]).await;
        set_action("fail_closed").await;
        let (locked, locked_body, _) = rig.pull_remote().await;

        set_action("fail_open").await;
        let (pending, pending_body, pending_headers) = rig.pull_remote().await;

        rig.seed("vulnerable").await;
        sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
            .bind(rig.fx.repo_id)
            .execute(&pool)
            .await
            .expect("turn scan-on-proxy off");
        let (off, off_body, off_headers) = rig.pull_remote().await;

        let fetches = rig.package_fetches().await;
        tdh::drop_proxy_verdicts(&pool, &[rig.digest()]).await;
        let _ = sqlx::query(
            "DELETE FROM audit_log WHERE action = 'PROXY_SCAN_BLOCKED' AND resource_id = $1",
        )
        .bind(rig.fx.repo_id)
        .execute(&pool)
        .await;
        let body = rig.case.body.clone();
        let file = rig.case.file.clone();
        rig.teardown().await;

        assert_eq!(
            blocked,
            StatusCode::FORBIDDEN,
            "a vulnerable stored row is refused: {}",
            String::from_utf8_lossy(&blocked_body)
        );
        assert_eq!(json(&blocked_body)["error"], "scan_blocked");
        assert_eq!(json(&blocked_body)["file"], file.as_str());
        assert_eq!(
            locked,
            StatusCode::LOCKED,
            "fail-closed with no verdict withholds the row: {}",
            String::from_utf8_lossy(&locked_body)
        );
        assert_eq!(json(&locked_body)["error"], "scan_pending");
        assert_eq!(pending, StatusCode::OK);
        assert_eq!(scan_header(&pending_headers).as_deref(), Some("pending"));
        assert_eq!(
            pending_headers
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "a file served before its verdict is not cached"
        );
        assert_eq!(&pending_body[..], &body[..]);
        assert_eq!(off, StatusCode::OK, "scan-on-proxy off: served as before");
        assert_eq!(scan_header(&off_headers), None);
        assert_eq!(&off_body[..], &body[..]);
        assert_eq!(fetches, 0, "every answer came from the stored row");
    }

    /// Through a Virtual whose Remote member scans: the member's verdict
    /// decides (vulnerable 403, then clean 200 once the verdict says so), and
    /// the pull counts to the member.
    pub(crate) async fn virtual_member_is_gated(case: CaseFn) {
        let Some(rig) = Rig::new(case, Some("fail_open")).await else {
            return;
        };
        rig.seed("vulnerable").await;
        let (status, body, _) = rig.pull_virtual().await;
        assert_eq!(status, StatusCode::FORBIDDEN, "vulnerable via the virtual");
        assert_eq!(json(&body)["error"], "scan_blocked");
        sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = $1")
            .bind(rig.digest())
            .execute(&rig.fx.pool)
            .await
            .unwrap();
        rig.seed("clean").await;
        let (status, served, headers) = rig.pull_virtual().await;
        assert_eq!(status, StatusCode::OK, "clean via the virtual");
        assert_eq!(scan_header(&headers).as_deref(), Some("clean"));
        assert_eq!(&served[..], &rig.case.body[..]);
        assert_eq!(
            rig.recorded(rig.member_id).await,
            1,
            "counted to the member"
        );
        rig.teardown().await;
    }

    /// The scenarios above as one `#[tokio::test]` each, for one format's
    /// [`CaseFn`]: `archive_scan_suite!(my_case);` inside the format's test
    /// module.
    macro_rules! archive_scan_suite {
        ($case:path) => {
            #[tokio::test]
            async fn clean_is_served_and_the_verdict_reused() {
                $crate::api::handlers::proxy_scan_archive::test_support::clean_is_served_and_the_verdict_reused($case).await;
            }
            #[tokio::test]
            async fn vulnerable_is_blocked() {
                $crate::api::handlers::proxy_scan_archive::test_support::vulnerable_is_blocked($case).await;
            }
            #[tokio::test]
            async fn fail_closed_without_a_verdict_is_locked() {
                $crate::api::handlers::proxy_scan_archive::test_support::fail_closed_without_a_verdict_is_locked($case).await;
            }
            #[tokio::test]
            async fn fail_open_first_pull_is_served_pending() {
                $crate::api::handlers::proxy_scan_archive::test_support::fail_open_first_pull_is_served_pending($case).await;
            }
            #[tokio::test]
            async fn record_only_serves_a_vulnerable_verdict() {
                $crate::api::handlers::proxy_scan_archive::test_support::record_only_serves_a_vulnerable_verdict($case).await;
            }
            #[tokio::test]
            async fn without_scan_on_proxy_streams_unscanned() {
                $crate::api::handlers::proxy_scan_archive::test_support::without_scan_on_proxy_streams_unscanned($case).await;
            }
            #[tokio::test]
            async fn virtual_member_is_gated() {
                $crate::api::handlers::proxy_scan_archive::test_support::virtual_member_is_gated($case).await;
            }
        };
    }
    pub(crate) use archive_scan_suite;

    /// A minimal `.rpm` (lead, empty signature header, main header) naming
    /// `name-[epoch:]version-release.arch`, for the RPM identity tests.
    /// `extra` appends more `(tag, string)` entries, e.g. a second NAME.
    pub(crate) fn minimal_rpm(
        name: &str,
        epoch: Option<u32>,
        version: &str,
        release: &str,
        arch: &str,
        extra: &[(u32, &str)],
    ) -> Vec<u8> {
        let mut lead = vec![0u8; 96];
        lead[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        lead[4] = 3;
        lead[10..10 + name.len().min(65)].copy_from_slice(&name.as_bytes()[..name.len().min(65)]);
        lead[78..80].copy_from_slice(&5u16.to_be_bytes());
        let header = |entries: &[(u32, u32, Vec<u8>)]| {
            let mut index = Vec::new();
            let mut store = Vec::new();
            for (tag, ty, data) in entries {
                if *ty == 4 {
                    while !store.len().is_multiple_of(4) {
                        store.push(0);
                    }
                }
                index.extend_from_slice(&tag.to_be_bytes());
                index.extend_from_slice(&ty.to_be_bytes());
                index.extend_from_slice(&(store.len() as u32).to_be_bytes());
                index.extend_from_slice(&1u32.to_be_bytes());
                store.extend_from_slice(data);
            }
            let mut out = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            out.extend_from_slice(&(store.len() as u32).to_be_bytes());
            out.extend_from_slice(&index);
            out.extend_from_slice(&store);
            out
        };
        let s = |v: &str| {
            let mut b = v.as_bytes().to_vec();
            b.push(0);
            b
        };
        let mut entries = vec![
            (1000, 6, s(name)),
            (1001, 6, s(version)),
            (1002, 6, s(release)),
            (1022, 6, s(arch)),
        ];
        if let Some(epoch) = epoch {
            entries.push((1003, 4, epoch.to_be_bytes().to_vec()));
        }
        for (tag, value) in extra {
            entries.push((*tag, 6, s(value)));
        }
        let mut rpm = lead;
        let signature = header(&[]);
        rpm.extend_from_slice(&signature);
        while !rpm.len().is_multiple_of(8) {
            rpm.push(0);
        }
        rpm.extend_from_slice(&header(&entries));
        rpm.extend_from_slice(b"(payload)");
        rpm
    }

    /// A minimal `.deb` with `control` as its control file, built from the
    /// given `(ar member name, bytes)` list after `debian-binary`.
    pub(crate) fn deb_with_members(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut deb = b"!<arch>\n".to_vec();
        crate::api::handlers::debian::append_ar_member(&mut deb, "debian-binary", b"2.0\n");
        for (name, body) in members {
            crate::api::handlers::debian::append_ar_member(&mut deb, name, body);
        }
        deb
    }

    /// A gzipped control tarball holding `entries` (`(path, body)`).
    pub(crate) fn control_tar_gz_entries(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body.as_bytes())
                .unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        gz.finish().unwrap()
    }

    /// One gzip member holding a tar segment of `entries`. `cut` drops the
    /// end-of-archive blocks, as `abuild-tar --cut` does for the signature
    /// and control segments, so the members read as one tar the way
    /// apk-tools reads them.
    fn gz_tar_segment(entries: &[(&str, &[u8])], cut: bool) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, *body).unwrap();
        }
        let mut tar = builder.into_inner().unwrap();
        if cut {
            tar.truncate(tar.len() - 1024);
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        gz.finish().unwrap()
    }

    /// A minimal `.apk`: a signature segment, a control segment holding each
    /// of `pkginfos` as a `.PKGINFO` entry, and a data segment.
    pub(crate) fn apk_with_pkginfos(pkginfos: &[&str]) -> Vec<u8> {
        let mut apk = gz_tar_segment(&[(".SIGN.RSA.dtf.rsa.pub", b"sig")], true);
        let control: Vec<(&str, &[u8])> = pkginfos
            .iter()
            .map(|p| (".PKGINFO", p.as_bytes()))
            .collect();
        apk.extend(gz_tar_segment(&control, true));
        apk.extend(gz_tar_segment(&[("usr/bin/dtf", b"#!/bin/sh\n")], false));
        apk
    }

    /// A `.deb` whose control file is `control` (one `./control` entry).
    pub(crate) fn deb_with_control(control: &str) -> Vec<u8> {
        deb_with_members(&[
            (
                "control.tar.gz",
                control_tar_gz_entries(&[("./control", control)]),
            ),
            ("data.tar.gz", control_tar_gz_entries(&[])),
        ])
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn zip_with(entries: &[(&str, &[u8])]) -> Bytes {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            for (name, data) in entries {
                zip.start_file(*name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                std::io::Write::write_all(&mut zip, data).unwrap();
            }
            zip.finish().unwrap();
        }
        Bytes::from(buf.into_inner())
    }

    #[test]
    fn zip_readers_list_names_and_read_one_entry() {
        let z = zip_with(&[("a/go.mod", b"module a\n"), ("a/x.go", b"package a\n")]);
        assert_eq!(
            zip_entry_names(&z).unwrap(),
            vec!["a/go.mod".to_string(), "a/x.go".to_string()]
        );
        assert_eq!(
            read_zip_entry(&z, "a/go.mod").unwrap().as_deref(),
            Some(&b"module a\n"[..])
        );
        assert_eq!(read_zip_entry(&z, "go.mod").unwrap(), None);
        assert!(zip_entry_names(&Bytes::from_static(b"not a zip")).is_none());
        assert!(read_zip_entry(&Bytes::from_static(b"not a zip"), "go.mod").is_err());
    }

    /// Only an archive that establishes the requested coordinate is
    /// scanned: a pinned one is graded as that component, a content-graded
    /// one on its contents, and anything else is `Unestablished` (never
    /// scanned, no verdict row).
    #[test]
    fn archive_identity_maps_onto_the_gate() {
        use crate::services::scanner_service::ComponentEcosystem;
        let req = ScannedProxyRequest {
            repo_id: uuid::Uuid::nil(),
            repo_key: "remote",
            fetch_base: "http://upstream.invalid",
            format: crate::models::repository::RepositoryFormat::Go,
            source_path: "m/@v/v1.zip",
            cache_path: "m/@v/v1.zip",
            filename: "v1.zip",
            action: crate::services::proxy_scan_service::ProxyScanAction::FailClosed,
            severity_gate: crate::services::proxy_scan_service::ProxySeverityGate::BlockOnAny,
            ctx: None,
        };
        let pin = ExpectedComponent::new(ComponentEcosystem::RubyGems, "rack", "2.0.7");
        let gate = |id: ArchiveIdentity| id.into_gate_identity("t", &req, "d", "m@v1");
        assert!(matches!(
            gate(ArchiveIdentity::Pinned(pin.clone())),
            ProxyScanIdentity::Established(p) if p == pin
        ));
        assert!(matches!(
            gate(ArchiveIdentity::ContentGraded),
            ProxyScanIdentity::NotApplicable
        ));
        assert!(matches!(
            gate(ArchiveIdentity::Disagrees("x".into())),
            ProxyScanIdentity::Unestablished
        ));
        assert!(matches!(
            gate(ArchiveIdentity::Unreadable("x".into())),
            ProxyScanIdentity::Unestablished
        ));
    }

    #[test]
    fn scanned_archive_response_declares_what_the_bytes_are() {
        let body = |ct: Option<&str>, enc: Option<&str>| ScannedProxyBody {
            bytes: Bytes::from_static(b"zipbytes"),
            content_type: ct.map(str::to_string),
            content_encoding: enc.map(str::to_string),
            digest: "d".to_string(),
        };
        let resp = scanned_archive_response("application/zip", None, body(None, None), false);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/zip");
        assert_eq!(resp.headers()[CONTENT_LENGTH], "8");
        assert!(resp.headers().get("cache-control").is_none());
        assert!(resp.headers().get(CONTENT_DISPOSITION).is_none());

        let resp = scanned_archive_response(
            "application/zip",
            Some("x-1.0.zip"),
            body(Some("application/octet-stream"), Some("gzip")),
            true,
        );
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(resp.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert!(resp.headers()[CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("x-1.0.zip"));
    }

    // -----------------------------------------------------------------------
    // Operating-system package readers (#4111, #4112)
    // -----------------------------------------------------------------------

    use super::test_support::{
        control_tar_gz_entries, deb_with_control, deb_with_members, minimal_rpm,
    };

    const CONTROL: &str = "Package: libssl3\nSource: openssl (3.0.11-1~deb12u2)\n\
        Version: 3.0.11-1~deb12u2\nArchitecture: amd64\nDescription: x\n extended\n";

    #[test]
    fn a_deb_control_is_read_with_its_source() {
        let fields = read_deb_control(&deb_with_control(CONTROL)).unwrap();
        assert_eq!(fields.package, "libssl3");
        assert_eq!(fields.version, "3.0.11-1~deb12u2");
        assert_eq!(fields.architecture, "amd64");
        assert_eq!(
            fields
                .source
                .as_deref()
                .and_then(deb_source_name)
                .as_deref(),
            Some("openssl")
        );
        // `control.tar` may be uncompressed, and the entry may lack `./`.
        let plain = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(CONTROL.len() as u64);
            h.set_cksum();
            tar.append_data(&mut h, "control", CONTROL.as_bytes())
                .unwrap();
            tar.into_inner().unwrap()
        };
        let deb = deb_with_members(&[
            ("control.tar", plain),
            ("data.tar.gz", control_tar_gz_entries(&[])),
        ]);
        assert_eq!(read_deb_control(&deb).unwrap().package, "libssl3");
    }

    /// Input validation: a `.deb` that could be read as two different
    /// packages is not read as either.
    #[test]
    fn a_deb_with_duplicated_metadata_is_refused() {
        let other = CONTROL.replace("libssl3", "other");
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "two control entries",
                deb_with_members(&[
                    (
                        "control.tar.gz",
                        control_tar_gz_entries(&[("./control", CONTROL), ("control", &other)]),
                    ),
                    ("data.tar.gz", control_tar_gz_entries(&[])),
                ]),
            ),
            (
                "two control.tar members",
                deb_with_members(&[
                    (
                        "control.tar.gz",
                        control_tar_gz_entries(&[("./control", CONTROL)]),
                    ),
                    (
                        "control.tar.xz",
                        control_tar_gz_entries(&[("./control", &other)]),
                    ),
                    ("data.tar.gz", control_tar_gz_entries(&[])),
                ]),
            ),
            (
                "one member twice",
                deb_with_members(&[
                    (
                        "control.tar.gz",
                        control_tar_gz_entries(&[("./control", CONTROL)]),
                    ),
                    (
                        "control.tar.gz",
                        control_tar_gz_entries(&[("./control", &other)]),
                    ),
                    ("data.tar.gz", control_tar_gz_entries(&[])),
                ]),
            ),
            (
                "a field twice",
                deb_with_control(&format!("{CONTROL}Package: other\n")),
            ),
            (
                "two paragraphs",
                deb_with_control(&format!("{CONTROL}\nPackage: other\nVersion: 1\n")),
            ),
            (
                "no data.tar",
                deb_with_members(&[(
                    "control.tar.gz",
                    control_tar_gz_entries(&[("./control", CONTROL)]),
                )]),
            ),
            ("not an ar archive", b"PK\x03\x04".to_vec()),
        ];
        for (what, deb) in cases {
            assert!(read_deb_control(&deb).is_err(), "{what}");
        }
        // debian-binary must come first.
        let mut swapped = b"!<arch>\n".to_vec();
        crate::api::handlers::debian::append_ar_member(
            &mut swapped,
            "control.tar.gz",
            &control_tar_gz_entries(&[("./control", CONTROL)]),
        );
        crate::api::handlers::debian::append_ar_member(&mut swapped, "debian-binary", b"2.0\n");
        assert!(read_deb_control(&swapped).is_err());
    }

    #[test]
    fn the_release_an_apt_release_document_names() {
        let label = |text: &str| os_release_from_apt_release(text).map(|r| r.label());
        assert_eq!(
            label(
                "Origin: Debian\nLabel: Debian\nSuite: stable\nVersion: 12.7\nCodename: bookworm\n"
            ),
            Some("debian:12".to_string())
        );
        assert_eq!(
            label("Origin: Debian\nLabel: Debian-Security\nSuite: stable-security\nCodename: bookworm-security\n"),
            Some("debian:12".to_string())
        );
        assert_eq!(
            label("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nSuite: jammy-updates\nVersion: 22.04\nCodename: jammy\n"),
            Some("ubuntu:22.04".to_string())
        );
        assert_eq!(
            label("Origin: Ubuntu\nCodename: noble-security\n"),
            Some("ubuntu:24.04".to_string())
        );
        // #5170: the fields of the archives' own `Release` documents.
        for (text, want) in [
            (
                "Origin: Debian\nLabel: Debian\nSuite: oldstable-updates\nVersion: 12-updates\nCodename: bookworm-updates\n",
                "debian:12",
            ),
            (
                "Origin: Debian\nLabel: Debian-Security\nSuite: oldstable-security\nVersion: 12\nCodename: bookworm-security\n",
                "debian:12",
            ),
            (
                "Origin: Debian Backports\nLabel: Debian Backports\nSuite: oldstable-backports\nCodename: bookworm-backports\n",
                "debian:12",
            ),
            (
                "Origin: Debian\nLabel: Debian\nSuite: testing\nCodename: forky\n",
                "debian:14",
            ),
            (
                "Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble-backports\nVersion: 24.04\nCodename: noble\n",
                "ubuntu:24.04",
            ),
        ] {
            assert_eq!(label(text).as_deref(), Some(want), "{text:?}");
        }
        for text in [
            "Origin: Kali\nSuite: kali-rolling\nCodename: kali-rolling\n",
            "Origin: Raspbian\nSuite: oldstable\nCodename: bookworm\n",
            "Origin: apt.postgresql.org\nSuite: bookworm-pgdg\nCodename: bookworm-pgdg\n",
            "Origin: Docker\nSuite: bookworm\n",
            "Origin: Debian\nSuite: unstable\nCodename: sid\n",
            "Origin: Proxmox\nVersion: 8\nCodename: bookworm\n",
            "Codename: bookworm\n",
            "",
        ] {
            assert_eq!(label(text), None, "{text:?}");
        }
    }

    #[test]
    fn the_release_a_debian_version_names() {
        let label = |v: &str| debian_release_from_version(v).map(|r| r.label());
        assert_eq!(label("3.0.11-1~deb12u2"), Some("debian:12".to_string()));
        assert_eq!(label("1:9.2p1-2+deb12u3"), Some("debian:12".to_string()));
        assert_eq!(label("5.10.0-1~bpo11+1"), Some("debian:11".to_string()));
        assert_eq!(label("3.0.2-0ubuntu1.10"), None);
        assert_eq!(label("2.10-3"), None);
        // #5170: the rightmost marker is the build's target.
        assert_eq!(
            label("2.56.2-1+deb13u1~bpo12+1"),
            Some("debian:12".to_string())
        );
        assert_eq!(
            label("25.01+dfsg-1~deb13u1~bpo12+1"),
            Some("debian:12".to_string())
        );
        assert_eq!(
            label("1.0-1+deb12u1~deb11u1"),
            Some("debian:11".to_string())
        );
        assert_eq!(
            label("1.0-1~deb11u1+deb12u1"),
            Some("debian:12".to_string())
        );
        // The old numbering of Debian 7.
        assert_eq!(label("1.0-1~bpo70+1"), Some("debian:7".to_string()));
        // Upstream version text, an Ubuntu backport, and no feed: no release.
        assert_eq!(label("0.960+bzr41+deb10-4"), None);
        assert_eq!(label("0.6.0+deb1-6"), None);
        assert_eq!(label("1.0-1~bpo12.04.1"), None);
        assert_eq!(label("13.0.1-1+deb131u"), None);
        assert_eq!(label("1.0-1+deb15u1"), None);
        assert_eq!(strip_version_epoch("1:2.3-4"), "2.3-4");
        assert_eq!(strip_version_epoch("2.3-4"), "2.3-4");
    }

    #[test]
    fn an_rpm_header_is_read_with_its_epoch() {
        let rpm = minimal_rpm("openssl-libs", Some(1), "3.0.7", "17.el9_2", "x86_64", &[]);
        let fields = read_rpm_identity(&rpm).unwrap();
        assert_eq!(fields.name, "openssl-libs");
        assert_eq!(fields.evr(), "1:3.0.7-17.el9_2");
        assert_eq!(fields.arch, "x86_64");
        let no_epoch = minimal_rpm("zlib", None, "1.2.11", "40.el9", "x86_64", &[]);
        assert_eq!(read_rpm_identity(&no_epoch).unwrap().evr(), "1.2.11-40.el9");
    }

    /// Input validation: an RPM header listing an identity tag twice could
    /// be read as two packages, so it is not read as either.
    #[test]
    fn an_rpm_with_a_duplicated_identity_tag_is_refused() {
        for tag in [1000, 1001, 1002, 1022, 1044] {
            let mut extra = vec![(tag, "other")];
            if tag == 1044 {
                extra.push((1044, "other.src.rpm"));
            }
            let rpm = minimal_rpm("zlib", None, "1.2.11", "40.el9", "x86_64", &extra);
            assert!(read_rpm_identity(&rpm).is_err(), "tag {tag}");
        }
        assert!(read_rpm_identity(b"not an rpm at all, but long enough to have a lead............................................................................").is_err());
    }

    #[test]
    fn the_release_an_rpm_dist_tag_names() {
        let label = |r: &str| rpm_release_from_dist_tag(r).map(|o| o.label());
        assert_eq!(label("17.el9_2"), Some("rhel:9".to_string()));
        assert_eq!(label("18.el9"), Some("rhel:9".to_string()));
        assert_eq!(
            label("1.module+el8.9.0+19866+c66e6db2"),
            Some("rhel:8".to_string())
        );
        assert_eq!(label("1.0.1.el9_2"), Some("rhel:9".to_string()));
        assert_eq!(label("1.fc40"), Some("fedora:40".to_string()));
        assert_eq!(label("1.amzn2023.0.2"), Some("amzn:2023".to_string()));
        assert_eq!(label("2.amzn2"), Some("amzn:2".to_string()));
        for release in ["1", "1.mga9", "1.elvish", "3.x86_64", ""] {
            assert_eq!(label(release), None, "{release:?}");
        }
    }

    fn deb_control(version: &str, extra: &str) -> Vec<u8> {
        super::test_support::deb_with_control(&format!(
            "Package: curl\nVersion: {version}\nArchitecture: amd64\n\
             Maintainer: Debian Curl Maintainers <team+curl@tracker.debian.org>\n{extra}\
             Description: x\n"
        ))
    }

    fn hosted_os_package_pin(format: &str, path: &str, bytes: &[u8]) -> Option<ExpectedComponent> {
        match hosted_os_package_identity(format, path, bytes, None) {
            HostedOsIdentity::Pinned { pin, .. } => Some(*pin),
            _ => None,
        }
    }

    fn hosted_label(format: &str, path: &str, bytes: &[u8]) -> Option<String> {
        hosted_os_package_pin(format, path, bytes)
            .map(|pin| pin.os.expect("an OS pin").release.label())
    }

    /// `(release, source)`, `"unknown"` or `"disagrees"`.
    fn with_setting(format: &str, path: &str, bytes: &[u8], setting: (&str, &str)) -> String {
        let setting =
            crate::services::scanner_service::OsRelease::new(setting.0, setting.1).unwrap();
        match hosted_os_package_identity(format, path, bytes, Some(&setting)) {
            HostedOsIdentity::Pinned { pin, source } => {
                format!("{} from {source}", pin.os.expect("OS pin").release.label())
            }
            HostedOsIdentity::Unknown => "unknown".to_string(),
            HostedOsIdentity::Unreadable => "unreadable".to_string(),
            HostedOsIdentity::Disagrees => "disagrees".to_string(),
        }
    }

    /// The repository's distribution covers a package naming none. A package
    /// naming the same one keeps its own source; one naming another is not
    /// graded as either.
    #[test]
    fn the_repository_setting_covers_what_a_package_does_not_name() {
        const SETTING: &str = "the repository's distribution setting";
        let d = |v: &str, extra: &str| deb_control(v, extra);
        let deb12 = ("debian", "12");
        assert_eq!(
            with_setting("debian", "p.deb", &d("2.10-3", ""), deb12),
            format!("debian:12 from {SETTING}")
        );
        assert_eq!(
            with_setting("debian", "p.deb", &d("1.0-1+deb12u1", ""), deb12),
            "debian:12 from the package's version marker"
        );
        assert_eq!(
            with_setting("debian", "p.deb", &d("1.0-1+deb11u1", ""), deb12),
            "disagrees"
        );
        assert_eq!(
            with_setting("debian", "p.deb", &d("1.0-1~bpo11+1", ""), deb12),
            "disagrees"
        );
        // A derivative's package is not adopted as Debian's.
        assert_eq!(
            with_setting("debian", "p.deb", &d("1.0-1ubuntu1", ""), deb12),
            "disagrees"
        );
        assert_eq!(
            with_setting("debian", "p.deb", &d("1.0-1", "Origin: Ubuntu\n"), deb12),
            "disagrees"
        );
        // Ubuntu carries versions it synced from Debian.
        let noble = ("ubuntu", "24.04");
        for version in ["1.0-1ubuntu1", "1.0-1", "1.0-1+deb12u1"] {
            assert_eq!(
                with_setting("debian", "p.deb", &d(version, ""), noble),
                format!("ubuntu:24.04 from {SETTING}"),
                "{version}"
            );
        }

        let rpm = |release: &str| {
            super::test_support::minimal_rpm("curl", None, "7.76.1", release, "x86_64", &[])
        };
        let el9 = ("rhel", "9");
        assert_eq!(
            with_setting("rpm", "p.rpm", &rpm("1.el9"), el9),
            "rhel:9 from the package's dist tag"
        );
        assert_eq!(
            with_setting("rpm", "p.rpm", &rpm("1.el8"), el9),
            "disagrees"
        );
        assert_eq!(
            with_setting("rpm", "p.rpm", &rpm("1"), el9),
            format!("rhel:9 from {SETTING}")
        );

        let apk = super::test_support::apk_with_pkginfos(&[
            "pkgname = curl\npkgver = 8.14.1-r4\narch = x86_64\n",
        ]);
        let a322 = ("alpine", "3.22");
        assert_eq!(
            with_setting("alpine", "v3.22/main/x86_64/c.apk", &apk, a322),
            "alpine:3.22 from the upload's branch"
        );
        assert_eq!(
            with_setting("alpine", "v3.21/main/x86_64/c.apk", &apk, a322),
            "disagrees"
        );
        // `edge` is where an upload naming no branch lands, so the setting covers
        // it, and a repository that really holds edge says so.
        assert_eq!(
            with_setting("alpine", "edge/main/x86_64/c.apk", &apk, a322),
            format!("alpine:3.22 from {SETTING}")
        );
        assert_eq!(
            with_setting("alpine", "edge/main/x86_64/c.apk", &apk, ("alpine", "edge")),
            format!("alpine:edge from {SETTING}")
        );

        // A setting does not make unreadable bytes gradeable.
        assert_eq!(
            with_setting("debian", "p.deb", b"not a package", deb12),
            "unreadable"
        );

        // A version naming another Ubuntu release disagrees; one naming none, or
        // the same one, does not. A Debian marker on Ubuntu is a synced package.
        for (version, expected) in [
            ("1.0-1ubuntu0.22.04.1", "disagrees".to_string()),
            ("1.0-1~22.04.1", "disagrees".to_string()),
            (
                "1.0-1ubuntu0.24.04.1",
                format!("ubuntu:24.04 from {SETTING}"),
            ),
            ("8.5.0-2ubuntu10.16", format!("ubuntu:24.04 from {SETTING}")),
            ("7.88.1-10+deb12u15", format!("ubuntu:24.04 from {SETTING}")),
        ] {
            assert_eq!(
                with_setting("debian", "p.deb", &d(version, ""), noble),
                expected,
                "{version}"
            );
        }
    }

    #[test]
    fn a_setting_fits_only_its_format() {
        use crate::services::scanner_service::OsRelease;
        let fits = |h: &str, id: &str, v: &str| {
            os_release_fits_handler(h, &OsRelease::new(id, v).unwrap())
        };
        assert!(fits("debian", "debian", "12"));
        assert!(fits("debian", "ubuntu", "24.04"));
        assert!(fits("rpm", "rhel", "9"));
        assert!(fits("rpm", "fedora", "39"));
        assert!(fits("rpm", "amzn", "2023"));
        assert!(fits("alpine", "alpine", "edge"));
        assert!(!fits("debian", "rhel", "9"));
        assert!(!fits("rpm", "debian", "12"));
        assert!(!fits("alpine", "debian", "12"));
        assert!(!fits("generic", "debian", "12"));
    }

    /// AlmaLinux writes the tag after `module_`; Rocky after `module+`.
    #[test]
    fn a_modular_dist_tag_names_its_release() {
        for (release, label) in [
            ("3.module_el8.10.0+3858+6ad51f9f", "rhel:8"),
            ("3.module+el8.4.0+10000+abcdef", "rhel:8"),
            ("14.el9_0.5", "rhel:9"),
            ("1.fc39", "fedora:39"),
        ] {
            assert_eq!(
                rpm_release_from_dist_tag(release)
                    .map(|r| r.label())
                    .as_deref(),
                Some(label),
                "{release}"
            );
        }
        for release in ["1", "1.module_foo", "1.foo_bar"] {
            assert_eq!(rpm_release_from_dist_tag(release), None, "{release}");
        }
    }

    /// The word alone is not Ubuntu: a Debian team's name or a maintainer's
    /// address still grades on the marker. Ubuntu's own teams do not.
    #[test]
    fn only_ubuntus_own_maintainers_name_a_derivative() {
        let with_maintainer = |m: &str| {
            super::test_support::deb_with_control(&format!(
                "Package: a\nVersion: 1.0-1+deb12u1\nArchitecture: amd64\nMaintainer: {m}\n"
            ))
        };
        for m in [
            "Debian+Ubuntu MATE Packaging Team <debian-mate@lists.debian.org>",
            "Some Developer <dev@ubuntu.com>",
            "Ubuntu Developers <ubuntu-packaging-guide@packages.debian.org>",
        ] {
            assert_eq!(
                hosted_label("debian", "p.deb", &with_maintainer(m)).as_deref(),
                Some("debian:12"),
                "{m}"
            );
        }
        for m in [
            "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>",
            "Ubuntu Core Developers <ubuntu-devel-discuss@lists.ubuntu.com>",
            "Kubuntu Developers <kubuntu-devel@lists.ubuntu.com>",
        ] {
            assert_eq!(
                hosted_label("debian", "p.deb", &with_maintainer(m)),
                None,
                "{m}"
            );
        }
    }

    /// A hosted `.deb` is pinned only on a release marker at the very end of
    /// its revision. Anything a derivative could have left is unknown, never
    /// graded as Debian.
    #[test]
    fn a_hosted_deb_grades_only_on_an_unambiguous_debian_marker() {
        for (version, label) in [
            ("7.88.1-10+deb12u15", "debian:12"),
            ("3.0.11-1~deb12u2", "debian:12"),
            ("1:2.0-1+deb11u1", "debian:11"),
            ("1.0-1+deb13", "debian:13"),
            ("1.0-1+deb12u1+b2", "debian:12"),
            ("1.0-1~bpo12+1", "debian:12"),
            ("2.0-1+deb13u1~bpo12+1", "debian:12"),
        ] {
            assert_eq!(
                hosted_label("debian", "pool/x.deb", &deb_control(version, "")).as_deref(),
                Some(label),
                "{version}"
            );
        }
        for version in [
            "7.88.1-10",
            "1.0",
            "1.0-1ubuntu1",
            "8.5.0-2ubuntu10.6",
            "1.0-1+deb12u1ubuntu1",
            "1.0-1+deb12u1build1",
            "1.0-1+deb12u1+rpi1",
            "1.0-1+deb12u1+rpt1",
            "1.0-1+deb12u1kali1",
            "1.0-1+kali1+deb12u1",
            "1.0-1~bpo24.04.1",
            "0.960+bzr41+deb10-4",
            "1.0-1+deb99u1",
        ] {
            assert_eq!(
                hosted_label("debian", "pool/x.deb", &deb_control(version, "")),
                None,
                "{version}"
            );
        }
    }

    /// A Debian-looking version in a package whose control file names another
    /// distribution is unknown too.
    #[test]
    fn a_hosted_deb_naming_a_derivative_is_unknown() {
        for extra in [
            "Original-Maintainer: Debian Curl Maintainers <team+curl@tracker.debian.org>\n",
            "Origin: Ubuntu\n",
            "Origin: Kali\n",
            "Bugs: https://bugs.launchpad.net/ubuntu/+filebug\n",
        ] {
            assert_eq!(
                hosted_label("debian", "pool/x.deb", &deb_control("1.0-1+deb12u1", extra)),
                None,
                "{extra}"
            );
        }
        let ubuntu_maintainer = super::test_support::deb_with_control(
            "Package: curl\nVersion: 1.0-1+deb12u1\nArchitecture: amd64\n\
             Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n",
        );
        assert_eq!(
            hosted_label("debian", "pool/x.deb", &ubuntu_maintainer),
            None
        );
        assert_eq!(
            hosted_label(
                "debian",
                "pool/x.deb",
                &deb_control("1.0-1+deb12u1", "Origin: Debian\n")
            )
            .as_deref(),
            Some("debian:12")
        );
    }

    /// The pin carries what the proxy path's pin carries, so both grade alike.
    #[test]
    fn a_hosted_deb_pin_matches_the_proxied_pin() {
        let bytes = super::test_support::deb_with_control(
            "Package: libssl3\nSource: openssl (3.0.11-1)\nVersion: 3.0.11-1~deb12u2\n\
             Architecture: amd64\nMaintainer: Debian OpenSSL Team <x@lists.debian.org>\n",
        );
        let pin = hosted_os_package_pin("debian", "pool/x.deb", &bytes).expect("pinned");
        assert_eq!(
            pin.pin_identity(),
            "debian|libssl3|3.0.11-1~deb12u2|debian:12"
        );
        assert_eq!(pin.os.as_ref().unwrap().source.as_deref(), Some("openssl"));
    }

    #[test]
    fn a_hosted_rpm_grades_on_its_dist_tag() {
        let rpm = |release: &str| {
            super::test_support::minimal_rpm("curl", None, "7.76.1", release, "x86_64", &[])
        };
        for (release, label) in [
            ("14.el9_0.5", "rhel:9"),
            ("1.el8", "rhel:8"),
            ("3.fc39", "fedora:39"),
            ("1.amzn2023", "amzn:2023"),
        ] {
            assert_eq!(
                hosted_label("rpm", "packages/x.rpm", &rpm(release)).as_deref(),
                Some(label),
                "{release}"
            );
        }
        for release in ["1", "1.suse", "1.el99"] {
            assert_eq!(
                hosted_label("rpm", "packages/x.rpm", &rpm(release)),
                None,
                "{release}"
            );
        }
        let with_epoch =
            super::test_support::minimal_rpm("curl", Some(1), "7.76.1", "14.el9", "x86_64", &[]);
        assert_eq!(
            hosted_os_package_pin("rpm", "packages/x.rpm", &with_epoch)
                .expect("pinned")
                .pin_identity(),
            "rpm|curl|1:7.76.1-14.el9|rhel:9"
        );
    }

    /// Only a branch naming a release counts: `edge` is the default an upload
    /// that names no branch lands on, and is not a statement about the package.
    #[test]
    fn a_hosted_apk_grades_on_a_named_branch_only() {
        let apk = super::test_support::apk_with_pkginfos(&[
            "pkgname = libcurl\npkgver = 8.14.1-r4\narch = x86_64\norigin = curl\n",
        ]);
        assert_eq!(
            hosted_label("alpine", "v3.22/main/x86_64/libcurl-8.14.1-r4.apk", &apk).as_deref(),
            Some("alpine:3.22")
        );
        for path in [
            "edge/main/x86_64/libcurl-8.14.1-r4.apk",
            "latest-stable/main/x86_64/libcurl-8.14.1-r4.apk",
            "v9.99/main/x86_64/libcurl-8.14.1-r4.apk",
            "libcurl-8.14.1-r4.apk",
        ] {
            assert_eq!(hosted_label("alpine", path, &apk), None, "{path}");
        }
    }

    /// Bytes that are not a readable package of the format, and any other
    /// format, establish nothing.
    #[test]
    fn hosted_os_pin_needs_a_readable_package_of_the_format() {
        for (format, path) in [
            ("debian", "pool/x.deb"),
            ("rpm", "packages/x.rpm"),
            ("alpine", "v3.22/main/x86_64/x.apk"),
        ] {
            assert!(hosted_os_package_pin(format, path, b"not a package").is_none());
        }
        let deb = deb_control("1.0-1+deb12u1", "");
        for format in ["npm", "generic", "pypi", "rpm", "alpine", "not-a-format"] {
            assert!(
                hosted_os_package_pin(format, "v3.22/x.deb", &deb).is_none(),
                "{format}"
            );
        }
    }

    /// A rescan grades on the release its stored verdict was graded on, which
    /// is the only source for a Debian package whose suite named it; with none
    /// stored, on what a hosted upload would use, plus a proxied `edge`.
    #[test]
    fn a_rescan_grades_on_the_stored_release_then_the_package() {
        let label = |handler: &str, path: &str, bytes: &[u8], stored: Option<&str>| {
            rescan_os_package_pin(handler, path, bytes, stored)
                .map(|pin| pin.os.expect("an OS pin").release.label())
        };
        let no_marker = deb_control("7.88.1-10", "");
        let marked = deb_control("7.88.1-10+deb12u15", "");
        let stored = Some("debian|curl|7.88.1-10|debian:12");
        assert_eq!(
            label("debian", "p.deb", &no_marker, stored).as_deref(),
            Some("debian:12")
        );
        assert_eq!(label("debian", "p.deb", &no_marker, None), None);
        assert_eq!(
            label("debian", "p.deb", &marked, None).as_deref(),
            Some("debian:12")
        );
        // Ubuntu's suite named its release, so a marker is not read over it.
        assert_eq!(
            label(
                "debian",
                "p.deb",
                &marked,
                Some("debian|curl|x|ubuntu:22.04")
            )
            .as_deref(),
            Some("ubuntu:22.04")
        );
        // Another ecosystem's pin, or one naming no release, says nothing.
        assert_eq!(
            label("debian", "p.deb", &no_marker, Some("npm|curl|1")),
            None
        );
        assert_eq!(
            label(
                "debian",
                "p.deb",
                &no_marker,
                Some("debian|curl|x|debian:99")
            ),
            None
        );

        let apk = super::test_support::apk_with_pkginfos(&[
            "pkgname = curl\npkgver = 8.14.1-r4\narch = x86_64\n",
        ]);
        assert_eq!(
            label("alpine", "v3.22/main/x86_64/c.apk", &apk, None).as_deref(),
            Some("alpine:3.22")
        );
        assert_eq!(
            label("alpine", "edge/main/x86_64/c.apk", &apk, None).as_deref(),
            Some("alpine:edge")
        );
        assert_eq!(
            label("alpine", "latest-stable/main/x86_64/c.apk", &apk, None),
            None
        );

        let rpm = super::test_support::minimal_rpm("curl", None, "7.76.1", "14.el9", "x86_64", &[]);
        assert_eq!(
            label("rpm", "P/c.rpm", &rpm, None).as_deref(),
            Some("rhel:9")
        );
        // A file of another handler, or bytes that are no package, are not pinned.
        assert_eq!(label("generic", "c.rpm", &rpm, stored), None);
        assert_eq!(label("debian", "p.deb", b"not a package", stored), None);
    }

    #[test]
    fn an_os_package_is_pinned_only_with_a_release() {
        use crate::services::scanner_service::{ComponentEcosystem, OsRelease};
        let release = OsRelease::new("debian", "12");
        let pinned = os_package_identity(
            ComponentEcosystem::Debian,
            "libssl3",
            "3.0.11-1~deb12u2",
            "amd64",
            Some("openssl".to_string()),
            release,
        );
        let ArchiveIdentity::Pinned(pin) = pinned else {
            panic!("pinned: {pinned:?}");
        };
        assert_eq!(pin.os.as_ref().unwrap().release.label(), "debian:12");
        assert_eq!(pin.os.as_ref().unwrap().source.as_deref(), Some("openssl"));
        assert!(matches!(
            os_package_identity(
                ComponentEcosystem::Debian,
                "libssl3",
                "3.0.11-1",
                "amd64",
                None,
                None
            ),
            ArchiveIdentity::Unreadable(_)
        ));
        assert!(matches!(
            os_package_identity(
                ComponentEcosystem::Debian,
                "libssl3",
                "3.0 11",
                "amd64",
                None,
                OsRelease::new("debian", "12")
            ),
            ArchiveIdentity::Unreadable(_)
        ));
    }

    // -----------------------------------------------------------------------
    // Alpine package reader (#4113)
    // -----------------------------------------------------------------------

    const PKGINFO: &str = "# Generated by abuild\npkgname = libcrypto3\npkgver = 3.1.4-r0\n\
        pkgdesc = x\narch = x86_64\norigin = openssl\n";

    #[test]
    fn an_apk_pkginfo_is_read_across_its_segments() {
        let info = read_apk_pkginfo(&super::test_support::apk_with_pkginfos(&[PKGINFO])).unwrap();
        assert_eq!(info.pkgname, "libcrypto3");
        assert_eq!(info.pkgver, "3.1.4-r0");
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.origin.as_deref(), Some("openssl"));
    }

    /// Input validation: an `.apk` that could be read as two packages is not
    /// read as either.
    #[test]
    fn an_apk_with_duplicated_metadata_is_refused() {
        use super::test_support::apk_with_pkginfos;
        let other = PKGINFO.replace("libcrypto3", "other");
        for (what, apk) in [
            (
                "two .PKGINFO entries",
                apk_with_pkginfos(&[PKGINFO, &other]),
            ),
            (
                "a field twice",
                apk_with_pkginfos(&[&format!("{PKGINFO}pkgver = 9.9-r0\n")]),
            ),
            ("no .PKGINFO", apk_with_pkginfos(&[])),
            (
                "no pkgver",
                apk_with_pkginfos(&["pkgname = x\narch = x86_64\n"]),
            ),
            ("not gzip", b"not an apk".to_vec()),
        ] {
            assert!(read_apk_pkginfo(&apk).is_err(), "{what}");
        }
    }

    #[test]
    fn the_release_an_alpine_branch_names() {
        let label = |b: &str| alpine_release_from_branch(b).map(|r| r.label());
        assert_eq!(label("v3.19"), Some("alpine:3.19".to_string()));
        assert_eq!(label("edge"), Some("alpine:edge".to_string()));
        for branch in ["latest-stable", "3.19", "vx", "v3.19-rc", ""] {
            assert_eq!(label(branch), None, "{branch:?}");
        }
    }
}
