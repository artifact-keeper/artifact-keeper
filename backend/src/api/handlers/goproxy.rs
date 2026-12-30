//! GOPROXY protocol handler.
//!
//! Implements the endpoints required for `go get` via GOPROXY protocol.
//!
//! Routes are mounted at `/go/{repo_key}/...`:
//!   GET  /go/{repo_key}/*module/@v/list             - List versions
//!   GET  /go/{repo_key}/*module/@v/{version}.info    - Version info (JSON)
//!   GET  /go/{repo_key}/*module/@v/{version}.mod     - Get go.mod
//!   GET  /go/{repo_key}/*module/@v/{version}.zip     - Download module zip
//!   GET  /go/{repo_key}/*module/@latest              - Latest version info
//!   PUT  /go/{repo_key}/*module/@v/{version}.zip     - Upload module zip
//!   PUT  /go/{repo_key}/*module/@v/{version}.mod     - Upload go.mod
//!
//! A hosted version's `.info` and `@latest` `Time` is when it was uploaded,
//! there is no `.info` upload.

use crate::api::handlers::upload_body::UploadBody;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Extension;
use axum::Router;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::info;

use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::models::repository::{RepositoryFormat, RepositoryType};
use crate::services::age_gate_go::ZipProbeBudget;
use crate::services::upstream_tracing::send_upstream;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new().route("/:repo_key/*path", get(handle_get).put(handle_put))
}

// ---------------------------------------------------------------------------
// Module path encoding/decoding
// ---------------------------------------------------------------------------

/// Decode a GOPROXY-encoded module path or version.
/// Capital letters are encoded as `!` followed by the lowercase letter.
/// E.g., `github.com/!azure/go-sdk` → `github.com/Azure/go-sdk`
#[allow(clippy::result_large_err)]
fn decode_module_path(encoded: &str) -> Result<String, Response> {
    let mut result = String::with_capacity(encoded.len());
    let mut chars = encoded.chars();
    while let Some(c) = chars.next() {
        if c == '!' {
            let Some(next) = chars.next().filter(char::is_ascii_lowercase) else {
                return Err(
                    (StatusCode::BAD_REQUEST, "Invalid GOPROXY case escape").into_response()
                );
            };
            result.push(next.to_ascii_uppercase());
        } else {
            result.push(c);
        }
    }
    Ok(result)
}

/// Encode a module path for GOPROXY.
/// Capital letters become `!` + lowercase.
fn encode_module_path(path: &str) -> String {
    let mut result = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_ascii_uppercase() {
            result.push('!');
            result.push(c.to_ascii_lowercase());
        } else {
            result.push(c);
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Path parsing
// ---------------------------------------------------------------------------

/// Parsed GOPROXY request.
enum GoProxyRequest {
    /// `/@v/list` — list all versions
    List { module: String },
    /// `/@v/{version}.info` — version metadata JSON
    Info { module: String, version: String },
    /// `/@v/{version}.mod` — go.mod file
    Mod { module: String, version: String },
    /// `/@v/{version}.zip` — module zip
    Zip { module: String, version: String },
    /// `/@latest` — latest version info
    Latest { module: String },
    /// `sumdb/...` — checksum database verification proxy
    SumDb {
        /// The sumdb host, e.g. `sum.golang.org`
        host: String,
        /// The remaining path after the host, e.g. `lookup/...` or `tile/...`
        path: String,
    },
}

/// Parse the wildcard path segment into a GoProxyRequest.
///
/// The path comes in as everything after `/:repo_key/`, e.g.:
///   `github.com/!azure/go-sdk/@v/list`
///   `github.com/!azure/go-sdk/@v/v1.0.0.info`
///   `github.com/!azure/go-sdk/@latest`
///   `sumdb/sum.golang.org/lookup/golang.org/x/text@v0.14.0`
#[allow(clippy::result_large_err)]
fn parse_path(raw_path: &str) -> Result<GoProxyRequest, Response> {
    // Strip leading slash if present (axum wildcard may include it)
    let path = raw_path.strip_prefix('/').unwrap_or(raw_path);

    // Check for sumdb/ prefix — go.sum verification requests.
    // When GOPROXY is set, the Go toolchain sends checksum database queries
    // through the proxy at paths like sumdb/sum.golang.org/lookup/...
    if let Some(rest) = path.strip_prefix("sumdb/") {
        // Expected format: sumdb/{host}/{remaining_path}
        // e.g. sumdb/sum.golang.org/lookup/golang.org/x/text@v0.14.0
        // e.g. sumdb/sum.golang.org/tile/8/0/000
        // e.g. sumdb/sum.golang.org/supported
        if let Some(slash_pos) = rest.find('/') {
            let host = rest[..slash_pos].to_string();
            let remaining = rest[slash_pos + 1..].to_string();
            if !host.is_empty() && !remaining.is_empty() {
                return Ok(GoProxyRequest::SumDb {
                    host,
                    path: remaining,
                });
            }
        }
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid sumdb path: expected sumdb/{host}/{path}",
        )
            .into_response());
    }

    // Check for /@latest suffix
    if let Some(module_encoded) = path.strip_suffix("/@latest") {
        let module = decode_module_path(module_encoded)?;
        return Ok(GoProxyRequest::Latest { module });
    }

    // Look for /@v/ separator
    let av_pos = path.find("/@v/").ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid GOPROXY path: missing /@v/ or /@latest",
        )
            .into_response()
    })?;

    let module_encoded = &path[..av_pos];
    let operation = &path[av_pos + 4..]; // skip "/@v/"
    let module = decode_module_path(module_encoded)?;

    if operation == "list" {
        return Ok(GoProxyRequest::List { module });
    }

    if let Some(version) = operation.strip_suffix(".info") {
        return Ok(GoProxyRequest::Info {
            module,
            version: decode_module_path(version)?,
        });
    }

    if let Some(version) = operation.strip_suffix(".mod") {
        return Ok(GoProxyRequest::Mod {
            module,
            version: decode_module_path(version)?,
        });
    }

    if let Some(version) = operation.strip_suffix(".zip") {
        return Ok(GoProxyRequest::Zip {
            module,
            version: decode_module_path(version)?,
        });
    }

    Err((
        StatusCode::BAD_REQUEST,
        format!("Unknown GOPROXY operation: {}", operation),
    )
        .into_response())
}

use crate::api::middleware::auth::require_auth_with_bearer_fallback;

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_go_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["go"], "a Go").await
}

// ---------------------------------------------------------------------------
// GET handler — dispatches based on parsed path
// ---------------------------------------------------------------------------

async fn handle_get(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, path)): Path<(String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_go_repo(&state.db, &repo_key).await?;
    let request = parse_path(&path)?;
    // #4365 item 3 (#4103): on a proxying repository the module and version
    // are joined into the upstream path of every operation, with only a
    // suffix after the version (`.mod`, `.info`, `.zip`). A `?` there moves
    // that suffix into the upstream query, so `v1.0.0.zip%3F.mod` would fetch
    // the module zip and serve it on the unscanned `.mod` route. Refused
    // before anything is fetched or cached.
    reject_ambiguous_go_request(&repo, &request)?;

    // Each arm is boxed (#6270): held inline, every arm's future sits in this
    // handler's state and poll frame at once, which with the virtual member
    // walk below it overflows the stack of a debug-build test thread.
    match request {
        GoProxyRequest::List { module } => {
            Box::pin(list_versions(&state, auth.as_ref(), &repo, &module)).await
        }
        GoProxyRequest::Info { module, version } => {
            Box::pin(version_info(
                &state,
                auth.as_ref(),
                &repo,
                &module,
                &version,
            ))
            .await
        }
        GoProxyRequest::Mod { module, version } => {
            Box::pin(get_mod_file(
                &state,
                auth.as_ref(),
                &repo,
                &module,
                &version,
                &ctx,
            ))
            .await
        }
        GoProxyRequest::Zip { module, version } => {
            Box::pin(download_zip(
                &state,
                auth.as_ref(),
                &repo,
                &module,
                &version,
                &ctx,
            ))
            .await
        }
        GoProxyRequest::Latest { module } => {
            Box::pin(latest_version(&state, auth.as_ref(), &repo, &module)).await
        }
        GoProxyRequest::SumDb { host, path } => {
            Box::pin(serve_sumdb(&state, auth.as_ref(), &repo, &host, &path)).await
        }
    }
}

/// The client-derived segments of a parsed request that a proxying (Remote
/// or Virtual) repository joins into an upstream path (#4365 item 3), as a
/// `400` when one is ambiguous. `sumdb/` requests have their own host
/// allowlist and are not joined onto the repository's upstream, but on a
/// proxying repository their path is joined onto the checksum database's URL
/// and keys the proxy cache (#5344), so it is held to the same rule.
#[allow(clippy::result_large_err)]
fn reject_ambiguous_go_request(repo: &RepoInfo, request: &GoProxyRequest) -> Result<(), Response> {
    let proxied =
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual;
    match request {
        GoProxyRequest::List { module } | GoProxyRequest::Latest { module } => {
            proxy_helpers::reject_ambiguous_client_segments(proxied, &[module])
        }
        GoProxyRequest::Info { module, version }
        | GoProxyRequest::Mod { module, version }
        | GoProxyRequest::Zip { module, version } => {
            proxy_helpers::reject_ambiguous_client_segments(proxied, &[module, version])
        }
        GoProxyRequest::SumDb { path, .. } => {
            proxy_helpers::reject_ambiguous_client_segments(proxied, &[path])
        }
    }
}

// ---------------------------------------------------------------------------
// GET sumdb/... — the Go checksum database, cached through a Remote (#5344)
// ---------------------------------------------------------------------------

/// Hostnames the sumdb proxy is permitted to forward to.
///
/// SECURITY: `proxy_sumdb` builds `https://{host}/{path}` from URL path
/// components controlled by the caller. Without an allowlist this is an
/// SSRF vector — an attacker can request `sumdb/169.254.169.254/...`
/// to make the server fetch cloud metadata. Only well-known Go
/// checksum-database hosts may be proxied.
const SUMDB_ALLOWLIST: &[&str] = &["sum.golang.org", "sum.golang.google.cn"];

/// Ceiling on one buffered checksum-database response. A tile is 8 KiB and a
/// lookup or signed tree head a few hundred bytes; this only bounds a hostile
/// or broken upstream.
const SUMDB_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Size of one hash in a tlog hash tile (SHA-256).
const SUMDB_HASH_SIZE: usize = 32;

/// Returns true iff `host` is a permitted upstream sumdb hostname.
/// Comparison is case-insensitive per RFC 1035.
///
/// Visibility is `pub` (not `pub(crate)`) to expose the function to the
/// `tests/security_regression_tests.rs` integration test, which validates
/// the GHSA-mc8p-6758-jfp2 host allowlist from outside the crate.
pub fn is_sumdb_host_allowed(host: &str) -> bool {
    SUMDB_ALLOWLIST
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
}

/// What every sumdb request passes before anything is fetched: a host off
/// the allowlist is a `403`, and the toolchain's `supported` probe is
/// answered here. `Ok(None)` means the request is to be fetched.
#[allow(clippy::result_large_err)]
fn sumdb_preflight(host: &str, path: &str) -> Result<Option<Response>, Response> {
    if !is_sumdb_host_allowed(host) {
        tracing::warn!(
            host = %host,
            "Rejected sumdb proxy request to disallowed host (SSRF prevention)"
        );
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "sumdb host '{}' is not in the allowlist of permitted upstreams",
                host
            ),
        )
            .into_response());
    }

    // The toolchain probes this before routing sumdb traffic through us, and the
    // upstream has no such endpoint, so answering it here is what keeps go from
    // falling back to a direct connection to the checksum database.
    if path == "supported" {
        return Ok(Some((StatusCode::OK, "").into_response()));
    }
    Ok(None)
}

#[cfg(test)]
tokio::task_local! {
    /// Test-only stand-in for `https://{host}` (a mock checksum database) for
    /// requests served inside the scope.
    static SUMDB_UPSTREAM_BASE_OVERRIDE: String;
}

/// The upstream URL of a sumdb request, `https://{host}/{path}`.
fn sumdb_upstream_url(host: &str, path: &str) -> String {
    #[cfg(test)]
    if let Ok(base) = SUMDB_UPSTREAM_BASE_OVERRIDE.try_with(|base| base.clone()) {
        return format!("{}/{path}", base.trim_end_matches('/'));
    }
    format!("https://{}/{path}", host.to_ascii_lowercase())
}

/// The proxy cache path of a sumdb response: the path the client asked for
/// under the Go repository, `sumdb/{host}/{path}`, with the host lowercased
/// so every spelling of it shares one entry. `cache_classifier::classify_go`
/// classifies it: tiles and `lookup/<module>@<version>` are immutable, the
/// signed tree head `latest` is mutable.
fn sumdb_cache_path(host: &str, path: &str) -> String {
    format!("sumdb/{}/{path}", host.to_ascii_lowercase())
}

/// The width of a tlog tile path `tile/H/L/NNN[.p/W]` (the part after
/// `tile/`): `Some(Some(w))` for a hash tile of `w` hashes (`2^H` for a full
/// tile, `W` for a partial one), `Some(None)` for a data tile
/// (`tile/H/data/...`), `None` when it is not a tile path.
fn sumdb_tile_width(tile: &str) -> Option<Option<usize>> {
    let segments: Vec<&str> = tile.split('/').collect();
    let [height, level, index @ ..] = segments.as_slice() else {
        return None;
    };
    let height: u32 = height.parse().ok().filter(|h| (1..=30).contains(h))?;
    let full = 1usize << height;
    let digits = |s: &str| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit());
    let (index, width) = match index {
        [rest @ .., last, w] if last.ends_with(".p") => {
            let w: usize = w.parse().ok().filter(|w| (1..full).contains(w))?;
            let mut index = rest.to_vec();
            index.push(last.strip_suffix(".p")?);
            (index, w)
        }
        _ => (index.to_vec(), full),
    };
    let (last, parents) = index.split_last()?;
    let well_formed = digits(last)
        && parents
            .iter()
            .all(|s| s.strip_prefix('x').is_some_and(digits));
    if !well_formed {
        return None;
    }
    if *level == "data" {
        return Some(None);
    }
    level.parse::<u8>().ok()?;
    Some(Some(width))
}

/// Whether `body` can be the checksum-database answer for `path` (relative
/// to the host). Run before a fetched body is committed to the proxy cache
/// and on every cache hit (#4829), so an error page an upstream or a
/// middlebox answered with `200` is served once but never pinned as an
/// immutable entry. A hash tile must hold exactly its width of hashes and a
/// lookup must have the `<record id>\n<go.sum lines>\n\n<signed note>` shape;
/// the toolchain verifies the signatures and hashes itself. A content-coded
/// body is not inspected and not cached (the shared client asks for
/// `identity`, and the checksum database honours it).
fn sumdb_body_is_plausible(path: &str, body: &[u8], coding: Option<&str>) -> bool {
    if coding.is_some_and(|c| !c.eq_ignore_ascii_case("identity")) {
        return false;
    }
    if let Some(tile) = path.strip_prefix("tile/") {
        return match sumdb_tile_width(tile) {
            Some(Some(width)) => body.len() == width * SUMDB_HASH_SIZE,
            Some(None) => !body.is_empty(),
            None => false,
        };
    }
    if path.starts_with("lookup/") {
        return std::str::from_utf8(body)
            .ok()
            .and_then(|text| text.split_once('\n'))
            .is_some_and(|(id, rest)| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && rest.contains("\n\n")
            });
    }
    !body.is_empty()
}

/// [`sumdb_body_is_plausible`] as the proxy cache's body check.
fn sumdb_cache_check(
    path: &str,
) -> impl Fn(Bytes, Option<String>) -> futures::future::BoxFuture<'static, bool> + Send + Sync {
    let path = path.to_string();
    move |content, coding| {
        let plausible = sumdb_body_is_plausible(&path, &content, coding.as_deref());
        Box::pin(async move { plausible })
    }
}

/// Serve `sumdb/{host}/{path}` (#5344).
///
/// On a Remote, and on a Virtual through its Remote members (in priority
/// order, only those the caller may read), the answer goes through the
/// Remote's proxy cache like any other Go fetch, keyed on
/// [`sumdb_cache_path`]: tiles and `lookup/<module>@<version>` are immutable
/// (cached forever, never revalidated), the signed tree head `latest` is
/// mutable (the Remote's mutable TTL, then revalidated, and served stale
/// within the stale-if-error grace while the checksum database is down). So
/// a seeded instance verifies modules with the checksum database out of
/// reach. The upstream filter and cache-only mode apply as on every Remote
/// fetch; the filter sees the absolute URL `https://{host}/{path}`, as for
/// any fetch off the configured upstream (#4399). The Remote's upstream
/// credentials are never sent: they follow only its configured upstream.
///
/// A Hosted repository, or a Virtual without a Remote member the caller may
/// read, has no proxy cache to use and keeps the uncached pass-through
/// ([`proxy_sumdb`]). An anonymous caller of a public Virtual over private
/// members gets that pass-through too, not the #6494 challenge
async fn serve_sumdb(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    host: &str,
    path: &str,
) -> Result<Response, Response> {
    if let Some(answered) = sumdb_preflight(host, path)? {
        return Ok(answered);
    }
    let Some(proxy) = state.proxy_service.as_deref() else {
        return proxy_sumdb(host, path).await;
    };
    let remotes: Vec<(uuid::Uuid, String, String)> = if repo.repo_type == RepositoryType::Remote {
        repo.upstream_url
            .iter()
            .map(|upstream| (repo.id, repo.key.clone(), upstream.clone()))
            .collect()
    } else if repo.repo_type == RepositoryType::Virtual {
        // Plain form, not the #6494 challenge: no readable member only means
        // no cache to go through, the checksum database is public
        let members = proxy_helpers::fetch_virtual_members(&state.db, repo.id).await?;
        proxy_helpers::try_authorize_virtual_members(&state.db, auth, repo.id, members)
            .await?
            .into_iter()
            .filter(|member| member.repo_type == RepositoryType::Remote)
            .filter_map(|member| Some((member.id, member.key, member.upstream_url?)))
            .collect()
    } else {
        Vec::new()
    };
    if remotes.is_empty() {
        return proxy_sumdb(host, path).await;
    }

    let fetch_url = sumdb_upstream_url(host, path);
    let cache_path = sumdb_cache_path(host, path);
    let check = sumdb_cache_check(path);
    let mut last_error = None;
    for (id, key, upstream_url) in &remotes {
        match proxy_helpers::proxy_fetch_capped_with_cache_key_encoded_format(
            proxy,
            *id,
            key,
            upstream_url,
            &fetch_url,
            &cache_path,
            SUMDB_MAX_BYTES,
            RepositoryFormat::Go,
            &check,
        )
        .await
        {
            Ok(proxy_helpers::CachedBody {
                content,
                content_type,
                content_encoding,
                stale_since,
                ..
            }) => {
                return Ok(proxy_helpers::forward_verbatim_metadata(
                    content,
                    content_type,
                    "application/octet-stream",
                    content_encoding,
                    stale_since,
                ));
            }
            Err(response) => last_error = Some(response),
        }
    }
    Err(last_error.unwrap_or_else(|| (StatusCode::NOT_FOUND, "Not found").into_response()))
}

/// Uncached pass-through of a sumdb request to the upstream checksum
/// database, for a repository with no Remote to cache through (see
/// [`serve_sumdb`]).
///
/// The Go toolchain performs go.sum verification by querying
/// `$GOPROXY/sumdb/sum.golang.org/{path}`. We forward these requests
/// to `https://{host}/{path}`.
async fn proxy_sumdb(host: &str, path: &str) -> Result<Response, Response> {
    if let Some(answered) = sumdb_preflight(host, path)? {
        return Ok(answered);
    }

    let url = sumdb_upstream_url(host, path);

    tracing::debug!("Proxying sumdb request to {}", url);

    let client = crate::services::http_client::default_client();
    let upstream_resp = send_upstream(client.get(&url)).await.map_err(|e| {
        tracing::warn!("sumdb proxy request failed for {}: {}", url, e);
        (StatusCode::BAD_GATEWAY, "Failed to reach checksum database").into_response()
    })?;

    let status = upstream_resp.status();
    let content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    #[allow(clippy::disallowed_methods)]
    // STREAMING-EXEMPT: capped metadata read (upstream sumdb checksum-database response, not an artifact blob); bounded to <=16 MiB via axum::body::to_bytes so a hostile/broken upstream cannot OOM us; over-cap -> 502; tracked under #1608
    let body = axum::body::to_bytes(
        Body::from_stream(upstream_resp.bytes_stream()),
        SUMDB_MAX_BYTES,
    )
    .await
    .map_err(|e| {
        tracing::warn!("sumdb proxy response read failed for {}: {}", url, e);
        (
            StatusCode::BAD_GATEWAY,
            "Failed to read checksum database response",
        )
            .into_response()
    })?;

    // Forward the upstream status code (200, 404, etc.)
    Ok(Response::builder()
        .status(StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY))
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body))
        .unwrap())
}

// ---------------------------------------------------------------------------
// PUT handler — dispatches based on parsed path
// ---------------------------------------------------------------------------

async fn handle_put(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, path)): Path<(String, String)>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    // GHSA-vvc3-h39c-mrq5: reject read-scoped API tokens on PUT.
    crate::api::middleware::auth::require_scope_response(auth.as_ref(), "write:artifacts")?;
    let user_id =
        require_auth_with_bearer_fallback(auth, &headers, &state.db, &state.config, "goproxy")
            .await?;
    let repo = resolve_go_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;
    // GHSA-vcq6-8hxw-4q67: axum has already percent-decoded the wildcard
    // capture once, so `%2e%2f`-style smuggled segments arrive here in decoded
    // form (`v1.0.0/../../x.zip`). Validate the decoded path before any of it
    // reaches an artifact path or storage key.
    crate::services::upload_service::validate_artifact_path(&path)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;
    let request = parse_path(&path)?;
    let enqueue_sync_tasks = !super::is_replication_request(&headers);

    match request {
        GoProxyRequest::Zip { module, version } => {
            upload_zip(
                &state,
                &repo,
                &module,
                &version,
                user_id,
                body,
                enqueue_sync_tasks,
            )
            .await
        }
        GoProxyRequest::Mod { module, version } => {
            upload_mod(
                &state,
                &repo,
                &module,
                &version,
                user_id,
                body,
                enqueue_sync_tasks,
            )
            .await
        }
        _ => Err((
            StatusCode::METHOD_NOT_ALLOWED,
            "PUT is only supported for .zip and .mod files",
        )
            .into_response()),
    }
}

// ---------------------------------------------------------------------------
// GET /@v/list — List versions
// ---------------------------------------------------------------------------

/// Proxy a Go metadata request to the upstream for remote repos, or resolve
/// through virtual repo members. Returns `Ok(response)` if the proxy produced
/// a result, `Err(None)` if no proxy was available or the upstream does not
/// have it (the caller falls back to its local/not-found response), and
/// `Err(Some(response))` when the upstream could not answer (#6214): that
/// response is the retryable 502/503 the caller must serve instead of a 404.
async fn try_proxy_go_metadata(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    upstream_path: &str,
    default_content_type: &str,
) -> Result<Response, Option<Response>> {
    // Remote repo: proxy to upstream. The upstream body is forwarded
    // VERBATIM (`.info` JSON / `.mod` bytes as the upstream served them), so
    // the upstream `Content-Encoding` must be re-declared when present
    // (RFC 9110 §8.4, #3260) — nothing on this path decodes.
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            let fetched = proxy_helpers::proxy_fetch_capped_encoded_with_format(
                proxy,
                repo.id,
                &repo.key,
                upstream_url,
                upstream_path,
                proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
                RepositoryFormat::Go,
            )
            .await;
            let proxy_helpers::CachedBody {
                content,
                content_type,
                content_encoding,
                stale_since,
                ..
            } = match fetched {
                Ok(body) => body,
                Err(resp) => return Err(go_fetch_failure(state, repo.id, upstream_url, resp).await),
            };
            return Ok(proxy_helpers::forward_verbatim_metadata(
                content,
                content_type,
                default_content_type,
                content_encoding,
                stale_since,
            ));
        }
    }

    // Virtual repo: try each member in priority order. Same verbatim-forward
    // contract as the Remote arm above: the member's coding is re-declared,
    // and the member's own `Content-Type` is served (#3281), with the
    // caller's default only as the fallback for a member that declared none.
    if repo.repo_type == RepositoryType::Virtual {
        let ct = default_content_type.to_string();
        // The walk answers 503 + `Retry-After` when no member served and one
        // could not answer, or 502 for a member past its deadline (#6214).
        // Only a 5xx is surfaced; any other failure keeps the route's 404, as
        // before.
        return proxy_helpers::resolve_virtual_metadata_reporting_unavailable(
            &state.db,
            auth,
            state.proxy_service.as_deref(),
            repo.id,
            upstream_path,
            |bytes, content_type, content_encoding, stale_since, _key| {
                let ct = ct.clone();
                async move {
                    Ok(proxy_helpers::forward_verbatim_metadata(
                        bytes,
                        content_type,
                        &ct,
                        content_encoding,
                        stale_since,
                    ))
                }
            },
        )
        .await
        .map_err(|resp| resp.status().is_server_error().then_some(resp));
    }

    Err(None)
}

/// Sort a failed upstream metadata fetch into a miss (`None`) or a failure
/// the client must see (#6214). The upstream answering 404 or 410, refusing
/// the request (401, 403 and the other permanent 4xx) or the path being
/// rejected is a miss, so the route keeps its 404. An upstream that could not
/// answer (5xx, 429, a transport failure or timeout) or a fault on this
/// server's side (a database pool timeout) is the 502/503 the `.mod` and
/// `.zip` routes already serve: `go` reads 404 and 410 as "this proxy does
/// not have the module" and moves on to the next `GOPROXY` entry, so an
/// outage must not look like one.
///
/// A Package Age hold is the exception among 4xx: it is a 409 from this
/// server, not an upstream miss. Folding it into the route's 404 makes `go`
/// treat a held module as one this proxy does not have, so a Remote returns
/// the 409 as-is. A Virtual metadata walk still treats that held member as
/// unavailable and answers 503 when no other member serves. Other surfaced
/// statuses are 5xx:
/// `proxy_helpers::map_proxy_error` renders an unavailable failure as 502 or
/// 503, and anything else marked unavailable is answered with
/// [`proxy_helpers::member_unavailable_response`].
///
/// A credentialed refusal is not decided here (it needs the repository's
/// upstream-auth configuration); see [`go_fetch_failure`].
fn upstream_failure(resp: Response) -> Option<Response> {
    // A Package Age hold is 409. Folding it into the route's 404 makes `go`
    // treat a held module as one this proxy does not have.
    if resp.status() == StatusCode::CONFLICT {
        return Some(resp);
    }
    if !proxy_helpers::is_member_unavailable_response(&resp) {
        return None;
    }
    Some(if resp.status().is_server_error() {
        resp
    } else {
        proxy_helpers::member_unavailable_response()
    })
}

/// [`upstream_failure`] for a fetch from the Remote `repo_id`, plus the
/// credentialed refusal (#6214): an upstream 401/403 (or an upstream
/// authentication failure) to a Remote that has upstream credentials
/// configured means those credentials no longer work, not that the module is
/// missing, so it is answered with the 502 `.mod` gives rather than the 404
/// that sends `GOPROXY=<ak>,direct` to the next entry. An anonymous 401/403
/// stays a miss: an S3-style upstream answers 403 for a key it does not hold.
/// Credentials embedded in `upstream_url` (`user:pass@`) count as configured.
async fn go_fetch_failure(
    state: &SharedState,
    repo_id: uuid::Uuid,
    upstream_url: &str,
    resp: Response,
) -> Option<Response> {
    let refused = proxy_helpers::is_upstream_auth_refusal(&resp);
    if proxy_helpers::is_credentialed_upstream_refusal(&state.db, repo_id, upstream_url, refused)
        .await
    {
        return Some(if resp.status().is_server_error() {
            resp
        } else {
            (StatusCode::BAD_GATEWAY, "Failed to fetch from upstream").into_response()
        });
    }
    upstream_failure(resp)
}

/// Parse a goproxy `@v/list` document into its version lines.
fn parse_version_list(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// A Go module version as Go's `semver` package reads one: a `v` and then
/// SemVer 2.0.0. `None` for anything else.
fn go_semver(version: &str) -> Option<semver::Version> {
    semver::Version::parse(version.strip_prefix('v')?).ok()
}

/// The order `@v/list` is served in (#7409), Go's `semver.Sort`: by semver
/// precedence, with a prerelease below its release and anything that is not
/// a version first. Build metadata such as `+incompatible` only breaks ties.
fn go_version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    go_semver(a).cmp(&go_semver(b)).then_with(|| a.cmp(b))
}

/// Whether `version` is a pseudo-version, as Go's `module.IsPseudoVersion`
/// tells: `vX.0.0-yyyymmddhhmmss-rev`, `vX.Y.Z-pre.0.yyyymmddhhmmss-rev` or
/// `vX.Y.Z-0.yyyymmddhhmmss-rev`.
fn is_go_pseudo_version(version: &semver::Version) -> bool {
    let Some((head, rev)) = version.pre.as_str().rsplit_once('-') else {
        return false;
    };
    let Some(split) = head.len().checked_sub(14) else {
        return false;
    };
    let (base, stamp) = head.split_at(split);
    !rev.is_empty()
        && rev.bytes().all(|b| b.is_ascii_alphanumeric())
        && stamp.bytes().all(|b| b.is_ascii_digit())
        && (base == "0."
            || base.ends_with(".0.")
            || (base.is_empty() && version.minor == 0 && version.patch == 0))
}

/// The version the `go` command's `latest` query picks among `versions`
/// (#7409): the highest release, else the highest prerelease, else the
/// highest pseudo-version. A string that is not a version is never picked.
fn go_latest<'a>(versions: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    versions
        .into_iter()
        .filter_map(|v| Some((go_latest_rank(v)?, v)))
        .max()
        .map(|(_, v)| v)
}

/// The rank [`go_latest`] maximises.
fn go_latest_rank(version: &str) -> Option<(u8, semver::Version)> {
    let parsed = go_semver(version)?;
    let class = if parsed.pre.is_empty() {
        2
    } else if is_go_pseudo_version(&parsed) {
        0
    } else {
        1
    };
    Some((class, parsed))
}

/// Render `@v/list` lines as the served document: each version once, in
/// [`go_version_cmp`] order, newline-separated with no trailing newline.
fn render_version_list(versions: impl IntoIterator<Item = String>) -> String {
    let mut versions: Vec<String> = versions.into_iter().filter(|v| !v.is_empty()).collect();
    versions.sort_by(|a, b| go_version_cmp(a, b));
    versions.dedup();
    versions.join("\n")
}

/// A Remote's `@v/list` in semver order, keeping the upstream's trailing newline.
fn remote_version_list(upstream_body: &str, filtered: &str) -> String {
    let mut out = render_version_list(parse_version_list(filtered));
    if !out.is_empty() && upstream_body.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Rebuild a goproxy `@v/list` document without the blocked versions,
/// preserving the order of the surviving lines.
fn filter_version_list(body: &str, blocked: &std::collections::HashSet<String>) -> String {
    body.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !blocked.contains(*line))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Fetch a Go metadata document from the repository's upstream — or, for a
/// virtual repository, from its remote members in priority order — returning
/// the id of the repository that actually served it alongside the body. The
/// source id is what the age-gate listing filter resolves policy from: for a
/// virtual repository each member's own gate configuration governs its
/// contribution (#2264).
///
/// Returns `(source_repo_id, body_as_transferred, content_encoding)` (#3280):
/// the body is the upstream's bytes AS TRANSFERRED — nothing on this path
/// decodes (`http_client::base_client_builder` disables every codec and
/// advertises `Accept-Encoding: identity`, but object stores return a
/// *stored* `Content-Encoding` regardless) — and the coding travels with it
/// so each caller can act correctly:
///
/// * a caller that PARSES or rebuilds the document (`@v/list`) must strip the
///   coding first via [`decode_go_metadata_body`] and drop the header — the
///   bytes it emits are not the bytes the coding describes;
/// * a caller that forwards the bytes VERBATIM after parsing a copy
///   (`@latest`) must re-declare the coding on its response (RFC 9110 §8.4),
///   e.g. via [`proxy_helpers::forward_verbatim_metadata`].
///
/// `Ok(None)` is a miss: no proxy, or the upstream (every member, for a
/// virtual) does not have the document. `Err` is a failure the caller serves
/// instead of its 404 (#6214): the Remote's own 502/503 when its upstream
/// could not answer, and for a virtual a 503 + `Retry-After` when no member
/// served and at least one could not answer (see [`upstream_failure`]).
async fn fetch_go_metadata_with_source(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    upstream_path: &str,
) -> Result<Option<GoMetadataSource>, Response> {
    let Some(proxy) = state.proxy_service.as_ref() else {
        return Ok(None);
    };
    if repo.repo_type == RepositoryType::Remote {
        let Some(upstream_url) = repo.upstream_url.as_deref() else {
            return Ok(None);
        };
        let fetched = proxy_helpers::proxy_fetch_capped_encoded_with_format(
            proxy,
            repo.id,
            &repo.key,
            upstream_url,
            upstream_path,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
            RepositoryFormat::Go,
        )
        .await;
        let proxy_helpers::CachedBody {
            content,
            content_type: _content_type,
            content_encoding,
            stale_since,
            ..
        } = match fetched {
            Ok(body) => body,
            Err(resp) => {
                return go_fetch_failure(state, repo.id, upstream_url, resp)
                    .await
                    .map_or(Ok(None), Err)
            }
        };
        return Ok(Some((repo.id, content, content_encoding, stale_since)));
    }
    if repo.repo_type == RepositoryType::Virtual {
        // Caller-authorized member walk (#3323): a Remote member may hold
        // credentials for a private upstream feed, so proxying one for a caller
        // who cannot read that member would launder a credentialed private
        // index to them. The sibling `download_zip` was already gated this way.
        // A fault resolving the member set is retryable, not a miss (#6214).
        let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;
        let mut any_unavailable = false;
        for member in members {
            if member.repo_type != crate::models::repository::RepositoryType::Remote {
                continue;
            }
            let Some(upstream_url) = member.upstream_url.as_deref() else {
                continue;
            };
            match proxy_helpers::proxy_fetch_capped_encoded_with_format(
                proxy,
                member.id,
                &member.key,
                upstream_url,
                upstream_path,
                proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
                RepositoryFormat::Go,
            )
            .await
            {
                Ok(proxy_helpers::CachedBody {
                    content,
                    content_type: _content_type,
                    content_encoding,
                    stale_since,
                    ..
                }) => return Ok(Some((member.id, content, content_encoding, stale_since))),
                // A lower-priority member may still serve; only when none
                // does is the outage the answer.
                Err(resp) => {
                    any_unavailable |= go_fetch_failure(state, member.id, upstream_url, resp)
                        .await
                        .is_some()
                }
            }
        }
        if any_unavailable {
            return Err(proxy_helpers::member_unavailable_response());
        }
    }
    Ok(None)
}

/// A Go metadata document and where it came from, as
/// [`fetch_go_metadata_with_source`] returns it:
/// `(source_repo_id, body_as_transferred, content_encoding, stale_since)`.
type GoMetadataSource = (
    uuid::Uuid,
    Bytes,
    Option<String>,
    Option<chrono::DateTime<chrono::Utc>>,
);

/// Strip a declared content coding off a buffered Go metadata body so it can
/// be PARSED (#3280). Runs through the shared bounded decoder
/// ([`crate::util::content_coding::strip_content_coding`]), so a hostile
/// upstream cannot inflate past the process-wide decompressed-byte budget.
///
/// Fails closed: an upstream that declares a coding this build cannot strip,
/// or whose coded stream is corrupt, yields a 502 — never a lossily-decoded
/// run of U+FFFD served as a 200 (the pre-#3280 `@v/list` corruption), and
/// never a silent parse failure surfacing as a 404 (the pre-#3280 `@latest`).
#[allow(clippy::result_large_err)]
fn decode_go_metadata_body(
    content: &Bytes,
    content_encoding: Option<&str>,
) -> Result<Bytes, Response> {
    use crate::util::content_coding::{strip_content_coding, Decoded};
    match strip_content_coding(content, content_encoding) {
        Ok(Decoded::Bytes(std::borrow::Cow::Borrowed(_))) => Ok(content.clone()),
        Ok(Decoded::Bytes(std::borrow::Cow::Owned(decoded))) => Ok(Bytes::from(decoded)),
        Ok(Decoded::Unsupported) => Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "upstream metadata declares an unsupported content coding: {}",
                content_encoding.unwrap_or_default()
            ),
        )
            .into_response()),
        Err(_) => Err((
            StatusCode::BAD_GATEWAY,
            "upstream metadata body failed to decode under its declared content coding",
        )
            .into_response()),
    }
}

/// A list can advertise a tag before the public mirror has fetched its ZIP.
/// Probe at most one candidate per request, through the repository's normal
/// upstream policy. A failed HEAD leaves the local waiting period in force.
async fn confirm_go_zip(
    budget: &mut ZipProbeBudget,
    state: &SharedState,
    params: &crate::services::age_gate_service::AgeGateRepoParams,
    module: &str,
    versions: &[&str],
) -> Result<(), Response> {
    use crate::services::age_gate_service::{upstream_fingerprint, AgeGateMode, AgeGateService};
    if params.age_gate_mode != AgeGateMode::UpstreamPublishTime || params.age_gate_min_age_days == 0
    {
        return Ok(());
    }
    AgeGateService::require_enforceable(params).map_err(|e| e.into_response())?;
    let (Some(proxy), Some(url)) = (state.proxy_service.as_ref(), params.upstream_url.as_deref())
    else {
        return Ok(());
    };
    let fingerprint = upstream_fingerprint(Some(url));
    budget
        .confirm(
            &state.db,
            params.id,
            &fingerprint,
            module,
            versions,
            |version| async move {
                let repo = proxy_helpers::build_remote_repo_with_format(
                    params.id,
                    &params.key,
                    url,
                    RepositoryFormat::Go,
                );
                let path = build_go_upstream_path(module, &version, "zip");
                matches!(proxy.go_zip_cached_upstream(&repo, &path).await, Ok(true))
            },
        )
        .await
        .map_err(crate::api::handlers::db_err)
}

/// Filter a `@v/list` document through the serving repository's download age
/// gate. Parsing and rebuilding are pure; the policy runs through the shared
/// batch evaluation, so the version list and the `.zip` download gate decide
/// from the same clock — a version withheld here is refused there, and vice
/// versa. Ungated repositories pass through with no policy reads.
async fn filter_go_version_list(
    budget: &mut ZipProbeBudget,
    state: &SharedState,
    repository_id: uuid::Uuid,
    module: &str,
    body: &str,
) -> Result<String, Response> {
    let Some(age_gate) = state.age_gate_service.as_ref() else {
        return Ok(body.to_string());
    };
    let params = crate::services::age_gate_service::resolve_repo_params(&state.db, repository_id)
        .await
        .map_err(|e| e.into_response())?;
    if !crate::services::age_gate_service::AgeGateService::gating_requested(&params) {
        return Ok(body.to_string());
    }
    // `@v/list` lines carry no timestamps; the shared service resolves the
    // index window or the local observation in one batch.
    let versions: Vec<(String, Option<chrono::DateTime<chrono::Utc>>)> = parse_version_list(body)
        .into_iter()
        .map(|version| (version, None))
        .collect();
    if params.age_gate_mode == crate::services::age_gate_service::AgeGateMode::UpstreamPublishTime {
        let mut candidates: Vec<_> = versions
            .iter()
            .filter_map(|(v, _)| Some((go_latest_rank(v)?, v.as_str())))
            .collect();
        candidates.sort_unstable_by(|a, b| b.cmp(a));
        let ordered: Vec<_> = candidates.into_iter().map(|(_, v)| v).collect();
        confirm_go_zip(budget, state, &params, module, &ordered).await?;
    }
    let blocked = age_gate
        .evaluate_versions_batch(&params, module, &versions)
        .await
        .map_err(|e| e.into_response())?;
    Ok(filter_version_list(body, &blocked))
}

/// Whether the age gate withholds `version` from `@latest`-shaped responses
/// for the serving repository. A blocked latest surfaces as 404 to the `go`
/// client, which then resolves from the filtered `@v/list` — so "latest"
/// quietly becomes the newest version old enough to serve.
async fn go_latest_version_is_blocked(
    state: &SharedState,
    repository_id: uuid::Uuid,
    module: &str,
    version: &str,
) -> Result<bool, Response> {
    let Some(age_gate) = state.age_gate_service.as_ref() else {
        return Ok(false);
    };
    let params = crate::services::age_gate_service::resolve_repo_params(&state.db, repository_id)
        .await
        .map_err(|e| e.into_response())?;
    if !crate::services::age_gate_service::AgeGateService::gating_requested(&params) {
        return Ok(false);
    }
    confirm_go_zip(
        &mut ZipProbeBudget::default(),
        state,
        &params,
        module,
        &[version],
    )
    .await?;
    let blocked = age_gate
        .evaluate_versions_batch(&params, module, &[(version.to_string(), None)])
        .await
        .map_err(|e| e.into_response())?;
    Ok(blocked.contains(version))
}

/// Enforce the download age gate for one repository serving `module@version`
/// as a `.zip` (#2264). Policy is re-resolved from the repositories row; the
/// caller's struct only pre-screens. A public index entry, cached ZIP proof or
/// prior observation can supply the basis. A successful upstream `.info` fetch
/// starts the local clock when there is no basis yet. A version with no basis
/// blocks (451, review row created), so an unpublished name cannot be pre-aged
/// by requesting it early.
async fn enforce_go_zip_age_gate(
    state: &SharedState,
    repository_id: uuid::Uuid,
    module: &str,
    version: &str,
) -> Result<(), Response> {
    use crate::services::age_gate_service::{resolve_repo_params, AgeGateService};

    let params = resolve_repo_params(&state.db, repository_id)
        .await
        .map_err(|e| e.into_response())?;
    if !AgeGateService::gating_requested(&params) {
        return Ok(());
    }
    AgeGateService::require_enforceable(&params).map_err(|e| e.into_response())?;
    let Some(svc) = state.age_gate_service.as_ref() else {
        return Err(proxy_helpers::age_gate_unavailable_response(
            &params.key,
            module,
        ));
    };
    confirm_go_zip(
        &mut ZipProbeBudget::default(),
        state,
        &params,
        module,
        &[version],
    )
    .await?;
    // An index entry, prior observation or cached ZIP proof avoids the .info fetch.
    let mut basis = svc
        .download_basis(&params, module, version, None, false)
        .await
        .map_err(|e| e.into_response())?;
    if basis.is_none() {
        let exists = go_version_exists_upstream(state, &params, module, version).await;
        if exists {
            basis = svc
                .download_basis(&params, module, version, None, true)
                .await
                .map_err(|e| e.into_response())?;
        }
    }
    // Go has no last-known-good substitution: a block is the terminal 451.
    let lkg_opt = proxy_helpers::enforce_age_gate(
        state.age_gate_service.as_deref(),
        &params,
        module,
        version,
        basis,
    )
    .await?;
    if let Some(blocked) = lkg_opt {
        return Err(blocked.blocked_response(module, version, params.age_gate_min_age_days));
    }
    Ok(())
}

/// This format's decision for a generic route's path, read by the same [`parse_path`]
/// this route parses with. The `.zip` is the gated artifact, here as on this route, and
/// `.info` and `.mod` are served by it ungated. `None` for a listing, which this route
/// filters, and for anything else that names no version.
///
/// A Virtual member with no such version cannot be told from one that is withheld or
/// unreadable, since the gate has only "no evidence" for all three. All of them end the
/// request, so a member without the module blocks a sibling on this route.
pub(crate) async fn generic_route_age_gate(
    state: &SharedState,
    repo: &crate::models::repository::Repository,
    path: &str,
) -> Option<Result<proxy_helpers::AgeGateOutcome<()>, Response>> {
    use proxy_helpers::AgeGateOutcome;
    // The generic route forwards its path verbatim. The Go route accepts raw
    // uppercase for compatibility and encodes it before contacting the upstream.
    if path.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    match parse_path(path).ok()? {
        GoProxyRequest::Zip { module, version } => Some(
            enforce_go_zip_age_gate(state, repo.id, &module, &version)
                .await
                .map(|()| AgeGateOutcome::Allowed),
        ),
        GoProxyRequest::Info { .. } | GoProxyRequest::Mod { .. } => {
            Some(Ok(AgeGateOutcome::Allowed))
        }
        _ => None,
    }
}

/// Positive existence evidence for `module@version`: the upstream serves its
/// `.info` document. Failures are treated as "no evidence" — the gate then
/// blocks without starting a clock, never the reverse. The body (and hence
/// its `Content-Encoding`, #3260) is discarded: only reachability matters.
async fn go_version_exists_upstream(
    state: &SharedState,
    params: &crate::services::age_gate_service::AgeGateRepoParams,
    module: &str,
    version: &str,
) -> bool {
    let Some(proxy) = state.proxy_service.as_ref() else {
        return false;
    };
    let Some(upstream_url) = params.upstream_url.as_deref() else {
        return false;
    };
    let upstream_path = build_go_upstream_path(module, version, "info");
    proxy_helpers::proxy_fetch_capped_with_format(
        proxy,
        params.id,
        &params.key,
        upstream_url,
        &upstream_path,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        RepositoryFormat::Go,
    )
    .await
    .is_ok()
}

async fn list_versions(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    module: &str,
) -> Result<Response, Response> {
    let versions: Vec<Option<String>> = sqlx::query_scalar!(
        r#"
        SELECT DISTINCT version
        FROM artifacts
        WHERE repository_id = $1
          AND name = $2
          AND is_deleted = false
          AND version IS NOT NULL
        ORDER BY version
        "#,
        repo.id,
        module
    )
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let body = build_version_list(&versions);
    // A remote repository can hold hydrated `artifacts` rows; its local list
    // is filtered against the same policy as the proxied one (ungated repos
    // pass straight through).
    let mut budget = ZipProbeBudget::default();
    let body = filter_go_version_list(&mut budget, state, repo.id, module, &body).await?;

    // Virtual repo: COLLATE the version list across every member the caller may
    // read, rather than serving the first member that answers (#833).
    if repo.repo_type == RepositoryType::Virtual {
        let (collated, module_exists) =
            collate_virtual_version_list(state, auth, repo, module, &body).await?;
        // An empty collation is not by itself a miss: a module that exists but
        // carries no tagged version has a legitimately empty `@v/list`, which
        // the GOPROXY protocol answers with 200 and an empty body. Only a
        // module no member could resolve is a 404, as on the non-virtual arm
        // below, which serves the (possibly empty) upstream body and answers
        // 404 solely on an upstream miss.
        if virtual_list_is_not_found(&collated, module_exists) {
            return Err((StatusCode::NOT_FOUND, "module not found").into_response());
        }
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from(collated))
            .unwrap());
    }

    if body.is_empty() {
        let upstream_path = build_go_upstream_list_path(module);
        if let Some((source_repo_id, content, content_encoding, _stale_since)) =
            fetch_go_metadata_with_source(state, auth, repo, &upstream_path).await?
        {
            // This arm REBUILDS the document (parse + age-gate filter), so a
            // declared coding must be stripped before parsing and dropped from
            // the response (#3280) — lossily decoding coded bytes served a run
            // of U+FFFD as a 200.
            let decoded = decode_go_metadata_body(&content, content_encoding.as_deref())?;
            let upstream_body = String::from_utf8_lossy(&decoded).into_owned();
            let filtered =
                filter_go_version_list(&mut budget, state, source_repo_id, module, &upstream_body)
                    .await?;
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from(remote_version_list(&upstream_body, &filtered)))
                .unwrap());
        }

        return Err((StatusCode::NOT_FOUND, "module not found").into_response());
    }

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .unwrap())
}

/// Collate a virtual repository's `@v/list` across every member the caller may
/// read, instead of letting the first member that answers speak for the whole
/// repository (#833).
///
/// The previous behaviour was not merely first-hit, it was local-absolute: the
/// non-Remote members' rows were unioned (#1782) and, **if that union was
/// non-empty, returned immediately** — the Remote members were never consulted.
/// So the moment a hosted member published a single fork build of
/// `example.com/lib`, the upstream's entire version history vanished from
/// `@v/list`, which is exactly the npm defect #2844 described ("a hosted member
/// holding only a fork build masked the upstream proxy member entirely") and
/// exactly the workflow #833 asks for: publish a temporary fork through the
/// coordinate developers already resolve.
///
/// **This widens the listing, not what the repository serves.** `.info`, `.mod`
/// and `.zip` already walk every member and already fall through to a Remote
/// member for a module a hosted member owns ([`version_info`],
/// [`get_mod_file`], [`download_zip`] — none of them carries a name-ownership
/// shadowing guard). So every version this now lists was already downloadable
/// through the same virtual repository; the listing simply stopped lying about
/// it. No bytes become reachable that were not reachable before, which is why
/// this is not the dependency-confusion widening that PyPI's `tracks`
/// declaration (#1600) exists to prevent.
///
/// Precedence. A bare `@v/list` line cannot express a winner — `v1.2.3`
/// contributed by two members is the same string — so precedence is observable
/// at RESOLUTION, where it already holds and is untouched: `version_info` /
/// `get_mod_file` / `download_zip` consult the member artifact rows before
/// falling through to a Remote member, so a version carried by both a hosted
/// member and the upstream resolves to the hosted member's bytes. The listing
/// collects the virtual's own rows, then the non-Remote members, then the
/// Remote members in `virtual_repo_members` priority order, and serves each
/// version once in semver order (#7409).
///
/// Security. The member set comes from
/// [`proxy_helpers::authorized_virtual_members`], resolved ONCE and reused for
/// both halves, so a member this caller could not read directly contributes no
/// versions and the collated document is no existence oracle over it. That is
/// the fallible form, so a visibility-query fault is a retryable error rather
/// than a silently narrowed union (#3321).
///
/// Failure policy. Collation cannot short-circuit, so it pays every Remote
/// member. They are fanned out CONCURRENTLY in priority-ordered batches of at
/// most [`proxy_helpers::MAX_VIRTUAL_FANOUT`], matching
/// [`proxy_helpers::collect_virtual_metadata`] and the maven merge, so a cold
/// listing costs roughly the slowest member per batch rather than the sum. A
/// member that errors, times out, or serves a body this build cannot decode is
/// SKIPPED and logged — one dead remote must not take the whole listing with
/// it. The skip cannot be reported in the response: `@v/list` is a bare
/// newline-separated list and the `go` toolchain reads every non-empty line as
/// a version, so there is no comment syntax to carry a warning. The server log
/// is the only channel.
///
/// Returns `(document, module_exists)`. `module_exists` is true when the
/// document lists a version, or when a Remote member ANSWERED the listing, even
/// with an empty body: that is how the caller tells "exists but has no tagged
/// version" (200, empty) apart from "no member could resolve it" (404). A
/// Remote member whose upstream answers 404 or fails contributes `None` and
/// does not set it, so an unknown module still answers 404, and because only
/// members this caller may read are asked, the flag is no existence oracle
/// over a member it could not read directly.
async fn collate_virtual_version_list(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    module: &str,
    own_body: &str,
) -> Result<(String, bool), Response> {
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;

    // Seed with the virtual's own (age-gate-filtered) rows. A virtual holds no
    // artifacts of its own today, so this is empty in practice; seeding it
    // keeps the collated order identical to the order the non-virtual arm
    // would have produced.
    let mut merged: Vec<String> = parse_version_list(own_body);

    // Non-Remote members, in one query over the authorized member ids (#1782).
    let local_ids: Vec<uuid::Uuid> = members
        .iter()
        .filter(|m| m.repo_type != RepositoryType::Remote)
        .map(|m| m.id)
        .collect();
    if !local_ids.is_empty() {
        let member_versions: Vec<Option<String>> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT a.version
            FROM artifacts a
            WHERE a.repository_id = ANY($1)
              AND a.name = $2
              AND a.is_deleted = false
              AND a.version IS NOT NULL
            ORDER BY a.version
            "#,
        )
        .bind(&local_ids)
        .bind(module)
        .fetch_all(&state.db)
        .await
        .map_err(crate::api::handlers::db_err)?;
        merged.extend(member_versions.into_iter().flatten());
    }

    // Remote members, concurrently, in priority-ordered batches.
    let remote_members: Vec<&crate::models::repository::Repository> = members
        .iter()
        .filter(|m| m.repo_type == RepositoryType::Remote)
        .collect();
    // A Remote member that answers, even with an empty list, proves the module
    // exists upstream. A miss or a failure is `None` and does not count.
    let mut any_remote_answered = false;
    if !remote_members.is_empty() {
        let upstream_path = build_go_upstream_list_path(module);
        let any_unavailable = AtomicBool::new(false);
        for chunk in remote_members.chunks(proxy_helpers::MAX_VIRTUAL_FANOUT) {
            let batch = futures::future::join_all(chunk.iter().copied().map(|member| {
                fetch_member_version_list(state, member, module, &upstream_path, &any_unavailable)
            }))
            .await;
            for list in batch.into_iter().flatten() {
                any_remote_answered = true;
                merged.extend(parse_version_list(&list));
            }
        }
        // #6214: nothing listed, no member answered, and one could not answer.
        // "Not found" is unknowable, and `go` reads a 404 as "this proxy does
        // not have the module", so the answer is the retryable 503 the
        // virtual `.mod`/`.zip` walks give. A member that answered, even with
        // an empty list, is not an outage, nor is a set of plain misses.
        if virtual_list_is_outage(
            &merged,
            any_remote_answered,
            any_unavailable.load(Ordering::Relaxed),
        ) {
            return Err(proxy_helpers::member_unavailable_response());
        }
    }

    let module_exists = any_remote_answered || !merged.is_empty();
    Ok((render_version_list(merged), module_exists))
}

/// One Remote member's contribution to a collated `@v/list`, or `None` when it
/// cannot contribute.
///
/// Every failure mode collapses to `None` with a log line rather than an error
/// response, because the collation must survive a dead member (see
/// [`collate_virtual_version_list`]). That includes a body whose declared
/// content coding this build cannot strip: #3280 requires that such a body is
/// never lossily decoded into a run of U+FFFD and served as versions, and
/// dropping the member satisfies that without failing the listing.
///
/// The age gate is applied with THIS member's own policy, not the virtual's
/// (#2264) — a member's contribution is gated exactly as a direct read of that
/// member would be.
async fn fetch_member_version_list(
    state: &SharedState,
    member: &crate::models::repository::Repository,
    module: &str,
    upstream_path: &str,
    any_unavailable: &AtomicBool,
) -> Option<String> {
    let proxy = state.proxy_service.as_ref()?;
    let upstream_url = member.upstream_url.as_deref()?;
    let fetched = proxy_helpers::proxy_fetch_capped_encoded_with_format(
        proxy,
        member.id,
        &member.key,
        upstream_url,
        upstream_path,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        RepositoryFormat::Go,
    )
    .await;
    let proxy_helpers::CachedBody {
        content,
        content_type: _content_type,
        content_encoding,
        ..
    } = match fetched {
        Ok(body) => body,
        Err(resp) => {
            if go_fetch_failure(state, member.id, upstream_url, resp)
                .await
                .is_some()
            {
                any_unavailable.store(true, Ordering::Relaxed);
            }
            tracing::debug!(
                member_key = %member.key,
                module = %module,
                "@v/list upstream fetch miss for virtual member; skipping it"
            );
            return None;
        }
    };
    let decoded = decode_go_metadata_body(&content, content_encoding.as_deref())
        .map_err(|_| {
            tracing::warn!(
                member_key = %member.key,
                module = %module,
                "@v/list body from virtual member could not be decoded; skipping it"
            );
        })
        .ok()?;
    let upstream_body = String::from_utf8_lossy(&decoded).into_owned();
    filter_go_version_list(
        &mut ZipProbeBudget::default(),
        state,
        member.id,
        module,
        &upstream_body,
    )
    .await
    .map_err(|_| {
        // A policy read that failed is a fault on this side, not a miss.
        any_unavailable.store(true, Ordering::Relaxed);
        tracing::warn!(
            member_key = %member.key,
            module = %module,
            "@v/list age-gate filter failed for virtual member; skipping it"
        );
    })
    .ok()
}

/// Whether a collated `@v/list` is an outage rather than a miss (#6214):
/// nothing was listed, no Remote member answered (even with an empty list),
/// and at least one could not answer (see [`upstream_failure`]).
fn virtual_list_is_outage(merged: &[String], any_answered: bool, any_unavailable: bool) -> bool {
    merged.is_empty() && !any_answered && any_unavailable
}

/// Whether a virtual repository's `@v/list` collation is a genuine 404.
///
/// A module that exists but has no tagged version (it is consumed by
/// pseudo-version only) has an EMPTY `@v/list`, and the GOPROXY protocol
/// answers it with 200 and an empty body: proxy.golang.org does, and so does
/// the non-virtual arm of [`list_versions`]. `go install pkg@<pseudo-version>`
/// reads `@v/list` and fails on a 404 there, so an empty collation is a miss
/// only when no member could resolve the module at all.
fn virtual_list_is_not_found(collated: &str, module_exists: bool) -> bool {
    collated.is_empty() && !module_exists
}

// ---------------------------------------------------------------------------
// GET /@v/{version}.info — Version info
// ---------------------------------------------------------------------------

async fn version_info(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    module: &str,
    version: &str,
) -> Result<Response, Response> {
    let artifact = sqlx::query!(
        r#"
        SELECT a.created_at
        FROM artifacts a
        WHERE a.repository_id = $1
          AND a.name = $2
          AND a.version = $3
          AND a.is_deleted = false
        ORDER BY a.created_at ASC
        LIMIT 1
        "#,
        repo.id,
        module,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("Version {} not found for module {}", version, module),
        )
            .into_response()
    });

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            // Virtual repo: the version may be stored in a local (non-Remote)
            // member repo whose artifact rows `try_proxy_go_metadata` never
            // queries. Look across member repos for the earliest matching
            // artifact before falling through to the upstream proxy (#1782).
            if repo.repo_type == RepositoryType::Virtual {
                // Caller-authorized member set (#3323). Unlike the `list`
                // sibling this walk carries no `repo_type` predicate — that
                // asymmetry is preserved here deliberately, since narrowing it
                // would change which versions the endpoint reports; only the
                // caller-visibility filter is added.
                let member_ids: Vec<uuid::Uuid> =
                    proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id)
                        .await?
                        .into_iter()
                        .map(|m| m.id)
                        .collect();
                // Runtime-checked (`query_scalar`, not `query!`) because the
                // member-id array is bound rather than joined; the returned
                // column is a single `timestamptz`.
                if let Some(created_at) = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
                    r#"
                    SELECT a.created_at
                    FROM artifacts a
                    WHERE a.repository_id = ANY($1)
                      AND a.name = $2
                      AND a.version = $3
                      AND a.is_deleted = false
                    ORDER BY a.created_at ASC
                    LIMIT 1
                    "#,
                )
                .bind(&member_ids)
                .bind(module)
                .bind(version)
                .fetch_optional(&state.db)
                .await
                .map_err(crate::api::handlers::db_err)?
                {
                    let time_str = format_go_timestamp(&created_at);
                    let info = build_version_info_json(version, &time_str);
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(info))
                        .unwrap());
                }
            }

            let upstream_path = build_go_upstream_path(module, version, "info");
            // Boxed for the same stack-size reason as the walk it wraps (#6270).
            return match Box::pin(try_proxy_go_metadata(
                state,
                auth,
                repo,
                &upstream_path,
                "application/json",
            ))
            .await
            {
                Ok(resp) => Ok(resp),
                Err(failure) => Err(failure.unwrap_or(not_found)),
            };
        }
    };

    let time_str = format_go_timestamp(&artifact.created_at);

    let info = build_version_info_json(version, &time_str);

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(info))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /@v/{version}.mod — Get go.mod
// ---------------------------------------------------------------------------

async fn get_mod_file(
    state: &SharedState,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    repo: &RepoInfo,
    module: &str,
    version: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes
        FROM artifacts
        WHERE repository_id = $1
          AND name = $2
          AND version = $3
          AND path LIKE '%.mod'
          AND is_deleted = false
        LIMIT 1
        "#,
        repo.id,
        module,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // #6433: a proxy-cache row nothing vouches for is no row (the proxy path
    // below resolves it); a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("go.mod not found for {}@{}", module, version),
        )
            .into_response()
    });

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    // Verbatim forward of the upstream go.mod bytes: the
                    // upstream `Content-Encoding` must be re-declared when
                    // present (RFC 9110 §8.4, #3260).
                    let upstream_path = build_go_upstream_path(module, version, "mod");
                    let proxy_helpers::CachedBody {
                        content,
                        content_type,
                        content_encoding,
                        stale_since,
                        ..
                    } = proxy_helpers::proxy_fetch_capped_encoded_with_format(
                        proxy,
                        repo.id,
                        &repo.key,
                        upstream_url,
                        &upstream_path,
                        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
                        RepositoryFormat::Go,
                    )
                    .await?;
                    return Ok(proxy_helpers::forward_verbatim_metadata(
                        content,
                        content_type,
                        "text/plain; charset=utf-8",
                        content_encoding,
                        stale_since,
                    ));
                }
            }

            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                let db = state.db.clone();
                let upstream_path = build_go_upstream_path(module, version, "mod");
                let module_clone = module.to_string();
                let version_clone = version.to_string();
                // #6214: a member refusing its own credentials is
                // unavailable, so an all-miss walk answers 503, not 404.
                let result = proxy_helpers::resolve_virtual_download_reporting_refusals(
                    &state.db,
                    auth,
                    state.proxy_service.as_deref(),
                    repo.id,
                    &upstream_path,
                    // go.mod is metadata: the Remote arm above serves it through the
                    // capped fetch and records no proxy download, so a Remote member
                    // serving it here is not counted either (#3844).
                    None,
                    |member_id, location| {
                        let db = db.clone();
                        let state = state.clone();
                        let name = module_clone.clone();
                        let ver = version_clone.clone();
                        async move {
                            proxy_helpers::local_fetch_by_name_version_and_suffix(
                                &db, &state, member_id, &location, &name, &ver, "%.mod",
                            )
                            .await
                        }
                    },
                )
                .await?;

                return proxy_helpers::stream_fetch_result(
                    result,
                    "text/plain; charset=utf-8",
                    None,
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

    let stream = storage
        .get_stream(&artifact.storage_key)
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;
    let stream =
        proxy_helpers::verify_opened_row(&state.db, repo, artifact.id, ctx.is_head, stream).await?;

    // Record download
    crate::services::artifact_service::record_download(&state.db, artifact.id, ctx).await;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
        .body(Body::from_stream(stream))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /@v/{version}.zip — Download module zip
// ---------------------------------------------------------------------------

async fn download_zip(
    state: &SharedState,
    auth: Option<&crate::api::middleware::auth::AuthExtension>,
    repo: &RepoInfo,
    module: &str,
    version: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    // Age gate (#2264): the `.zip` is the gated artifact. The struct only
    // pre-screens (ungated repositories skip the policy read); the gate
    // itself re-resolves policy from the repositories row. Virtual members
    // are gated per member below, each under its own configuration.
    if repo.age_gate_enabled {
        enforce_go_zip_age_gate(state, repo.id, module, version).await?;
    }

    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes, checksum_sha256
        FROM artifacts
        WHERE repository_id = $1
          AND name = $2
          AND version = $3
          AND path LIKE '%.zip'
          AND is_deleted = false
        LIMIT 1
        "#,
        repo.id,
        module,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // #6433: a proxy-cache row nothing vouches for is no row (the proxy path
    // below resolves it); a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("Module zip not found for {}@{}", module, version),
        )
            .into_response()
    });

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    let upstream_path = build_go_upstream_path(module, version, "zip");
                    // #4103: scan-on-proxy routes the module zip through the
                    // inline scan-and-block gate (buffered capped fetch,
                    // digest-keyed verdict) INSTEAD of the streaming path
                    // below. Same cache key. Repositories that have not opted
                    // in keep the untouched streaming path.
                    if let Some(policy) =
                        proxy_helpers::remote_scan_policy(&state.db, repo.id).await?
                    {
                        let zip = GoZipCoordinate {
                            module,
                            version,
                            serve_key: go_zip_serve_key(module, version),
                        };
                        return serve_scanned_go_zip(
                            state,
                            proxy,
                            (repo.id, &repo.key, upstream_url),
                            &zip,
                            policy,
                            ctx,
                        )
                        .await;
                    }
                    // #895: stream large module .zip; default Content-Type
                    // matches the buffered handler's prior fallback so the
                    // Go toolchain still sees `application/zip` when
                    // upstream omits the header (review N2).
                    let response = proxy_helpers::proxy_fetch_streaming_with_format(
                        proxy,
                        repo.id,
                        &repo.key,
                        upstream_url,
                        &upstream_path,
                        "application/zip",
                        RepositoryFormat::Go,
                        ctx.is_head,
                    )
                    .await?;
                    // #3446: count the proxied module zip. The `.mod` and
                    // `.info` siblings are metadata the toolchain fetches on
                    // every resolve; the `.zip` is the artifact, so it is the
                    // one seam that counts — the same "one download per
                    // fetched artifact, not per protocol round-trip" rule
                    // OCI applies at the manifest.
                    proxy_helpers::record_proxy_download(
                        state,
                        repo.id,
                        &repo.key,
                        &upstream_path,
                        ctx,
                    )
                    .await;
                    return Ok(response);
                }
            }

            // Virtual repo: try each member in priority order. Gated remote
            // members that withhold this version are excluded up front —
            // another (ungated, or aged-past-threshold) member may still
            // serve it. If a gated member blocked and nobody else served,
            // the structured 451 is the answer, not a bare 404.
            if repo.repo_type == RepositoryType::Virtual {
                let members = proxy_helpers::fetch_virtual_members(&state.db, repo.id).await?;
                // #3178: authorize the member set against the CALLER before any
                // format-specific filtering, so a member this caller could not
                // read directly can never reach the byte resolver.
                let members = proxy_helpers::try_authorize_virtual_members_or_challenge(
                    &state.db, auth, repo.id, members,
                )
                .await?;
                let mut allowed = Vec::with_capacity(members.len());
                let mut blocked_response = None;
                for member in members {
                    if member.repo_type == crate::models::repository::RepositoryType::Remote
                        && member.age_gate_enabled
                    {
                        if let Err(resp) =
                            enforce_go_zip_age_gate(state, member.id, module, version).await
                        {
                            blocked_response = Some(resp);
                            continue;
                        }
                    }
                    allowed.push(member);
                }

                let upstream_path = build_go_upstream_path(module, version, "zip");
                // #4103: a member with scan-on-proxy on (stricter of virtual
                // and member policy) serves only through the inline gate. The
                // age-gated members excluded above stay excluded.
                if let Some(proxy) = state.proxy_service.as_deref() {
                    let zip = GoZipCoordinate {
                        module,
                        version,
                        serve_key: go_zip_serve_key(module, version),
                    };
                    if let Some(served) = serve_scanned_virtual_go_zip(
                        state,
                        proxy,
                        repo.id,
                        allowed.clone(),
                        &zip,
                        ctx,
                    )
                    .await
                    {
                        return match served {
                            // #5504: a walk that answers 503 because a member
                            // could not answer yields to the age refusal too.
                            Err(resp)
                                if resp.status() == StatusCode::NOT_FOUND
                                    || proxy_helpers::is_member_unavailable_response(&resp) =>
                            {
                                Err(blocked_response.unwrap_or(resp))
                            }
                            other => other,
                        };
                    }
                }

                let db = state.db.clone();
                let module_clone = module.to_string();
                let version_clone = version.to_string();
                // #5810: no member scans; the virtual's member-fallback policy.
                let fallback = proxy_helpers::virtual_member_fallback(&state.db, repo.id).await;
                // #6214: see the `.mod` walk.
                let no_fetch_urls = std::collections::HashMap::new();
                let result =
                    proxy_helpers::resolve_virtual_download_from_members_reporting_refusals(
                        &state.db,
                        allowed,
                        fallback,
                        state.proxy_service.as_deref(),
                        &upstream_path,
                        &no_fetch_urls,
                        Some(ctx),
                        |member_id, location| {
                            let db = db.clone();
                            let state = state.clone();
                            let name = module_clone.clone();
                            let ver = version_clone.clone();
                            async move {
                                proxy_helpers::local_fetch_by_name_version_and_suffix(
                                    &db, &state, member_id, &location, &name, &ver, "%.zip",
                                )
                                .await
                            }
                        },
                    )
                    .await;

                return match result {
                    Ok(fetched) => {
                        proxy_helpers::stream_fetch_result(fetched, "application/zip", None)
                    }
                    Err(err) => Err(blocked_response.unwrap_or(err)),
                };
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

    // #4514: a row a scanning Remote holds goes through the scan gate.
    let filename = format!("{}.zip", encode_module_path(version));
    let proxy_helpers::StoredRowBody { body: stream, scan } = proxy_helpers::open_stored_row(
        state,
        storage.as_ref(),
        &proxy_helpers::StoredRow {
            repo,
            filename: &filename,
            artifact_id: artifact.id,
            storage_key: &artifact.storage_key,
            size_bytes: artifact.size_bytes,
            is_head: ctx.is_head,
        },
        GoModuleZip { module, version },
    )
    .await?;

    // Record download
    crate::services::artifact_service::record_download(&state.db, artifact.id, ctx).await;

    Ok(proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/zip")
            .header(
                "Content-Disposition",
                build_go_zip_content_disposition(module, version),
            )
            .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
            .body(Body::from_stream(stream))
            .unwrap(),
    ))
}

// ---------------------------------------------------------------------------
// Scan-on-proxy for module zips (#4103, on the #4098 generic gate)
// ---------------------------------------------------------------------------

/// The canonical `(cache_key, scannable)` decision for a proxied module zip
/// (#4365 item 1): every `.zip` on this route is a package, cached under the
/// `{module}/@v/{version}.zip` path the streaming arm commits to.
fn go_zip_serve_key(module: &str, version: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::route_package_serve_key(&build_go_upstream_path(
        module, version, "zip",
    ))
}

/// The `module@version` one zip request asks for, as the route decoded it.
struct GoZipCoordinate<'a> {
    module: &'a str,
    version: &'a str,
    serve_key: crate::services::proxy_service::ProxyServeKey,
}

impl GoZipCoordinate<'_> {
    /// The file name the gate names the scan, the block body and the 423
    /// after: the request's last path segment.
    fn filename(&self) -> String {
        format!("{}.zip", encode_module_path(self.version))
    }
}

/// The Go half of the generic gate: a module zip must be the module the
/// request names (#4103).
struct GoModuleZip<'a> {
    module: &'a str,
    version: &'a str,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for GoModuleZip<'_> {
    const LABEL: &'static str = "go module zip";
    const CONTENT_TYPE: &'static str = "application/zip";

    fn requested(&self) -> String {
        format!("{}@{}", self.module, self.version)
    }

    fn identity(
        &self,
        _filename: &str,
        bytes: &Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        go_zip_identity(self.module, self.version, bytes)
    }
}

/// What a module zip says about itself (#4103). The module zip format puts
/// every file under `{module}@{version}/` (the `go` command refuses a zip
/// that does not), and a module's own `go.mod`, when it has one, declares
/// its path. A zip with an entry outside that prefix, or whose `go.mod`
/// names another module, is not the module the request names. A zip that
/// agrees is pinned as `module@version` (#4952), so the scanner grades the
/// requested module version itself as well as the `go.mod` requirements.
fn go_zip_identity(
    module: &str,
    version: &str,
    bytes: &Bytes,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
    match go_zip_mismatch(module, version, &mut std::io::Cursor::new(&bytes[..])) {
        Some(refusal) => refusal,
        None => ArchiveIdentity::coordinate_pinned(
            crate::services::scanner_service::ComponentEcosystem::Go,
            module,
            version,
        ),
    }
}

/// The pin an on-demand rescan of a file cached in a Go repository grades as
/// (#7574): the `module@version` its cache path names, when the bytes are that
/// module zip by the checks a pull runs, so the scan prepares and grades it
/// exactly as a pull does. `Ok(None)` for a cached file that is not a zip.
///
/// `Err` when the coordinate cannot be established, or the stored verdict was
/// graded as another one. The rescan is then inconclusive: an unpinned scan
/// would grade the module's `go.mod` requirements as installed packages.
pub(crate) fn rescan_go_zip_pin(
    path: &str,
    bytes: &Bytes,
    stored_pin: Option<&str>,
) -> Result<Option<crate::services::scanner_service::ExpectedComponent>, String> {
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
    if !path.to_ascii_lowercase().ends_with(".zip") {
        return Ok(None);
    }
    let Ok(GoProxyRequest::Zip { module, version }) = parse_path(path) else {
        return Err("the cached path names no module version".to_string());
    };
    if let Some(entry) = crate::services::archive_entry_paths::duplicated_entry_path(path, bytes) {
        return Err(format!("more than one entry at {entry}"));
    }
    match go_zip_identity(&module, &version, bytes) {
        ArchiveIdentity::Pinned(pin) => match stored_pin {
            Some(stored) if stored != pin.pin_identity() => {
                Err(format!("the stored verdict was graded as {stored}"))
            }
            _ => Ok(Some(pin)),
        },
        ArchiveIdentity::Disagrees(why) | ArchiveIdentity::Unreadable(why) => Err(why),
        ArchiveIdentity::ContentGraded => Err("the module zip has no pin".to_string()),
    }
}

/// How `zip` fails to be the module zip of `module@version`, or `None` when
/// it is one: a readable zip whose every entry is under `module@version/` and
/// whose `go.mod`, if it has one, declares `module`.
fn go_zip_mismatch<R: std::io::Read + std::io::Seek>(
    module: &str,
    version: &str,
    zip: &mut R,
) -> Option<crate::api::handlers::proxy_scan_archive::ArchiveIdentity> {
    use crate::api::handlers::proxy_scan_archive::{
        read_zip_entry_from, zip_entry_names_from, ArchiveIdentity,
    };
    let Some(names) = zip_entry_names_from(&mut *zip) else {
        return Some(ArchiveIdentity::Unreadable(
            "not a readable module zip".to_string(),
        ));
    };
    let prefix = format!("{module}@{version}/");
    if names.is_empty() {
        return Some(ArchiveIdentity::Unreadable("empty module zip".to_string()));
    }
    if let Some(stray) = names.iter().find(|n| !n.starts_with(&prefix)) {
        return Some(ArchiveIdentity::Disagrees(format!(
            "entry {stray:?} is not under {prefix}"
        )));
    }
    match read_zip_entry_from(zip, &format!("{prefix}go.mod")) {
        Err(e) => Some(ArchiveIdentity::Unreadable(e)),
        Ok(None) => None,
        Ok(Some(body)) => match go_mod_module_path(&body) {
            Some(declared) if declared == module => None,
            Some(declared) => Some(ArchiveIdentity::Disagrees(format!(
                "go.mod declares module {declared}"
            ))),
            None => Some(ArchiveIdentity::Unreadable(
                "go.mod declares no module path".to_string(),
            )),
        },
    }
}

/// Why a published `.zip` is not the module zip of `module@version` (#7409),
/// or `None` when it is. On top of [`go_zip_mismatch`] it holds the zip to
/// the path rules of Go's own `zip.CheckZip`: no entry path twice, also when
/// only the case differs, and no empty, `.` or `..` element or backslash
/// after the `module@version/` prefix. Only the central directory and the
/// `go.mod` are read, never the whole zip.
fn go_upload_zip_refusal<R: std::io::Read + std::io::Seek>(
    module: &str,
    version: &str,
    mut zip: R,
) -> Option<String> {
    use crate::api::handlers::proxy_scan_archive::{zip_entry_names_from, ArchiveIdentity};
    let refuse = |why: String| Some(format!("not a module zip for {module}@{version}: {why}"));
    if let Some(why) = crate::services::archive_entry_paths::zip_module_duplicate(&mut zip) {
        return refuse(why);
    }
    match go_zip_mismatch(module, version, &mut zip) {
        Some(ArchiveIdentity::Disagrees(why) | ArchiveIdentity::Unreadable(why)) => {
            return refuse(why)
        }
        Some(ArchiveIdentity::Pinned(_) | ArchiveIdentity::ContentGraded) | None => {}
    }
    let prefix = format!("{module}@{version}/");
    let mut folded = std::collections::HashMap::new();
    for name in zip_entry_names_from(&mut zip).unwrap_or_default() {
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() {
            continue;
        }
        if rest.contains('\\')
            || rest
                .split('/')
                .any(|e| e.is_empty() || e == "." || e == "..")
        {
            return refuse(format!(
                "entry {name:?} has an empty, . or .. path element or a backslash"
            ));
        }
        if let Some(other) = folded.insert(rest.to_lowercase(), name.clone()) {
            return refuse(format!(
                "entries {other:?} and {name:?} differ only in case"
            ));
        }
    }
    None
}

/// Why a published `.mod` is not the go.mod of `module` (#7409), or `None`
/// when it declares that module path.
fn go_upload_mod_refusal(module: &str, version: &str, body: &[u8]) -> Option<String> {
    let why = match go_mod_module_path(body) {
        Some(declared) if declared == module => return None,
        Some(declared) => format!("it declares module {declared}"),
        None => "it declares no module path".to_string(),
    };
    Some(format!("not a go.mod for {module}@{version}: {why}"))
}

/// Why the file an upload outside the goproxy routes stores at
/// `artifact_path` is not the module file the goproxy routes would serve it
/// as (#7409): a row named `module` at `version` ending in `.zip` is the
/// module zip, one ending in `.mod` its go.mod. `None` for every other row.
/// A body over Go's own limits (500 MiB for a zip, 16 MiB for a go.mod) is
/// refused before it is read, and a zip is read in place, not into memory.
pub(crate) async fn go_stored_file_refusal(
    artifact_path: &str,
    module: &str,
    version: Option<&str>,
    file: &std::path::Path,
) -> Option<String> {
    let version = version?;
    let zip = artifact_path.ends_with(".zip");
    if !zip && !artifact_path.ends_with(".mod") {
        return None;
    }
    let (module, version) = (module.to_string(), version.to_string());
    let file = file.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::fs::File::open(file)
            .map(std::io::BufReader::new)
            .and_then(|file| go_module_file_refusal(zip, &module, &version, file))
            .unwrap_or_else(|e| Some(format!("not a module file for {module}@{version}: {e}")))
    })
    .await
    .unwrap_or_else(|_| Some("module file check failed".to_string()))
}

/// [`go_stored_file_refusal`] for the opened `file`, a module zip when `zip`
/// and a go.mod otherwise.
fn go_module_file_refusal<R: std::io::Read + std::io::Seek>(
    zip: bool,
    module: &str,
    version: &str,
    mut file: R,
) -> std::io::Result<Option<String>> {
    use std::io::Read;
    const MAX_ZIP: u64 = 500 << 20;
    const MAX_MOD: u64 = 16 << 20;
    let max = if zip { MAX_ZIP } else { MAX_MOD };
    let size = file.seek(std::io::SeekFrom::End(0))?;
    if size > max {
        return Ok(Some(format!(
            "not a module file for {module}@{version}: {size} bytes is over Go's {max} byte limit"
        )));
    }
    file.rewind()?;
    if zip {
        return Ok(go_upload_zip_refusal(module, version, file));
    }
    let mut body = Vec::new();
    file.take(MAX_MOD).read_to_end(&mut body)?;
    Ok(go_upload_mod_refusal(module, version, &body))
}

/// The module path a `go.mod` declares: the first `module` directive, in
/// line or block form (`module (` on its own line, the path on the next),
/// with a trailing `//` comment and surrounding quotes removed.
fn go_mod_module_path(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let clean = |line: &str| {
        let value = line.split("//").next().unwrap_or(line).trim();
        value.trim_matches(|c| c == '"' || c == '`').to_string()
    };
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some(rest) = line.trim().strip_prefix("module") else {
            continue;
        };
        if !rest.starts_with([' ', '\t', '"', '`', '(']) {
            continue;
        }
        let value = clean(rest);
        if value == "(" {
            return lines
                .map(clean)
                .find(|l| !l.is_empty())
                .filter(|l| l != ")");
        }
        if !value.is_empty() {
            return Some(value);
        }
    }
    None
}

/// Inline scan-and-block for one module zip from one Remote repository
/// (#4103): the generic gate ([`proxy_helpers::serve_scanned_proxy_file`])
/// with the Go identity rule.
async fn serve_scanned_go_zip(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    zip: &GoZipCoordinate<'_>,
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let filename = zip.filename();
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: RepositoryFormat::Go,
        source_path: &zip.serve_key.cache_key,
        cache_path: &zip.serve_key.cache_key,
        filename: &filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind: GoModuleZip {
            module: zip.module,
            version: zip.version,
        },
        disposition: None,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The Virtual module-zip walk with scan-on-proxy (#4103): `None` when no
/// member scans (the caller keeps its resolver), otherwise the priority walk
/// with each scanning Remote member served through [`serve_scanned_go_zip`].
async fn serve_scanned_virtual_go_zip(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    virtual_id: uuid::Uuid,
    members: Vec<crate::models::repository::Repository>,
    zip: &GoZipCoordinate<'_>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Option<Result<Response, Response>> {
    let (module, version) = (zip.module, zip.version);
    let local_fetch = |member_id: uuid::Uuid, location: crate::storage::StorageLocation| async move {
        proxy_helpers::local_fetch_by_name_version_and_suffix(
            &state.db, state, member_id, &location, module, version, "%.zip",
        )
        .await
    };
    let no_fetch_urls = std::collections::HashMap::new();
    let runs = crate::api::handlers::proxy_scan_archive::UnscannedArchiveRuns {
        proxy,
        path: &zip.serve_key.cache_key,
        member_fetch_urls: &no_fetch_urls,
        local_fetch,
        default_content_type: "application/zip",
        disposition: None,
        ctx,
        report_refusals: true,
    };
    let scanned = |member: crate::models::repository::Repository, policy| async move {
        let upstream_url = member.upstream_url.clone().unwrap_or_default();
        let served = serve_scanned_go_zip(
            state,
            proxy,
            (member.id, &member.key, &upstream_url),
            zip,
            policy,
            ctx,
        )
        .await;
        scanned_member_refusal(state, member.id, &upstream_url, served).await
    };
    crate::api::handlers::proxy_scan_archive::walk_scanned_archive_members(
        state, virtual_id, members, runs, scanned,
    )
    .await
}

/// A scanning Remote member's failure in the Virtual module-zip walk, with a
/// refusal of the member's own credentials read as unavailable (#6214).
///
/// The scanned fetch renders its error without the refusal marker, so this
/// keys on what it does carry: a 5xx the shared classifier did not mark
/// unavailable is a permanent upstream answer (an upstream 401/403, an
/// authentication failure, another permanent 4xx); a 404/410 renders as 404
/// and a policy block as 403/409/423, so neither is touched. From a member
/// that carries credentials, that answer is unavailable, so a walk nothing
/// serves answers the retryable 503, not a 404 `go` falls through on.
async fn scanned_member_refusal(
    state: &SharedState,
    member_id: uuid::Uuid,
    upstream_url: &str,
    served: Result<Response, Response>,
) -> Result<Response, Response> {
    let resp = match served {
        Err(resp)
            if resp.status().is_server_error()
                && !proxy_helpers::is_member_unavailable_response(&resp) =>
        {
            resp
        }
        other => return other,
    };
    if proxy_helpers::is_credentialed_upstream_refusal(&state.db, member_id, upstream_url, true)
        .await
    {
        Err(proxy_helpers::member_unavailable_response())
    } else {
        Err(resp)
    }
}

// ---------------------------------------------------------------------------
// GET /@latest — Latest version info
// ---------------------------------------------------------------------------

async fn latest_version(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    module: &str,
) -> Result<Response, Response> {
    // The versions this repository holds, and for a virtual the ones its
    // non-Remote members hold, the rows `@v/list` collates. Each carries the
    // repository that holds it and the time `.info` reports for it.
    let mut holders = vec![repo.id];
    if repo.repo_type == RepositoryType::Virtual {
        holders.extend(
            proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id)
                .await?
                .into_iter()
                .filter(|m| m.repo_type != RepositoryType::Remote)
                .map(|m| m.id),
        );
    }
    let rows: Vec<(uuid::Uuid, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        r#"
        SELECT a.repository_id, a.version, MIN(a.created_at)
        FROM artifacts a
        WHERE a.repository_id = ANY($1)
          AND a.name = $2
          AND a.is_deleted = false
          AND a.version IS NOT NULL
        GROUP BY a.repository_id, a.version
        "#,
    )
    .bind(&holders)
    .bind(module)
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // Picked by semver (#7409), not by upload time.
    let local = go_latest(rows.iter().map(|(_, version, _)| version.as_str())).and_then(|best| {
        rows.iter()
            .filter(|(_, version, _)| version == best)
            .min_by_key(|(_, _, created_at)| *created_at)
    });

    // Only a virtual asks upstream when it holds a version itself: its Remote
    // members' latest may be higher, as their versions are in its `@v/list`.
    if local.is_none() || repo.repo_type == RepositoryType::Virtual {
        let upstream_path = build_go_upstream_latest_path(module);
        match fetch_go_metadata_with_source(state, auth, repo, &upstream_path).await {
            Ok(Some(source)) => {
                let outranks = |version: &str| match local {
                    Some((_, held, _)) => go_latest_rank(version) > go_latest_rank(held),
                    None => true,
                };
                match upstream_latest(state, module, source, outranks).await {
                    Ok(Some(response)) => return Ok(response),
                    Ok(None) => {}
                    Err(failure) if local.is_none() => return Err(failure),
                    // An upstream document this server cannot read does
                    // not hide what the virtual holds itself.
                    Err(_) => {}
                }
                if local.is_none() {
                    return Err(
                        (StatusCode::NOT_FOUND, "no latest version available").into_response()
                    );
                }
            }
            Ok(None) => {}
            // A member outage does not hide what the virtual holds itself.
            Err(failure) if local.is_none() => return Err(failure),
            Err(_) => {}
        }
    }

    let Some((holder, version, created_at)) = local else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("No versions found for module {}", module),
        )
            .into_response());
    };

    // Same policy for the local-rows arm: a remote repository's hydrated
    // artifact must not advertise a version its download gate withholds.
    if go_latest_version_is_blocked(state, *holder, module, version).await? {
        return Err((StatusCode::NOT_FOUND, "no latest version available").into_response());
    }

    let info = build_version_info_json(version, &format_go_timestamp(created_at));

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(info))
        .unwrap())
}

/// The upstream's `@latest` document as the response, or `None` when it names
/// no version, a version the age gate withholds, or one `outranks` turns down.
async fn upstream_latest(
    state: &SharedState,
    module: &str,
    (source_repo_id, content, content_encoding, stale_since): GoMetadataSource,
    outranks: impl Fn(&str) -> bool,
) -> Result<Option<Response>, Response> {
    // Parse a DECODED copy for the age gate (#3280): a coded upstream body
    // used to fail `from_slice` here and 404 the endpoint for exactly the
    // coded-upstream population.
    let decoded = decode_go_metadata_body(&content, content_encoding.as_deref())?;
    // Gate the advertised version: a blocked (or unparseable) "latest" is
    // withheld as 404 so the client re-resolves from the filtered version
    // list instead of learning about — and then failing on — a version this
    // repository will not serve.
    let json: Option<serde_json::Value> = serde_json::from_slice(&decoded).ok();
    let version = json
        .as_ref()
        .and_then(|j| j.get("Version"))
        .and_then(|v| v.as_str());
    let Some(version) = version.filter(|v| outranks(v)) else {
        return Ok(None);
    };
    // The publisher controls Time. Only the public index can date this release.
    if go_latest_version_is_blocked(state, source_repo_id, module, version).await? {
        return Ok(None);
    }
    // The response body is the upstream's bytes VERBATIM (the decoded copy
    // above was for gating only), so the upstream coding is re-declared when
    // present (RFC 9110 §8.4, #3280).
    Ok(Some(proxy_helpers::forward_verbatim_metadata(
        content,
        None,
        "application/json",
        content_encoding,
        stale_since,
    )))
}

// ---------------------------------------------------------------------------
// PUT /@v/{version}.zip — Upload module zip
// ---------------------------------------------------------------------------

async fn upload_zip(
    state: &SharedState,
    repo: &RepoInfo,
    module: &str,
    version: &str,
    user_id: uuid::Uuid,
    body: Bytes,
    enqueue_sync_tasks: bool,
) -> Result<Response, Response> {
    let artifact_path = build_go_zip_artifact_path(module, version);

    // Check for duplicate
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND name = $2 AND version = $3 AND path LIKE '%.zip' AND is_deleted = false",
        repo.id,
        module,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        crate::api::handlers::db_err(e)
    })?;

    if existing.is_some() {
        return Err((
            StatusCode::CONFLICT,
            format!("Module zip {}@{} already exists", module, version),
        )
            .into_response());
    }

    if let Some(refusal) = go_upload_zip_refusal(module, version, std::io::Cursor::new(&body[..])) {
        return Err((StatusCode::BAD_REQUEST, refusal).into_response());
    }

    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let checksum = format!("{:x}", hasher.finalize());

    let size_bytes = body.len() as i64;
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        size_bytes,
    )
    .await?;

    // A deleted release comes back with the same bytes only (#4812)
    super::cleanup_soft_deleted_artifact_checked(
        &state.db,
        &RepositoryFormat::Go,
        repo.id,
        &artifact_path,
        &checksum,
    )
    .await
    .map_err(IntoResponse::into_response)?;
    let storage_key = go_storage_key(
        crate::storage::StorageKeyScheme::from_env(),
        &repo.storage_backend,
        repo.id,
        &artifact_path,
    );
    proxy_helpers::guard_cross_repo_write(state, repo.id, &repo.storage_backend, &storage_key)
        .await?;

    // Store the file
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    storage
        .put(&storage_key, body)
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    // Insert artifact record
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
        module,
        version,
        size_bytes,
        checksum,
        "application/zip",
        storage_key,
        user_id,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Store metadata
    let metadata = build_go_artifact_metadata(module, version, "zip");

    sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'go', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        metadata,
    )
    .execute(&mut *tx)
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

    // Surface the module on the Packages page (#3659), keyed on the Go module
    // path and version. Registered from the `.zip` (the module distribution)
    // only; the sibling `.mod` upload is a sidecar of the same coordinates.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "go",
        module,
        version,
        size_bytes,
        &checksum,
        None,
    )
    .await;

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    if enqueue_sync_tasks {
        crate::services::peer_instance_service::PeerInstanceService::new(state.db.clone())
            .queue_push_sync_tasks(&crate::services::peer_instance_service::PublishedArtifact {
                id: artifact_id,
                repository_id: repo.id,
                path: &artifact_path,
                size_bytes,
                created_at: chrono::Utc::now(),
            })
            .await;
    }

    info!("Go module upload: {}@{} (zip)", module, version);

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::from("Created"))
        .unwrap())
}

// ---------------------------------------------------------------------------
// PUT /@v/{version}.mod — Upload go.mod
// ---------------------------------------------------------------------------

async fn upload_mod(
    state: &SharedState,
    repo: &RepoInfo,
    module: &str,
    version: &str,
    user_id: uuid::Uuid,
    body: Bytes,
    enqueue_sync_tasks: bool,
) -> Result<Response, Response> {
    let artifact_path = build_go_mod_artifact_path(module, version);

    // Check for duplicate
    let existing = sqlx::query_scalar!(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND name = $2 AND version = $3 AND path LIKE '%.mod' AND is_deleted = false",
        repo.id,
        module,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        crate::api::handlers::db_err(e)
    })?;

    if existing.is_some() {
        return Err((
            StatusCode::CONFLICT,
            format!("go.mod for {}@{} already exists", module, version),
        )
            .into_response());
    }

    if let Some(refusal) = go_upload_mod_refusal(module, version, &body) {
        return Err((StatusCode::BAD_REQUEST, refusal).into_response());
    }

    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let checksum = format!("{:x}", hasher.finalize());

    let size_bytes = body.len() as i64;
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        size_bytes,
    )
    .await?;

    // A deleted release comes back with the same bytes only (#4812)
    super::cleanup_soft_deleted_artifact_checked(
        &state.db,
        &RepositoryFormat::Go,
        repo.id,
        &artifact_path,
        &checksum,
    )
    .await
    .map_err(IntoResponse::into_response)?;
    let storage_key = go_storage_key(
        crate::storage::StorageKeyScheme::from_env(),
        &repo.storage_backend,
        repo.id,
        &artifact_path,
    );
    proxy_helpers::guard_cross_repo_write(state, repo.id, &repo.storage_backend, &storage_key)
        .await?;

    // Store the file
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    storage
        .put(&storage_key, body)
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    // Insert artifact record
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
        module,
        version,
        size_bytes,
        checksum,
        "text/plain",
        storage_key,
        user_id,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Store metadata
    let metadata = build_go_artifact_metadata(module, version, "mod");

    sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'go', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        metadata,
    )
    .execute(&mut *tx)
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

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    if enqueue_sync_tasks {
        crate::services::peer_instance_service::PeerInstanceService::new(state.db.clone())
            .queue_push_sync_tasks(&crate::services::peer_instance_service::PublishedArtifact {
                id: artifact_id,
                repository_id: repo.id,
                path: &artifact_path,
                size_bytes,
                created_at: chrono::Utc::now(),
            })
            .await;
    }

    info!("Go module upload: {}@{} (go.mod)", module, version);

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::from("Created"))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Path/JSON builders (single source of truth; unit tests pin these against
// hardcoded literals so a format change here fails the tests — #2657)
// ---------------------------------------------------------------------------

/// Build a version info JSON string (used by .info and @latest endpoints).
fn build_version_info_json(version: &str, time_str: &str) -> String {
    serde_json::json!({
        "Version": version,
        "Time": time_str,
    })
    .to_string()
}

/// Format a chrono DateTime into Go-compatible timestamp string.
fn format_go_timestamp(dt: &chrono::DateTime<chrono::Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Build a `@v/list` document from a vec of optional version strings.
fn build_version_list(versions: &[Option<String>]) -> String {
    render_version_list(versions.iter().flatten().cloned())
}

/// Build the artifact path for a Go module zip.
fn build_go_zip_artifact_path(module: &str, version: &str) -> String {
    let encoded_module = encode_module_path(module);
    format!("{}/{}/{}.zip", encoded_module, version, version)
}

/// The storage key a hosted module file (zip or go.mod) at `artifact_path`
/// is written to.
///
/// On a shared cloud namespace (S3/GCS/Azure) this is the repo-scoped
/// `go/{repository_id}/{artifact_path}` of the #2624 scheme, so two
/// repositories holding the same module version write two objects; the flat
/// `go/{artifact_path}` key they used to share made the second repository's
/// upload fail the cross-repository write guard with 409 (#5662). Filesystem
/// backends and `STORAGE_KEY_SCHEME=flat` keep the flat key. Existing files
/// keep serving: every read resolves the `storage_key` its row recorded.
fn go_storage_key(
    scheme: crate::storage::StorageKeyScheme,
    storage_backend: &str,
    repo_id: uuid::Uuid,
    artifact_path: &str,
) -> String {
    scheme.write_key(storage_backend, "go", repo_id, artifact_path)
}

/// Build the artifact path for a Go go.mod file.
fn build_go_mod_artifact_path(module: &str, version: &str) -> String {
    let encoded_module = encode_module_path(module);
    format!("{}/{}/go.mod", encoded_module, version)
}

/// Build Go module metadata JSON for storage.
fn build_go_artifact_metadata(module: &str, version: &str, file_type: &str) -> serde_json::Value {
    serde_json::json!({
        "module": module,
        "version": version,
        "type": file_type,
    })
}

/// Build Content-Disposition header for Go zip downloads.
fn build_go_zip_content_disposition(module: &str, version: &str) -> String {
    format!(
        "attachment; filename=\"{}@{}.zip\"",
        encode_module_path(module),
        version
    )
}

/// Build the upstream path for a Go module request (used by remote/virtual repos).
fn build_go_upstream_path(module: &str, version: &str, ext: &str) -> String {
    let encoded_module = encode_module_path(module);
    let encoded_version = encode_module_path(version);
    format!("{}/@v/{}.{}", encoded_module, encoded_version, ext)
}

/// Build the upstream path for a Go module version-list request.
fn build_go_upstream_list_path(module: &str) -> String {
    let encoded = encode_module_path(module);
    format!("{}/@v/list", encoded)
}

/// Build the upstream path for a Go module @latest request.
fn build_go_upstream_latest_path(module: &str) -> String {
    let encoded = encode_module_path(module);
    format!("{}/@latest", encoded)
}

/// A module zip for `module@version`: a go.mod and one source file carrying
/// `text`, so a different `text` gives different bytes.
#[cfg(test)]
mod test_zip {
    use super::*;

    pub(super) fn test_module_zip(module: &str, version: &str, text: &str) -> Bytes {
        let prefix = format!("{module}@{version}");
        Bytes::from(
            crate::services::archive_entry_paths::test_support::zip_with(&[
                (
                    &format!("{prefix}/go.mod"),
                    format!("module {module}\n").as_bytes(),
                ),
                (
                    &format!("{prefix}/x.go"),
                    format!("package x // {text}\n").as_bytes(),
                ),
            ]),
        )
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    #[test]
    fn parse_version_list_trims_and_drops_blank_lines() {
        assert_eq!(
            parse_version_list("v1.0.0\n  v1.1.0 \n\nv2.0.0\n"),
            vec!["v1.0.0", "v1.1.0", "v2.0.0"]
        );
        assert!(parse_version_list("").is_empty());
    }

    #[test]
    fn filter_version_list_preserves_order_of_survivors() {
        let blocked: std::collections::HashSet<String> =
            ["v1.1.0".to_string()].into_iter().collect();
        assert_eq!(
            filter_version_list("v1.0.0\nv1.1.0\nv2.0.0", &blocked),
            "v1.0.0\nv2.0.0"
        );
        assert_eq!(
            filter_version_list("v1.1.0", &blocked),
            "",
            "a fully blocked list is empty, not absent"
        );
    }

    /// End-to-end Go age-gate slice (#2264): a gated `first_seen` remote repo
    /// filters young versions from `@v/list`, withholds a young `@latest` as
    /// 404 (the client then resolves from the filtered list), and blocks the
    /// `.zip` download with the structured 451 — then serves all three once
    /// the observations age past the threshold. `.info` stays readable
    /// throughout (version-addressed metadata, deliberately ungated).
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: buffering response bodies in test assertions is not an artifact path (#1608)
    #[tokio::test]
    async fn go_age_gate_filters_list_latest_and_blocks_zip_db() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let module = "example.com/gated";
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@v/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string("v1.0.0\nv1.1.0"))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@latest")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "Version": "v1.1.0",
                "Time": "2020-01-01T00:00:00Z",
            })))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@v/v1.1.0.zip")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"zip-bytes".to_vec()))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@v/v1.1.0.info")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "Version": "v1.1.0",
                "Time": "2020-01-01T00:00:00Z",
            })))
            .mount(&upstream)
            .await;

        sqlx::query(
            "UPDATE repositories SET upstream_url = $1, age_gate_enabled = true, \
             age_gate_min_age_days = 30, age_gate_mode = 'first_seen' WHERE id = $2",
        )
        .bind(upstream.uri())
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("configure gated go repo");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage_path.as_str());
        let state =
            tdh::build_state_with_proxy_and_age_gate(fx.pool.clone(), storage_path.as_str(), proxy);
        let mut repo = fx.repo_info("remote", Some(&upstream.uri()));
        // The struct pre-screens; the gate re-resolves policy from the row
        // updated above, so both must agree the gate is on.
        repo.format = "go".to_string();
        repo.age_gate_enabled = true;
        repo.age_gate_min_age_days = 30;
        repo.age_gate_mode = "first_seen".to_string();

        async fn body_string(response: Response) -> String {
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .expect("read body");
            String::from_utf8_lossy(&bytes).into_owned()
        }

        // First sight: the upstream-served list is the existence evidence,
        // both versions are observed and withheld.
        let listed = list_versions(&state, None, &repo, module)
            .await
            .expect("list must succeed");
        assert_eq!(body_string(listed).await, "", "young versions are withheld");
        let observations: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM age_gate_version_observations WHERE repository_id = $1",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("count observations");
        assert_eq!(observations, 2, "listing observes every advertised version");

        // Young @latest is withheld as 404 (client falls back to the list).
        let err = latest_version(&state, None, &repo, module)
            .await
            .expect_err("young latest must be withheld");
        assert_eq!(err.status(), StatusCode::NOT_FOUND);

        // Seed an older cached version so the shared seam returns an LKG
        // outcome. Go deliberately does not substitute it, but its terminal
        // 451 must still carry the real review id from that outcome.
        let lkg_id = tdh::seed_artifact(
            &state,
            &fx.pool,
            &repo,
            &format!("go/{module}/v0.9.0.zip"),
            &format!("{module}/v0.9.0/v0.9.0.zip"),
            module,
            "v0.9.0",
            "application/zip",
            bytes::Bytes::from_static(b"PK\x03\x04 old-lkg"),
            fx.user_id,
        )
        .await;

        // The requested artifact itself blocks with the structured 451.
        let ctx = Default::default();
        let err = download_zip(
            &state,
            tdh::admin_auth_ext().as_ref(),
            &repo,
            module,
            "v1.1.0",
            &ctx,
        )
        .await
        .expect_err("young zip must block");
        assert_eq!(err.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        let blocked: serde_json::Value =
            serde_json::from_str(&body_string(err).await).expect("451 JSON body");
        let review_id = blocked["review_id"]
            .as_str()
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
            .expect("real review id");
        assert_ne!(review_id, uuid::Uuid::nil());
        // #7393: the substitution-less 451 names the review state and the age
        // the gate decided on, like a block with no last-known-good.
        assert_eq!(blocked["status"], "pending", "{blocked}");
        assert_eq!(blocked["requested_age_days"], 0, "{blocked}");
        assert_eq!(
            blocked["message"],
            "Package version is younger than the configured age threshold and is pending review"
        );
        sqlx::query("DELETE FROM artifacts WHERE id = $1")
            .bind(lkg_id)
            .execute(&fx.pool)
            .await
            .expect("remove temporary LKG fixture");

        // Version-addressed metadata stays readable while the zip is gated.
        let info = version_info(&state, None, &repo, module, "v1.1.0")
            .await
            .expect(".info is metadata and passes");
        assert_eq!(info.status(), StatusCode::OK);

        // Age the observations: list, latest, and zip all serve.
        sqlx::query(
            "UPDATE age_gate_version_observations SET first_seen_at = NOW() - INTERVAL '90 days' \
             WHERE repository_id = $1",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("backdate observations");

        let listed = list_versions(&state, None, &repo, module)
            .await
            .expect("aged list must succeed");
        assert_eq!(body_string(listed).await, "v1.0.0\nv1.1.0");
        let latest = latest_version(&state, None, &repo, module)
            .await
            .expect("aged latest must serve");
        let latest_body = body_string(latest).await;
        assert!(latest_body.contains("v1.1.0"), "got {latest_body}");
        let zip = download_zip(
            &state,
            tdh::admin_auth_ext().as_ref(),
            &repo,
            module,
            "v1.1.0",
            &ctx,
        )
        .await
        .expect("aged zip must serve");
        assert_eq!(zip.status(), StatusCode::OK);

        tdh::cleanup(&fx.pool, fx.repo_id, fx.user_id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);
    }

    #[tokio::test]
    async fn empty_filtered_local_list_cannot_probe_again_on_upstream_fallback() {
        use crate::services::age_gate_service::upstream_fingerprint;
        use crate::services::upstream_mode::{save_upstream_mode, UpstreamMode};

        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        let upstream = "https://proxy.golang.org";
        sqlx::query(
            "UPDATE repositories SET upstream_url = $1, age_gate_enabled = true,
            age_gate_min_age_days = 7, age_gate_mode = 'upstream_publish_time' WHERE id = $2",
        )
        .bind(upstream)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .unwrap();
        // Keep this test offline. The failed-at field records each probe
        // attempt even when the proxy refuses it before contacting the mirror.
        save_upstream_mode(&fx.pool, fx.repo_id, UpstreamMode::CacheOnly)
            .await
            .unwrap();
        let storage = fx.storage_dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage);
        let module = "example.org/list-budget";
        let list = build_go_upstream_list_path(module);
        proxy
            .cache_bytes_for_test(fx.repo_id, &fx.repo_key, &list, b"v1.0.0\nv2.0.0\n")
            .await
            .unwrap();
        let state = tdh::build_state_with_proxy_and_age_gate(fx.pool.clone(), storage, proxy);
        let repo = tdh::make_repo_info(
            fx.repo_id,
            &fx.repo_key,
            &fx.storage_dir,
            "remote",
            Some(upstream),
        );
        let path = build_go_zip_artifact_path(module, "v1.0.0");
        tdh::seed_artifact(
            &state,
            &fx.pool,
            &repo,
            &format!("go/{path}"),
            &path,
            module,
            "v1.0.0",
            "application/zip",
            test_zip::test_module_zip(module, "v1.0.0", "test"),
            fx.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO age_gate_version_observations
            (repository_id, upstream_fingerprint, package_name, package_version)
            VALUES ($1, $2, $3, 'v1.0.0'), ($1, $2, $3, 'v2.0.0')",
        )
        .bind(fx.repo_id)
        .bind(upstream_fingerprint(Some(upstream)))
        .bind(module)
        .execute(&fx.pool)
        .await
        .unwrap();

        let app = tdh::router_anon(router(), state);
        let (status, body) = tdh::send(app, tdh::get(format!("/{}/{list}", fx.repo_key))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
        // Both versions were evaluated, but only the local one used a probe.
        let reviewed: i64 =
            sqlx::query_scalar("SELECT count(*) FROM age_gate_reviews WHERE repository_id = $1")
                .bind(fx.repo_id)
                .fetch_one(&fx.pool)
                .await
                .unwrap();
        assert_eq!(reviewed, 2);
        let attempted: Vec<String> = sqlx::query_scalar(
            "SELECT package_version FROM age_gate_version_observations
            WHERE repository_id = $1 AND go_zip_probe_failed_at IS NOT NULL",
        )
        .bind(fx.repo_id)
        .fetch_all(&fx.pool)
        .await
        .unwrap();
        assert_eq!(attempted, ["v1.0.0"]);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn public_go_index_gates_zip_and_list_without_upstream_info_db() {
        use crate::services::upstream_mode::{save_upstream_mode, UpstreamMode};

        let Some(pool) = crate::testing::try_pool_with(1).await else {
            return;
        };
        // Keep the index window isolated from concurrent tests and workers.
        sqlx::query(
            "CREATE TEMP TABLE go_module_index_window (LIKE public.go_module_index_window INCLUDING ALL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TEMP TABLE go_module_index (LIKE public.go_module_index INCLUDING ALL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO go_module_index_window (covered_from, through_at)
             VALUES (now() - interval '31 days', now() - interval '1 minute')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let upstream = "https://proxy.golang.org";
        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "remote", "go").await;
        let (user_id, _) = tdh::create_user(&pool).await;
        sqlx::query(
            "UPDATE repositories SET upstream_url = $1, age_gate_enabled = true,
             age_gate_min_age_days = 30, age_gate_mode = 'upstream_publish_time' WHERE id = $2",
        )
        .bind(upstream)
        .bind(repo_id)
        .execute(&pool)
        .await
        .unwrap();
        save_upstream_mode(&pool, repo_id, UpstreamMode::CacheOnly)
            .await
            .unwrap();
        let storage_path = dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), storage_path);
        let state = tdh::build_state_with_proxy_and_age_gate(pool.clone(), storage_path, proxy);
        let repo = tdh::make_repo_info(repo_id, &repo_key, &dir, "remote", Some(upstream));

        let module = "example.com/Module";
        let mature = "v1.0.0-RC1";
        let fresh = "v1.0.0";
        sqlx::query(
            "INSERT INTO go_module_index (module_path, version, indexed_at)
             VALUES ($1, $2, now() - interval '30 days 12 hours'),
                    ($1, $3, now() - interval '1 hour')",
        )
        .bind(module)
        .bind(mature)
        .bind(fresh)
        .execute(&pool)
        .await
        .unwrap();
        let mature_zip = test_zip::test_module_zip(module, mature, "mature");
        for (version, content) in [
            (mature, mature_zip.clone()),
            (fresh, test_zip::test_module_zip(module, fresh, "fresh")),
        ] {
            let artifact_path = build_go_zip_artifact_path(module, version);
            tdh::seed_artifact(
                &state,
                &pool,
                &repo,
                &format!("go/{artifact_path}"),
                &artifact_path,
                module,
                version,
                "application/zip",
                content,
                user_id,
            )
            .await;
        }

        let model = proxy_helpers::build_remote_repo_with_format(
            repo_id,
            &repo_key,
            upstream,
            RepositoryFormat::Go,
        );
        for invalid in [
            "example.com/!module!/@v/v1.0.0-!r!c1.zip",
            "example.com/!module/@v/v1.0.0-!r!c!1.zip",
            "example.com/Module/@v/v1.0.0-RC1.zip",
        ] {
            assert!(
                generic_route_age_gate(&state, &model, invalid)
                    .await
                    .is_none(),
                "{invalid}"
            );
        }
        let params = crate::services::age_gate_service::resolve_repo_params(&pool, repo_id)
            .await
            .unwrap();
        assert!(!go_version_exists_upstream(&state, &params, module, mature).await);
        let observed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM age_gate_version_observations WHERE repository_id = $1",
        )
        .bind(repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(observed, 0);

        let app = tdh::router_anon(router(), state.clone());
        let get =
            |relative: String| tdh::send(app.clone(), tdh::get(format!("/{repo_key}/{relative}")));
        // Axum decodes the percent-encoded bang before parsing Go's case escape.
        let mature_path = build_go_upstream_path(module, mature, "zip");
        let (status, body) = get(mature_path.replace('!', "%21")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, mature_zip);

        // Give the listing the same starting state as the ZIP request.
        sqlx::query("DELETE FROM age_gate_version_observations WHERE repository_id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .unwrap();
        let (status, body) = get(build_go_upstream_list_path(module)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], mature.as_bytes());
        assert!(matches!(
            generic_route_age_gate(&state, &model, &mature_path).await,
            Some(Ok(proxy_helpers::AgeGateOutcome::Allowed))
        ));

        let (status, _) = get(build_go_upstream_path(module, fresh, "zip")).await;
        assert_eq!(status, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_conflict_is_not_reported_as_a_missing_module() {
        let resp = (
            StatusCode::CONFLICT,
            "Artifact is quarantined and pending security review",
        )
            .into_response();
        let surfaced = upstream_failure(resp).expect("a hold must stay a hold");
        assert_eq!(surfaced.status(), StatusCode::CONFLICT);
    }

    /// A Go Remote under the Package Age Policy (#7052): newly fetched
    /// `.info`, `@v/list` and `@latest` are cached with no hold, the `.mod`
    /// and `.zip` of a young version answer 409, and the same version is
    /// served once those holds are released.
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: buffering response bodies in test assertions is not an artifact path (#1608)
    #[tokio::test]
    async fn go_remote_quarantine_serves_metadata_and_holds_young_mod_and_zip_db() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;

        let module = "example.com/held";
        let version = "v1.2.3";
        let zip_body = b"PK\x03\x04 young module zip".to_vec();
        let young = chrono::Utc::now()
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let info_json = serde_json::json!({
            "Version": version,
            "Time": chrono::Utc::now().to_rfc3339(),
        });

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@v/list")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!("{version}\n")))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@latest")))
            .respond_with(ResponseTemplate::new(200).set_body_json(info_json.clone()))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@v/{version}.info")))
            .respond_with(ResponseTemplate::new(200).set_body_json(info_json))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@v/{version}.mod")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("last-modified", young.as_str())
                    .set_body_string("module example.com/held\n"),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{module}/@v/{version}.zip")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("last-modified", young.as_str())
                    .set_body_bytes(zip_body.clone()),
            )
            .mount(&upstream)
            .await;

        let (state, cache_dir) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        tdh::enable_proxy_quarantine(&fx.pool, fx.repo_id, 60).await;

        let get = |suffix: String| {
            let state = state.clone();
            let repo_key = fx.repo_key.clone();
            async move {
                tdh::send(
                    tdh::router_anon(super::router(), state),
                    tdh::get(format!("/{repo_key}/{suffix}")),
                )
                .await
            }
        };

        let metadata = [
            format!("{module}/@v/list"),
            format!("{module}/@latest"),
            format!("{module}/@v/{version}.info"),
        ];
        for cache_path in &metadata {
            let (status, body) = get(cache_path.clone()).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{cache_path} must be served under the Package Age Policy"
            );
            if cache_path.ends_with("/@latest") {
                let latest = String::from_utf8_lossy(&body);
                assert!(
                    latest.contains(version),
                    "@latest must still name the young version, got {latest}"
                );
            }
            let hold: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "SELECT quarantine_until FROM proxy_cache_artifacts \
                 WHERE repository_id = $1 AND path = $2",
            )
            .bind(fx.repo_id)
            .bind(cache_path)
            .fetch_one(&fx.pool)
            .await
            .unwrap_or_else(|e| panic!("{cache_path} must be cached: {e}"));
            assert!(
                hold.is_none(),
                "{cache_path} is a Go protocol listing and must be cached with no hold, got {hold:?}"
            );
        }

        let held = [
            format!("{module}/@v/{version}.mod"),
            format!("{module}/@v/{version}.zip"),
        ];
        for cache_path in &held {
            let (status, _) = get(cache_path.clone()).await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "{cache_path} of a young version must stay under the hold"
            );
        }

        let proxy = state
            .proxy_service
            .as_ref()
            .expect("rewire_remote_proxy installs a proxy service");
        for cache_path in &held {
            let sidecar = tdh::proxy_sidecar_path(cache_dir.path(), &fx.repo_key, cache_path);
            tdh::await_proxy_sidecar(&sidecar).await;
            proxy
                .release_quarantined_cache_entry(fx.repo_id, cache_path)
                .await
                .unwrap_or_else(|e| panic!("release {cache_path}: {e}"));
        }

        let (status, served_mod) = get(format!("{module}/@v/{version}.mod")).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "released .mod of the young version must serve"
        );
        assert_eq!(
            String::from_utf8_lossy(&served_mod),
            "module example.com/held\n"
        );
        let (status, served_zip) = get(format!("{module}/@v/{version}.zip")).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "released .zip of the young version must serve"
        );
        assert_eq!(&served_zip[..], &zip_body[..]);

        crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);
        fx.teardown().await;
    }

    #[test]
    fn test_decode_module_path() {
        assert_eq!(
            decode_module_path("github.com/!azure/go-sdk").unwrap(),
            "github.com/Azure/go-sdk"
        );
        assert_eq!(
            decode_module_path("github.com/user/repo").unwrap(),
            "github.com/user/repo"
        );
        assert_eq!(
            decode_module_path("github.com/!big!corp/!my!lib").unwrap(),
            "github.com/BigCorp/MyLib"
        );
    }

    #[test]
    fn test_encode_module_path() {
        assert_eq!(
            encode_module_path("github.com/Azure/go-sdk"),
            "github.com/!azure/go-sdk"
        );
        assert_eq!(
            encode_module_path("github.com/user/repo"),
            "github.com/user/repo"
        );
    }

    #[test]
    fn test_parse_path_list() {
        let req = parse_path("github.com/user/repo/@v/list").unwrap();
        match req {
            GoProxyRequest::List { module } => {
                assert_eq!(module, "github.com/user/repo");
            }
            _ => panic!("Expected List"),
        }
    }

    #[test]
    fn test_parse_path_info() {
        let req = parse_path("github.com/user/repo/@v/v1.0.0.info").unwrap();
        match req {
            GoProxyRequest::Info { module, version } => {
                assert_eq!(module, "github.com/user/repo");
                assert_eq!(version, "v1.0.0");
            }
            _ => panic!("Expected Info"),
        }
    }

    #[test]
    fn test_parse_path_mod() {
        let req = parse_path("github.com/user/repo/@v/v1.0.0.mod").unwrap();
        match req {
            GoProxyRequest::Mod { module, version } => {
                assert_eq!(module, "github.com/user/repo");
                assert_eq!(version, "v1.0.0");
            }
            _ => panic!("Expected Mod"),
        }
    }

    #[test]
    fn test_parse_path_zip() {
        let req = parse_path("github.com/user/repo/@v/v1.0.0.zip").unwrap();
        match req {
            GoProxyRequest::Zip { module, version } => {
                assert_eq!(module, "github.com/user/repo");
                assert_eq!(version, "v1.0.0");
            }
            _ => panic!("Expected Zip"),
        }
    }

    #[test]
    fn test_parse_path_latest() {
        let req = parse_path("github.com/user/repo/@latest").unwrap();
        match req {
            GoProxyRequest::Latest { module } => {
                assert_eq!(module, "github.com/user/repo");
            }
            _ => panic!("Expected Latest"),
        }
    }

    #[test]
    fn test_parse_path_with_leading_slash() {
        let req = parse_path("/github.com/user/repo/@v/list").unwrap();
        match req {
            GoProxyRequest::List { module } => {
                assert_eq!(module, "github.com/user/repo");
            }
            _ => panic!("Expected List"),
        }
    }

    #[test]
    fn test_parse_path_encoded_module() {
        let req = parse_path("github.com/!azure/go-sdk/@v/v2.0.0.info").unwrap();
        match req {
            GoProxyRequest::Info { module, version } => {
                assert_eq!(module, "github.com/Azure/go-sdk");
                assert_eq!(version, "v2.0.0");
            }
            _ => panic!("Expected Info"),
        }
    }

    #[test]
    fn go_paths_reject_malformed_case_escapes() {
        for invalid in ["!", "!1", "!!a", "!A", "!é", "!/segment"] {
            for operation in ["@v/list", "@latest", "@v/v1.0.0.zip"] {
                let path = format!("example.com/mod{invalid}/{operation}");
                assert!(
                    matches!(parse_path(&path), Err(e) if e.status() == StatusCode::BAD_REQUEST),
                    "{path}"
                );
            }
            for extension in ["zip", "info", "mod"] {
                let path = format!("example.com/mod/@v/v1.0.0{invalid}.{extension}");
                assert!(
                    matches!(parse_path(&path), Err(e) if e.status() == StatusCode::BAD_REQUEST),
                    "{path}"
                );
            }
        }
    }

    #[test]
    fn go_paths_resolve_valid_case_spellings_to_one_coordinate() {
        let canonical = "example.com/!module/@v/v1.0.0-!r!c1+incompatible.zip";
        for path in [
            canonical,
            "example.com/Module/@v/v1.0.0-RC1+incompatible.zip",
        ] {
            let GoProxyRequest::Zip { module, version } = parse_path(path).unwrap() else {
                panic!("expected a zip request");
            };
            assert_eq!(module, "example.com/Module");
            assert_eq!(version, "v1.0.0-RC1+incompatible");
            assert_eq!(build_go_upstream_path(&module, &version, "zip"), canonical);
        }
    }

    #[test]
    fn test_parse_path_invalid() {
        assert!(parse_path("github.com/user/repo/invalid").is_err());
    }

    #[test]
    fn test_handle_put_rejects_traversal_in_decoded_path() {
        // GHSA-vcq6-8hxw-4q67: `PUT .../@v/v1.0.0%2f..%2f..%2fx.zip` reached
        // handle_put already percent-decoded (`v1.0.0/../../x.zip`) and stored
        // under a traversal path on 1.9.0. handle_put now runs the decoded
        // capture through validate_artifact_path before parse_path.
        for decoded in [
            "example.com/valid/@v/v1.0.0/../../x.zip",
            "example.com/valid/@v/../v1.0.0.zip",
            "../evil/@v/v1.0.0.zip",
            "example.com/valid/@v/v1.0.0%2f..%2f..%2fx.zip",
        ] {
            assert!(
                crate::services::upload_service::validate_artifact_path(decoded).is_err(),
                "decoded PUT path {decoded:?} must be rejected"
            );
        }
        assert!(crate::services::upload_service::validate_artifact_path(
            "example.com/valid/@v/v1.0.0.zip"
        )
        .is_ok());
    }

    // -----------------------------------------------------------------------
    // sumdb path parsing
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_sumdb_lookup() {
        let req = parse_path("sumdb/sum.golang.org/lookup/golang.org/x/text@v0.14.0").unwrap();
        match req {
            GoProxyRequest::SumDb { host, path } => {
                assert_eq!(host, "sum.golang.org");
                assert_eq!(path, "lookup/golang.org/x/text@v0.14.0");
            }
            _ => panic!("Expected SumDb"),
        }
    }

    #[test]
    fn test_parse_sumdb_tile() {
        let req = parse_path("sumdb/sum.golang.org/tile/8/0/000").unwrap();
        match req {
            GoProxyRequest::SumDb { host, path } => {
                assert_eq!(host, "sum.golang.org");
                assert_eq!(path, "tile/8/0/000");
            }
            _ => panic!("Expected SumDb"),
        }
    }

    #[test]
    fn test_parse_sumdb_supported() {
        let req = parse_path("sumdb/sum.golang.org/supported").unwrap();
        match req {
            GoProxyRequest::SumDb { host, path } => {
                assert_eq!(host, "sum.golang.org");
                assert_eq!(path, "supported");
            }
            _ => panic!("Expected SumDb"),
        }
    }

    // Answered locally (no upstream call): a non-200 here makes go bypass us.
    #[tokio::test]
    async fn test_sumdb_supported_answered_locally() {
        let resp = proxy_sumdb("sum.golang.org", "supported").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn test_parse_sumdb_latest() {
        let req = parse_path("sumdb/sum.golang.org/latest").unwrap();
        match req {
            GoProxyRequest::SumDb { host, path } => {
                assert_eq!(host, "sum.golang.org");
                assert_eq!(path, "latest");
            }
            _ => panic!("Expected SumDb"),
        }
    }

    #[test]
    fn test_parse_sumdb_with_leading_slash() {
        let req = parse_path("/sumdb/sum.golang.org/lookup/example.com/pkg@v1.0.0").unwrap();
        match req {
            GoProxyRequest::SumDb { host, path } => {
                assert_eq!(host, "sum.golang.org");
                assert_eq!(path, "lookup/example.com/pkg@v1.0.0");
            }
            _ => panic!("Expected SumDb"),
        }
    }

    #[test]
    fn test_parse_sumdb_custom_host() {
        let req = parse_path("sumdb/custom.sumdb.example.com/lookup/mod@v1.0.0").unwrap();
        match req {
            GoProxyRequest::SumDb { host, path } => {
                assert_eq!(host, "custom.sumdb.example.com");
                assert_eq!(path, "lookup/mod@v1.0.0");
            }
            _ => panic!("Expected SumDb"),
        }
    }

    #[test]
    fn test_parse_sumdb_no_path_returns_error() {
        assert!(parse_path("sumdb/sum.golang.org").is_err());
    }

    #[test]
    fn test_parse_sumdb_empty_host_returns_error() {
        assert!(parse_path("sumdb//lookup").is_err());
    }

    #[test]
    fn test_parse_sumdb_only_prefix_returns_error() {
        assert!(parse_path("sumdb/").is_err());
    }

    // -----------------------------------------------------------------------
    // build_version_info_json
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_version_info_json_basic() {
        let json = build_version_info_json("v1.2.3", "2024-01-15T10:30:00Z");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["Version"], "v1.2.3");
        assert_eq!(parsed["Time"], "2024-01-15T10:30:00Z");
    }

    #[test]
    fn test_build_version_info_json_prerelease() {
        let json = build_version_info_json("v0.1.0-alpha.1", "2024-06-01T00:00:00Z");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["Version"], "v0.1.0-alpha.1");
    }

    #[test]
    fn test_build_version_info_json_valid_json() {
        let json = build_version_info_json("v2.0.0", "2025-12-25T12:00:00Z");
        assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
    }

    // -----------------------------------------------------------------------
    // format_go_timestamp
    // -----------------------------------------------------------------------

    #[test]
    fn test_format_go_timestamp() {
        use chrono::TimeZone;
        let dt = chrono::Utc.with_ymd_and_hms(2024, 3, 15, 9, 30, 0).unwrap();
        assert_eq!(format_go_timestamp(&dt), "2024-03-15T09:30:00Z");
    }

    #[test]
    fn test_format_go_timestamp_midnight() {
        use chrono::TimeZone;
        let dt = chrono::Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(format_go_timestamp(&dt), "2025-01-01T00:00:00Z");
    }

    // -----------------------------------------------------------------------
    // build_version_list
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_version_list_basic() {
        let versions = vec![
            Some("v1.0.0".to_string()),
            Some("v1.1.0".to_string()),
            Some("v2.0.0".to_string()),
        ];
        assert_eq!(build_version_list(&versions), "v1.0.0\nv1.1.0\nv2.0.0");
    }

    #[test]
    fn test_build_version_list_with_nones() {
        let versions = vec![
            Some("v1.0.0".to_string()),
            None,
            Some("v2.0.0".to_string()),
            None,
        ];
        assert_eq!(build_version_list(&versions), "v1.0.0\nv2.0.0");
    }

    #[test]
    fn test_build_version_list_empty() {
        let versions: Vec<Option<String>> = vec![];
        assert_eq!(build_version_list(&versions), "");
    }

    #[test]
    fn test_build_version_list_all_none() {
        let versions: Vec<Option<String>> = vec![None, None, None];
        assert_eq!(build_version_list(&versions), "");
    }

    // -----------------------------------------------------------------------
    // build_go_zip_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_go_zip_artifact_path_simple() {
        assert_eq!(
            build_go_zip_artifact_path("github.com/user/repo", "v1.0.0"),
            "github.com/user/repo/v1.0.0/v1.0.0.zip"
        );
    }

    #[test]
    fn test_build_go_zip_artifact_path_uppercase() {
        assert_eq!(
            build_go_zip_artifact_path("github.com/Azure/go-sdk", "v2.0.0"),
            "github.com/!azure/go-sdk/v2.0.0/v2.0.0.zip"
        );
    }

    // -----------------------------------------------------------------------
    // build_go_zip_storage_key
    // -----------------------------------------------------------------------

    /// The key a hosted upload writes on a filesystem backend.
    fn build_go_zip_storage_key(module: &str, version: &str) -> String {
        on_filesystem(&build_go_zip_artifact_path(module, version))
    }

    fn build_go_mod_storage_key(module: &str, version: &str) -> String {
        on_filesystem(&build_go_mod_artifact_path(module, version))
    }

    fn on_filesystem(artifact_path: &str) -> String {
        go_storage_key(
            crate::storage::StorageKeyScheme::RepoScoped,
            "filesystem",
            uuid::Uuid::new_v4(),
            artifact_path,
        )
    }

    /// #5662: a shared cloud namespace gets the repo-scoped key, and the
    /// `STORAGE_KEY_SCHEME=flat` opt-out keeps the legacy shared key.
    #[test]
    fn go_storage_key_is_repo_scoped_on_cloud_5662() {
        use crate::storage::StorageKeyScheme;
        let path = build_go_zip_artifact_path("github.com/user/repo", "v1.0.0");
        let repo_id = uuid::Uuid::new_v4();
        for backend in ["s3", "gcs", "azure"] {
            assert_eq!(
                go_storage_key(StorageKeyScheme::RepoScoped, backend, repo_id, &path),
                format!("go/{repo_id}/github.com/user/repo/v1.0.0/v1.0.0.zip"),
                "{backend}"
            );
            assert_eq!(
                go_storage_key(StorageKeyScheme::Flat, backend, repo_id, &path),
                "go/github.com/user/repo/v1.0.0/v1.0.0.zip",
                "{backend}"
            );
        }
    }

    #[test]
    fn test_build_go_zip_storage_key_simple() {
        assert_eq!(
            build_go_zip_storage_key("github.com/user/repo", "v1.0.0"),
            "go/github.com/user/repo/v1.0.0/v1.0.0.zip"
        );
    }

    #[test]
    fn test_build_go_zip_storage_key_encoded() {
        assert_eq!(
            build_go_zip_storage_key("github.com/Azure/SDK", "v3.0.0"),
            "go/github.com/!azure/!s!d!k/v3.0.0/v3.0.0.zip"
        );
    }

    // -----------------------------------------------------------------------
    // build_go_mod_artifact_path / storage_key
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_go_mod_artifact_path() {
        assert_eq!(
            build_go_mod_artifact_path("github.com/user/repo", "v1.0.0"),
            "github.com/user/repo/v1.0.0/go.mod"
        );
    }

    #[test]
    fn test_build_go_mod_storage_key() {
        assert_eq!(
            build_go_mod_storage_key("github.com/user/repo", "v1.0.0"),
            "go/github.com/user/repo/v1.0.0/go.mod"
        );
    }

    // -----------------------------------------------------------------------
    // build_go_artifact_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_go_artifact_metadata_zip() {
        let meta = build_go_artifact_metadata("github.com/user/repo", "v1.0.0", "zip");
        assert_eq!(meta["module"], "github.com/user/repo");
        assert_eq!(meta["version"], "v1.0.0");
        assert_eq!(meta["type"], "zip");
    }

    #[test]
    fn test_build_go_artifact_metadata_mod() {
        let meta = build_go_artifact_metadata("github.com/user/repo", "v2.0.0", "mod");
        assert_eq!(meta["type"], "mod");
    }

    // -----------------------------------------------------------------------
    // build_go_zip_content_disposition
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_go_zip_content_disposition_simple() {
        assert_eq!(
            build_go_zip_content_disposition("github.com/user/repo", "v1.0.0"),
            "attachment; filename=\"github.com/user/repo@v1.0.0.zip\""
        );
    }

    #[test]
    fn test_build_go_zip_content_disposition_encoded() {
        assert_eq!(
            build_go_zip_content_disposition("github.com/Azure/go-sdk", "v2.0.0"),
            "attachment; filename=\"github.com/!azure/go-sdk@v2.0.0.zip\""
        );
    }

    // -----------------------------------------------------------------------
    // build_go_upstream_path
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Upstream proxy path construction for list/info/latest
    // (covers the paths built by the new proxy fallback code)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_go_upstream_list_path_simple() {
        assert_eq!(
            build_go_upstream_list_path("github.com/user/repo"),
            "github.com/user/repo/@v/list"
        );
    }

    #[test]
    fn test_build_go_upstream_list_path_encoded() {
        assert_eq!(
            build_go_upstream_list_path("github.com/Azure/go-sdk"),
            "github.com/!azure/go-sdk/@v/list"
        );
    }

    #[test]
    fn test_build_go_upstream_info_path_simple() {
        assert_eq!(
            build_go_upstream_path("github.com/user/repo", "v1.0.0", "info"),
            "github.com/user/repo/@v/v1.0.0.info"
        );
    }

    #[test]
    fn test_build_go_upstream_info_path_prerelease() {
        assert_eq!(
            build_go_upstream_path("golang.org/x/text", "v0.14.0-rc.1", "info"),
            "golang.org/x/text/@v/v0.14.0-rc.1.info"
        );
    }

    #[test]
    fn test_build_go_upstream_latest_path_simple() {
        assert_eq!(
            build_go_upstream_latest_path("github.com/user/repo"),
            "github.com/user/repo/@latest"
        );
    }

    #[test]
    fn test_build_go_upstream_latest_path_encoded() {
        assert_eq!(
            build_go_upstream_latest_path("github.com/Azure/go-sdk"),
            "github.com/!azure/go-sdk/@latest"
        );
    }

    #[test]
    fn test_version_list_merge_dedup() {
        // Simulates the merge logic used in virtual repo list_versions
        let list_a = "v1.0.0\nv1.1.0\nv2.0.0";
        let list_b = "v1.1.0\nv2.0.0\nv3.0.0";
        let merged: Vec<&str> = [list_a, list_b]
            .iter()
            .flat_map(|text| text.lines())
            .filter(|l| !l.is_empty())
            .collect();
        // The handler collects all versions (including duplicates) from members
        assert_eq!(merged.len(), 6);
        assert!(merged.contains(&"v1.0.0"));
        assert!(merged.contains(&"v3.0.0"));
    }

    #[test]
    fn test_version_list_merge_empty_inputs() {
        let lists: Vec<&str> = vec![];
        let merged: Vec<&str> = lists
            .iter()
            .flat_map(|text| text.lines())
            .filter(|l| !l.is_empty())
            .collect();
        assert!(merged.is_empty());
    }

    #[test]
    fn test_build_go_upstream_path_zip() {
        assert_eq!(
            build_go_upstream_path("github.com/user/repo", "v1.0.0", "zip"),
            "github.com/user/repo/@v/v1.0.0.zip"
        );
    }

    #[test]
    fn test_build_go_upstream_path_mod() {
        assert_eq!(
            build_go_upstream_path("github.com/user/repo", "v1.0.0", "mod"),
            "github.com/user/repo/@v/v1.0.0.mod"
        );
    }

    #[test]
    fn test_build_go_upstream_path_info() {
        assert_eq!(
            build_go_upstream_path("github.com/user/repo", "v1.0.0", "info"),
            "github.com/user/repo/@v/v1.0.0.info"
        );
    }

    #[test]
    fn test_build_go_upstream_path_encoded() {
        assert_eq!(
            build_go_upstream_path("github.com/Azure/go-sdk", "v2.0.0", "zip"),
            "github.com/!azure/go-sdk/@v/v2.0.0.zip"
        );
    }

    #[test]
    fn test_build_go_upstream_path_encodes_version() {
        assert_eq!(
            build_go_upstream_path("github.com/Azure/go-sdk", "v2.0.0-RC1", "info"),
            "github.com/!azure/go-sdk/@v/v2.0.0-!r!c1.info"
        );
    }

    // -----------------------------------------------------------------------
    // encode_module_path round-trip
    // -----------------------------------------------------------------------

    #[test]
    fn test_encode_decode_roundtrip() {
        let original = "github.com/Azure/Go-SDK";
        let encoded = encode_module_path(original);
        let decoded = decode_module_path(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_encode_decode_roundtrip_no_uppercase() {
        let original = "github.com/user/repo";
        let encoded = encode_module_path(original);
        assert_eq!(encoded, original); // no change
        assert_eq!(decode_module_path(&encoded).unwrap(), original);
    }

    #[test]
    fn test_decode_multiple_consecutive_bangs() {
        // Two consecutive capital letters: AB -> !a!b
        assert_eq!(
            decode_module_path("github.com/!a!b/pkg").unwrap(),
            "github.com/AB/pkg"
        );
    }

    // -----------------------------------------------------------------------
    // Sumdb host allowlist (SSRF prevention)
    //
    // proxy_sumdb forwards requests to https://{host}/{path} where {host}
    // comes from the URL path component sumdb/{host}/.... Without an
    // allowlist this is a textbook SSRF: an attacker can request
    // /goproxy/{repo}/sumdb/169.254.169.254/latest/meta-data/iam/...
    // and the server will fetch cloud metadata on their behalf.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_proxy_sumdb_rejects_aws_metadata_ssrf() {
        // SECURITY: must reject SSRF attempts to AWS metadata service.
        let result = proxy_sumdb("169.254.169.254", "latest/meta-data/").await;
        let response = result.expect_err("proxy_sumdb must reject SSRF; instead it allowed it");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "expected FORBIDDEN for SSRF attempt, got {}",
            response.status()
        );
    }

    #[tokio::test]
    async fn test_proxy_sumdb_rejects_internal_service_ssrf() {
        // SECURITY: must reject SSRF attempts to internal cluster services.
        let result = proxy_sumdb("internal-postgres.svc.cluster.local", "anything").await;
        let response = result.expect_err("proxy_sumdb must reject internal-service SSRF");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_sumdb_allowlist_accepts_known_hosts() {
        assert!(is_sumdb_host_allowed("sum.golang.org"));
        assert!(is_sumdb_host_allowed("sum.golang.google.cn"));
    }

    #[test]
    fn test_sumdb_allowlist_is_case_insensitive() {
        // Hostnames are case-insensitive per RFC 1035.
        assert!(is_sumdb_host_allowed("SUM.GOLANG.ORG"));
        assert!(is_sumdb_host_allowed("Sum.Golang.Org"));
    }

    #[test]
    fn test_sumdb_allowlist_rejects_cloud_metadata_endpoints() {
        // SECURITY: cloud metadata endpoints are common SSRF targets.
        assert!(!is_sumdb_host_allowed("169.254.169.254"));
        assert!(!is_sumdb_host_allowed("metadata.google.internal"));
        assert!(!is_sumdb_host_allowed("metadata.azure.com"));
    }

    #[test]
    fn test_sumdb_allowlist_rejects_internal_services() {
        assert!(!is_sumdb_host_allowed("localhost"));
        assert!(!is_sumdb_host_allowed("127.0.0.1"));
        assert!(!is_sumdb_host_allowed(
            "internal-postgres.svc.cluster.local"
        ));
    }

    #[test]
    fn test_sumdb_allowlist_rejects_typosquatting() {
        // SECURITY: prevent attacks via near-miss domain names.
        assert!(!is_sumdb_host_allowed("sum.golang.org.evil.com"));
        assert!(!is_sumdb_host_allowed("evil.com.sum.golang.org"));
        assert!(!is_sumdb_host_allowed("sum-golang-org.evil.com"));
    }

    // -----------------------------------------------------------------------
    // Virtual Go repo over a Local member (#1782).
    //
    // Three regressions, all driven end-to-end through the goproxy router with
    // a virtual repo whose sole member is a Local repo holding a module's
    // `.mod` and `.zip` (the `.mod` is seeded FIRST so the pre-fix
    // `local_fetch_by_name_version` would return go.mod bytes for a `.zip`
    // request):
    //   1. `/@v/list`  must list the version from the local member (was 404).
    //   2. `/@v/{v}.info` must return 200 + JSON (was 404).
    //   3. `/@v/{v}.zip` must return the ZIP bytes, and `/@v/{v}.mod` the
    //      go.mod bytes — never the same artifact for both.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_virtual_go_local_member_list_info_zip_mod() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use bytes::Bytes;
        use uuid::Uuid;

        // The fixture repo is the LOCAL member that physically holds the bytes.
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };

        let module = "example.com/qa-test-module";
        let version = "v1.0.0";
        let member = fx.repo_info("local", None);

        // Seed the .mod FIRST, then the .zip — order matters for the bug.
        let mod_bytes = b"module example.com/qa-test-module\n";
        let zip_bytes = b"PK\x03\x04 this-is-the-zip-archive-not-the-gomod";
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &member,
            &format!("go/{}/{}.mod", module, version),
            &format!("{}/{}/go.mod", module, version),
            module,
            version,
            "text/plain; charset=utf-8",
            Bytes::from_static(mod_bytes),
            fx.user_id,
        )
        .await;
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &member,
            &format!("go/{}/{}.zip", module, version),
            &format!("{}/{}/{}.zip", module, version, version),
            module,
            version,
            "application/zip",
            Bytes::from_static(zip_bytes),
            fx.user_id,
        )
        .await;

        // Build the virtual repo (shares the fixture's state/storage root so the
        // local-member fetch can read the seeded bytes back).
        let virtual_id = Uuid::new_v4();
        let virtual_key = format!("v-go-1782-{}", virtual_id.simple());
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format) \
             VALUES ($1, $2, $3, $4, 'virtual'::repository_type, 'go'::repository_format)",
        )
        .bind(virtual_id)
        .bind(&virtual_key)
        .bind(&virtual_key)
        .bind(&*fx.storage_dir.to_string_lossy())
        .execute(&fx.pool)
        .await
        .expect("insert virtual repo");
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(virtual_id)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("insert virtual member");

        // A hydrated Remote member must not leak its cached rows through the
        // virtual repo's Local-member aggregation. Its versions are evaluated
        // only through the source-aware upstream path, under that member's
        // own gate.
        let remote_id = Uuid::new_v4();
        let remote_key = format!("r-go-gated-{}", remote_id.simple());
        sqlx::query(
            "INSERT INTO repositories
             (id, key, name, storage_path, repo_type, format, upstream_url,
              age_gate_enabled, age_gate_min_age_days, age_gate_mode)
             VALUES ($1, $2, $2, $3, 'remote'::repository_type,
                     'go'::repository_format, 'https://proxy.golang.org',
                     true, 30, 'first_seen')",
        )
        .bind(remote_id)
        .bind(&remote_key)
        .bind(&*fx.storage_dir.to_string_lossy())
        .execute(&fx.pool)
        .await
        .expect("insert gated remote member");
        let remote = tdh::make_repo_info(
            remote_id,
            &remote_key,
            &fx.storage_dir,
            "remote",
            Some("https://proxy.golang.org"),
        );
        tdh::seed_artifact(
            &fx.state,
            &fx.pool,
            &remote,
            &format!("go/{module}/v9.9.9.zip"),
            &format!("{module}/v9.9.9/v9.9.9.zip"),
            module,
            "v9.9.9",
            "application/zip",
            Bytes::from_static(b"PK\x03\x04 young-remote-version"),
            fx.user_id,
        )
        .await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 2)",
        )
        .bind(virtual_id)
        .bind(remote_id)
        .execute(&fx.pool)
        .await
        .expect("insert gated remote virtual member");

        let send = |uri: String| {
            let router = fx.router_with_auth(super::router());
            async move {
                let req = Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap();
                tdh::send(router, req).await
            }
        };

        // 1. /@v/list
        let (list_status, list_body) = send(format!("/{}/{}/@v/list", virtual_key, module)).await;
        // 2. /@v/{v}.info
        let (info_status, _info_body) =
            send(format!("/{}/{}/@v/{}.info", virtual_key, module, version)).await;
        // 3a. /@v/{v}.zip
        let (zip_status, zip_resp) =
            send(format!("/{}/{}/@v/{}.zip", virtual_key, module, version)).await;
        // 3b. /@v/{v}.mod
        let (mod_status, mod_resp) =
            send(format!("/{}/{}/@v/{}.mod", virtual_key, module, version)).await;

        // Cleanup the virtual repo + members before asserting.
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_id)
            .execute(&fx.pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(&fx.pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(
            list_status,
            StatusCode::OK,
            "list must resolve from the local member (#1782)"
        );
        assert_eq!(
            String::from_utf8_lossy(&list_body).trim(),
            version,
            "list must contain the member's version"
        );
        assert_eq!(
            info_status,
            StatusCode::OK,
            "info must resolve from the local member (#1782)"
        );
        assert_eq!(
            zip_status,
            StatusCode::OK,
            "zip must resolve from the local member"
        );
        assert_eq!(
            &zip_resp[..],
            zip_bytes,
            "zip endpoint must serve the .zip artifact, not go.mod (#1782)"
        );
        assert_eq!(
            mod_status,
            StatusCode::OK,
            "mod must resolve from the local member"
        );
        assert_eq!(
            &mod_resp[..],
            mod_bytes,
            "mod endpoint must serve the go.mod artifact, not the zip (#1782)"
        );
    }

    /// #3260: goproxy forwards `.info` / `.mod` upstream bodies VERBATIM —
    /// the Remote arm of `try_proxy_go_metadata`, `get_mod_file`'s Remote
    /// arm, and the Virtual arm via `resolve_virtual_metadata` — so the
    /// upstream `Content-Encoding` must be re-declared (RFC 9110 §8.4, the
    /// header describes the coding of the bytes as transferred) and
    /// `Content-Length` must describe the coded bytes actually sent (§8.6).
    /// Nothing on this path decodes (`http_client::base_client_builder`
    /// disables every codec and advertises `Accept-Encoding: identity`), so
    /// before the fix a coded upstream module document was persisted by `go`
    /// as if it were plain.
    ///
    /// Deflate (non-gzip) coded upstream plus an uncoded control in the SAME
    /// fixture — see `tdh::coded_fixture` for why gzip would prove less. The
    /// hex arm mounts `gzip` for the same reason in reverse: with all three
    /// suites on one coding, pinning the production line to that literal
    /// keeps every assertion green.
    ///
    /// The Virtual `.info` URI is probed TWICE: cold (Pass 2, the upstream
    /// fan-out) and warm (Pass 1, `cached_metadata_if_servable`). Pass 1 is a
    /// line this fix changed — it used to discard the member's coding — and
    /// only the second probe reaches it.
    /// #3446: a PROXIED Go module `.zip` must increment the Downloads counter.
    ///
    /// The `.zip` is the artifact; `.mod` / `.info` are metadata the toolchain
    /// re-fetches on every resolve and must NOT count, or a single `go build`
    /// would report several downloads per module. Both halves are asserted so a
    /// future "record everything the proxy serves" change cannot pass.
    #[tokio::test]
    async fn test_proxied_go_module_zip_is_counted_but_metadata_is_not_3446() {
        use wiremock::matchers::{method as wm_method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };

        let module = "example.com/counted";
        let version = "v1.4.0";
        let zip_body = b"PK\x03\x04 pretend module zip".repeat(4);

        let server = MockServer::start().await;
        Mock::given(wm_method("GET"))
            .and(wm_path(format!("/{module}/@v/{version}.zip")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(zip_body.clone()))
            .mount(&server)
            .await;
        Mock::given(wm_method("GET"))
            .and(wm_path(format!("/{module}/@v/{version}.mod")))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("module example.com/counted\n"),
            )
            .mount(&server)
            .await;

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;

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
        let zip_path = format!("{module}/@v/{version}.zip");
        let mod_path = format!("{module}/@v/{version}.mod");

        assert_eq!(
            counted(zip_path.clone()).await,
            0,
            "negative control: nothing counted before the first download"
        );

        // The `.mod` metadata fetch must leave the counter alone.
        let (status, _) = tdh::send(
            tdh::router_anon(super::router(), state.clone()),
            tdh::get(format!("/{}/{}/@v/{}.mod", fx.repo_key, module, version)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the .mod metadata fetch must succeed"
        );
        assert_eq!(
            counted(mod_path).await,
            0,
            "#3446: `.mod` is metadata, not a download - counting it would report \
             several downloads for one `go build`"
        );

        // The `.zip` artifact must count, cold and warm alike.
        for expected in 1..=2i64 {
            let (status, served) = tdh::send(
                tdh::router_anon(super::router(), state.clone()),
                tdh::get(format!("/{}/{}/@v/{}.zip", fx.repo_key, module, version)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "proxied module zip must be served");
            assert_eq!(&served[..], &zip_body[..], "the full zip body is served");
            assert_eq!(
                counted(zip_path.clone()).await,
                expected,
                "#3446: proxied module zip download {expected} must be counted"
            );
        }
    }

    /// #4120. Every Remote Go fetch used to hand `cache_classifier::classify`
    /// the `Generic` stand-in, which has no Go arm, so a module version's
    /// `.info`/`.mod`/`.zip` (pinned by the checksum database, never changing
    /// upstream) got the 5-minute mutable TTL and was revalidated against the
    /// upstream proxy on every later request.
    ///
    /// The assertions read the TTL each fetch WROTE into its cache sidecar: a
    /// classifier-level test passes with the bug intact, because the bug is
    /// that the Go arm was never consulted. `@v/list` and `@latest` travel the
    /// same helpers with the same format and are the mutable negative
    /// controls, so a "cache every Go path forever" change fails here.
    #[tokio::test]
    async fn test_go_remote_proxy_cache_ttl_is_format_classified_4120() {
        use wiremock::matchers::{method as wm_method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };

        let module = "example.com/pinned";
        let version = "v1.4.0";
        let info = format!("{module}/@v/{version}.info");
        let mod_file = format!("{module}/@v/{version}.mod");
        let zip = format!("{module}/@v/{version}.zip");
        let list = format!("{module}/@v/list");
        let latest = format!("{module}/@latest");
        let info_json = format!(r#"{{"Version":"{version}","Time":"2024-01-02T03:04:05Z"}}"#);

        let server = MockServer::start().await;
        for (p, body) in [
            (&info, info_json.clone().into_bytes()),
            (&mod_file, b"module example.com/pinned\n".to_vec()),
            (&zip, b"PK\x03\x04 pretend module zip".repeat(4)),
            (&list, format!("{version}\n").into_bytes()),
            (&latest, info_json.clone().into_bytes()),
        ] {
            Mock::given(wm_method("GET"))
                .and(wm_path(format!("/{p}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                .mount(&server)
                .await;
        }

        let (state, dir) = tdh::rewire_remote_proxy(&fx, &server.uri()).await;
        for p in [&info, &mod_file, &zip, &list, &latest] {
            let (status, body) = tdh::send(
                tdh::router_anon(super::router(), state.clone()),
                tdh::get(format!("/{}/{p}", fx.repo_key)),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "GET {p} must proxy 200 before its cache TTL means anything"
            );
            // Draining is what lets the streaming tee commit a sidecar to read.
            let _ = body.len();
        }

        let mut ttls = Vec::new();
        for p in [&info, &mod_file, &zip, &list, &latest] {
            ttls.push(tdh::written_proxy_ttl_secs(dir.path(), &fx.repo_key, p).await);
        }
        fx.teardown().await;

        let mutable = crate::services::cache_classifier::MUTABLE_DEFAULT_TTL_SECS;
        for (p, ttl) in [&info, &mod_file, &zip].into_iter().zip(&ttls) {
            assert!(
                *ttl >= tdh::IMMUTABLE_TTL_FLOOR_SECS,
                "{p} names a module version the checksum database pins forever and \
                 must be cached as such; got {ttl}s — {mutable}s is the #4120 symptom \
                 (the Go handler handing the classifier a `Generic` format)"
            );
        }
        for (p, ttl) in [&list, &latest].into_iter().zip(&ttls[3..]) {
            assert!(
                *ttl <= mutable,
                "{p} resolves afresh upstream and must stay mutable, got {ttl}s — this \
                 negative control keeps the immutable assertions from passing under a \
                 'cache every Go path forever' change"
            );
        }
    }

    #[tokio::test]
    async fn test_go_metadata_forwards_upstream_content_encoding_verbatim_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        let up =
            tdh::coded_and_plain_upstreams("deflate", "application/json", b"go-meta-3260 ").await;

        // fx repo = the coded Remote (Remote-arm probes); a second coded
        // Remote wrapped by a Virtual (Virtual-arm probe, cold cache so the
        // upstream pass of `resolve_virtual_metadata` runs); a plain Remote +
        // Virtual pair as the uncoded control.
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &up.coded_mock.uri()).await;
        let (coded_member_id, _cm_key, virt_coded_id, virt_coded_key) =
            tdh::create_remote_and_virtual(&fx.pool, "go", &up.coded_mock.uri()).await;
        let (plain_id, plain_key, virt_plain_id, virt_plain_key) =
            tdh::create_remote_and_virtual(&fx.pool, "go", &up.plain_mock.uri()).await;

        // Remote arm, `.info` (`try_proxy_go_metadata`).
        let uri = format!("/{}/example.com/coded/@v/v1.0.0.info", fx.repo_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_coded_forward(&headers, &body, "remote .info");

        // Remote arm, `.mod` (`get_mod_file`).
        let uri = format!("/{}/example.com/coded/@v/v1.0.0.mod", fx.repo_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_coded_forward(&headers, &body, "remote .mod");

        // Virtual arm, `.info`, COLD: `resolve_virtual_metadata` Pass 2 (the
        // upstream fan-out) transforms the fetched bytes.
        let uri = format!("/{}/example.com/coded/@v/v1.0.0.info", virt_coded_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_coded_forward(&headers, &body, "virtual .info (cold, Pass 2)");

        // Virtual arm, `.info`, WARM: the same URI again now resolves through
        // `resolve_virtual_metadata` Pass 1 (`cached_metadata_if_servable`),
        // which reads the coding off the cache sidecar. Cold and warm are
        // different lines of production code and only this probe covers the
        // warm one. The unchanged upstream hit count is the barrier proving
        // the response really came from the cache rather than a second
        // fan-out — a barrier both the fixed and the coding-dropping shape of
        // Pass 1 reach.
        let upstream_path = "/example.com/coded/@v/v1.0.0.info";
        let hits_before = up.coded_hits(upstream_path).await;
        let uri = format!("/{}/example.com/coded/@v/v1.0.0.info", virt_coded_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        assert_eq!(
            up.coded_hits(upstream_path).await,
            hits_before,
            "second probe must be served from the proxy cache (Pass 1), not refetched"
        );
        up.assert_coded_forward(&headers, &body, "virtual .info (warm, Pass 1)");

        // Controls: uncoded upstream through the same three arms.
        for (key, what) in [
            (&plain_key, "control remote .info"),
            (&virt_plain_key, "control virtual .info"),
        ] {
            let uri = format!("/{}/example.com/coded/@v/v1.0.0.info", key);
            let (body, headers) =
                tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
            up.assert_plain_forward(&headers, &body, what);
        }
        // ... including the warm virtual path: a cache hit on an uncoded
        // member must not invent a coding either.
        let uri = format!("/{}/example.com/coded/@v/v1.0.0.info", virt_plain_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_plain_forward(&headers, &body, "control virtual .info (warm, Pass 1)");
        let uri = format!("/{}/example.com/coded/@v/v1.0.0.mod", plain_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        up.assert_plain_forward(&headers, &body, "control remote .mod");

        for id in [virt_coded_id, coded_member_id, virt_plain_id, plain_id] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&fx.pool)
                .await;
        }
        fx.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #3280: coded upstream bodies on the `@v/list` / `@latest` parse paths.
    // -----------------------------------------------------------------------

    #[test]
    fn test_decode_go_metadata_body_strips_declared_coding_3280() {
        let plain = b"v1.0.0\nv1.1.0\n".repeat(8);
        let coded = Bytes::from(tdh::code_bytes("deflate", &plain));
        let decoded = super::decode_go_metadata_body(&coded, Some("deflate"))
            .expect("a supported coding must decode");
        assert_eq!(&decoded[..], &plain[..]);
        // Identity / absent codings pass the bytes through untouched.
        let plain = Bytes::from(plain);
        let out = super::decode_go_metadata_body(&plain, None).expect("no coding");
        assert_eq!(out, plain);
    }

    #[test]
    fn test_decode_go_metadata_body_fails_closed_3280() {
        use axum::response::IntoResponse;
        // An unsupported coding must 502, never parse still-coded bytes.
        let body = Bytes::from_static(b"\x1b\x0e\x00brotli-ish");
        let resp = super::decode_go_metadata_body(&body, Some("br"))
            .expect_err("unsupported coding must fail closed")
            .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        // A corrupt stream under a supported coding must 502 too — the
        // pre-#3280 shape lossily decoded it into U+FFFD and served a 200.
        let resp = super::decode_go_metadata_body(&Bytes::from_static(b"not-gzip"), Some("gzip"))
            .expect_err("corrupt coded body must fail closed")
            .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// #3280: when the upstream stores a `Content-Encoding` on its metadata,
    /// `@v/list` must serve the DECODED, rebuilt document (previously: the
    /// coded bytes lossily became a run of U+FFFD served as 200), and
    /// `@latest` must decode for the age gate and then forward the upstream
    /// bytes VERBATIM with the coding re-declared (previously: the JSON parse
    /// failed on the coded bytes and the endpoint 404ed).
    #[tokio::test]
    async fn test_go_list_and_latest_handle_coded_upstream_3280_db() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        let list_plain = b"v1.0.0\nv1.1.0\n".to_vec();
        let latest_plain = br#"{"Version":"v1.1.0","Time":"2024-01-02T03:04:05Z"}"#.to_vec();
        let list_coded = tdh::code_bytes("deflate", &list_plain);
        let latest_coded = tdh::code_bytes("deflate", &latest_plain);

        let coded_mock = MockServer::start().await;
        for (upstream_path, body, ct) in [
            (
                "/example.com/coded/@v/list",
                list_coded.clone(),
                "text/plain; charset=utf-8",
            ),
            (
                "/example.com/coded/@latest",
                latest_coded.clone(),
                "application/json",
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(upstream_path))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", ct)
                        .insert_header("content-encoding", "deflate")
                        .set_body_bytes(body),
                )
                .mount(&coded_mock)
                .await;
        }

        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &coded_mock.uri()).await;

        // `@v/list`: rebuilt from the decoded document; no coding declared.
        let uri = format!("/{}/example.com/coded/@v/list", fx.repo_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        assert_eq!(
            headers.get(axum::http::header::CONTENT_ENCODING),
            None,
            "@v/list rebuilds its document, so no upstream coding may be declared"
        );
        assert_eq!(
            &body[..],
            &list_plain[..],
            "@v/list must serve the DECODED version list, not U+FFFD garbage (#3280)"
        );

        // `@latest`: 200 (was 404 for coded upstreams), upstream bytes
        // verbatim with the coding re-declared (RFC 9110 §8.4/§8.6).
        let uri = format!("/{}/example.com/coded/@latest", fx.repo_key);
        let (body, headers) =
            tdh::probe_ok(tdh::router_anon(super::router(), state.clone()), uri).await;
        assert_eq!(
            headers
                .get(axum::http::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("deflate"),
            "@latest forwards the upstream bytes verbatim and must re-declare the coding"
        );
        assert_eq!(
            &body[..],
            &latest_coded[..],
            "@latest must forward the coded upstream bytes byte-identically"
        );
        assert_eq!(
            tdh::decode_coded("deflate", &body),
            latest_plain,
            "the declared coding must decode the served body back to the JSON document"
        );

        fx.teardown().await;
    }

    /// #3281: the Virtual arm of `try_proxy_go_metadata` forwards the member
    /// upstream's body verbatim and must serve the member's own
    /// `Content-Type`, keeping the caller's default (`application/json` for
    /// `.info`) only for a member that declares none.
    #[tokio::test]
    async fn test_go_virtual_info_forwards_member_content_type_3281_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        let rig = tdh::setup_ct_3281_rig(&fx, "go", b"{\"Version\":\"v1.0.0\"}").await;
        rig.assert_member_ct_forwarded(
            super::router(),
            |key| format!("/{key}/example.com/typed/@v/v1.0.0.info"),
            "application/json",
            "goproxy virtual .info",
        )
        .await;
        rig.cleanup(&fx.pool).await;
        fx.teardown().await;
    }

    /// #5685: a `.zip` or `.mod` publish (`upload_zip` / `upload_mod`'s
    /// `storage.put`) against a store that is down answers `503` with
    /// `Retry-After`, and against one that is full `507` without it; the
    /// `.mod` download of a stored module (`get_mod_file`'s `get_stream`)
    /// answers the same way. The body is the fixed message, with no backend
    /// text or storage-class marker. All three answered a hard-coded 500.
    #[allow(clippy::disallowed_methods)]
    // streaming-invariant: buffering small error bodies in test assertions is not an artifact path (#1608)
    #[tokio::test]
    async fn put_and_mod_get_maps_storage_outage_and_full_without_echoing_the_error_5685() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        let (status, body) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(
                format!("/{}/example.com/outage5685/@v/v1.0.0.mod", fx.repo_key),
                bytes::Bytes::from_static(b"module example.com/outage5685\n"),
            ),
        )
        .await;
        assert!(
            status.is_success(),
            "go.mod publish while storage works: {status} {}",
            String::from_utf8_lossy(&body)
        );

        for (message, want, expected) in [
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
            let requests = [
                (
                    "PUT .zip",
                    tdh::put(
                        format!("/{}/example.com/outage5685/@v/v2.0.0.zip", fx.repo_key),
                        super::test_zip::test_module_zip(
                            "example.com/outage5685",
                            "v2.0.0",
                            "5685",
                        ),
                    ),
                ),
                (
                    "PUT .mod",
                    tdh::put(
                        format!("/{}/example.com/outage5685/@v/v2.0.0.mod", fx.repo_key),
                        bytes::Bytes::from_static(b"module example.com/outage5685\n"),
                    ),
                ),
                (
                    "GET .mod",
                    tdh::get(format!(
                        "/{}/example.com/outage5685/@v/v1.0.0.mod",
                        fx.repo_key
                    )),
                ),
            ];
            for (label, req) in requests {
                let app = tdh::router_with_auth(
                    super::router(),
                    state.clone(),
                    tdh::make_auth(fx.user_id, &fx.username),
                );
                let (status, body, headers) = tdh::send_with_headers(app, req).await;
                assert_eq!(status, want, "{label}: {}", String::from_utf8_lossy(&body));
                assert_eq!(
                    headers.contains_key(axum::http::header::RETRY_AFTER),
                    want == StatusCode::SERVICE_UNAVAILABLE,
                    "{label}: Retry-After only on the 503"
                );
                tdh::assert_no_storage_backend_text(&format!("goproxy {label}"), &body);
                assert_eq!(&body[..], expected.as_bytes(), "{label}: fixed message");
            }
        }
        fx.teardown().await;
    }
}

/// #833 — Virtual repository COLLATION for the goproxy `@v/list` document.
///
/// Before this change a virtual Go repository did not merely prefer the first
/// member with a hit, it let the non-Remote members speak for the whole
/// repository: `list_versions` unioned their artifact rows and, if that union
/// was non-empty, returned it WITHOUT consulting the Remote members. Publishing
/// one hotfix build of `example.com/lib` to a hosted member therefore erased
/// the upstream's entire version history from the listing — while `.info`,
/// `.mod` and `.zip` went right on serving those upstream versions, so the
/// document contradicted the endpoint that served from it.
///
/// The suite pins the five properties the collation has to hold:
///
/// 1. a single-member virtual is unchanged (`..._single_member_is_unchanged_...`);
/// 2. two members union (`..._unions_hosted_fork_with_remote_upstream_...`);
/// 3. a version both members carry appears once and resolves to the EARLIER
///    (hosted) member's bytes (same test);
/// 4. a member the caller may not read contributes nothing
///    (`..._hides_a_private_members_versions_...`);
/// 5. a dead member is skipped, not fatal (`..._skips_a_dead_member_...`).
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod virtual_collation_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;
    use bytes::Bytes;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const MODULE: &str = "example.com/collation-lib";
    /// Carried by the hosted member only — the temporary fork of #833's use case.
    const HOTFIX: &str = "v1.2.3-myorg.1";
    /// Carried by BOTH members, so it exercises the precedence rule.
    const SHARED: &str = "v1.2.3";
    /// Carried by the upstream only — the history the fork used to erase.
    const UPSTREAM_ONLY: &str = "v1.0.0";

    const HOSTED_SHARED_ZIP: &[u8] = b"PK\x03\x04 hosted-member-shared-version";
    const UPSTREAM_SHARED_ZIP: &[u8] = b"PK\x03\x04 upstream-member-shared-version";
    const UPSTREAM_ONLY_ZIP: &[u8] = b"PK\x03\x04 upstream-member-only-version";

    /// A virtual Go repo over a hosted member (priority 0) and a Remote member
    /// (priority 1) whose upstream is a wiremock.
    struct Rig {
        fx: tdh::Fixture,
        state: SharedState,
        virtual_key: String,
        virtual_id: Uuid,
        /// Every Remote member the rig created, live one first.
        remote_ids: Vec<Uuid>,
        _cache_dir: tempfile::TempDir,
        _mock: MockServer,
    }

    /// Mount the upstream half of the rig: a `@v/list` naming the shared and
    /// upstream-only versions, plus their zips.
    async fn upstream_mock() -> MockServer {
        let server = MockServer::start().await;
        for (p, body, ct) in [
            (
                format!("/{MODULE}/@v/list"),
                format!("{UPSTREAM_ONLY}\n{SHARED}\n").into_bytes(),
                "text/plain; charset=utf-8",
            ),
            (
                format!("/{MODULE}/@v/{SHARED}.zip"),
                UPSTREAM_SHARED_ZIP.to_vec(),
                "application/zip",
            ),
            (
                format!("/{MODULE}/@v/{UPSTREAM_ONLY}.zip"),
                UPSTREAM_ONLY_ZIP.to_vec(),
                "application/zip",
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(p))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", ct)
                        .set_body_bytes(body),
                )
                .mount(&server)
                .await;
        }
        server
    }

    /// Build the rig. `publish_hosted` controls whether the hosted member is
    /// readable by an anonymous caller — the knob the visibility test turns off.
    /// `with_dead_remote` adds a THIRD member whose upstream never answers, so
    /// the degradation test can prove the live members still contribute.
    async fn setup(publish_hosted: bool, with_dead_remote: bool) -> Option<Rig> {
        // The fixture repo is the HOSTED member that physically holds the fork.
        let fx = tdh::Fixture::setup("local", "go").await?;
        let mock = upstream_mock().await;

        // Storage stays on the fixture's dir so the seeded hosted bytes are
        // readable back; the proxy cache gets its own temp dir.
        let cache_dir = tempfile::tempdir().expect("tempdir");
        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), &fx.storage_dir.to_string_lossy(), proxy);

        let hosted = fx.repo_info("local", None);
        for (version, zip) in [(HOTFIX, HOSTED_SHARED_ZIP), (SHARED, HOSTED_SHARED_ZIP)] {
            tdh::seed_artifact(
                &state,
                &fx.pool,
                &hosted,
                &format!("go/{MODULE}/{version}.zip"),
                &format!("{MODULE}/{version}/{version}.zip"),
                MODULE,
                version,
                "application/zip",
                Bytes::from_static(zip),
                fx.user_id,
            )
            .await;
        }
        if publish_hosted {
            tdh::publish_repo(&fx.pool, fx.repo_id).await;
        }

        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&fx.pool, "virtual", "go").await;
        tdh::publish_repo(&fx.pool, virtual_id).await;
        tdh::link_virtual_member(&fx.pool, virtual_id, fx.repo_id, 0).await;

        // Port 1 is the conventional "nothing is listening here" target, so the
        // dead member fails fast rather than by timeout.
        let mut upstreams: Vec<(String, i32)> = vec![(mock.uri(), 1)];
        if with_dead_remote {
            upstreams.push(("http://127.0.0.1:1".to_string(), 2));
        }
        let mut remotes = Vec::new();
        for (upstream, priority) in upstreams {
            let (id, _key, _dir) = tdh::create_repo(&fx.pool, "remote", "go").await;
            sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                .bind(&upstream)
                .bind(id)
                .execute(&fx.pool)
                .await
                .expect("point remote member at its upstream");
            tdh::publish_repo(&fx.pool, id).await;
            tdh::link_virtual_member(&fx.pool, virtual_id, id, priority).await;
            remotes.push(id);
        }

        Some(Rig {
            fx,
            state,
            virtual_key,
            virtual_id,
            remote_ids: remotes,
            _cache_dir: cache_dir,
            _mock: mock,
        })
    }

    impl Rig {
        /// GET `uri` through the goproxy router, anonymously or as the fixture
        /// user, returning `(status, body)`.
        async fn get(&self, uri: String, anonymous: bool) -> (axum::http::StatusCode, Bytes) {
            let router = if anonymous {
                tdh::router_anon(super::router(), self.state.clone())
            } else {
                tdh::router_with_auth(
                    super::router(),
                    self.state.clone(),
                    tdh::make_auth(self.fx.user_id, &self.fx.username),
                )
            };
            tdh::send(router, tdh::get(uri)).await
        }

        /// The `@v/list` lines the virtual serves to this caller.
        async fn list(&self, anonymous: bool) -> (axum::http::StatusCode, Vec<String>) {
            let (status, body) = self
                .get(format!("/{}/{MODULE}/@v/list", self.virtual_key), anonymous)
                .await;
            let lines = String::from_utf8_lossy(&body)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            (status, lines)
        }

        async fn teardown(self) {
            // The virtual goes first so the membership rows cascade out, then
            // every Remote member the rig created.
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(self.virtual_id)
                .execute(&self.fx.pool)
                .await;
            for id in &self.remote_ids {
                let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(id)
                    .execute(&self.fx.pool)
                    .await;
            }
            self.fx.teardown().await;
        }
    }

    /// The union must include every version any readable member carries, list a
    /// version both carry exactly once, and — the point of #833's hotfix
    /// workflow — resolve that shared version to the EARLIER member's bytes.
    #[tokio::test]
    async fn test_virtual_go_list_unions_hosted_fork_with_remote_upstream_833_db() {
        let Some(rig) = setup(true, false).await else {
            return;
        };

        let (status, lines) = rig.list(true).await;
        // The shared version resolves through the virtual to the hosted bytes.
        let (shared_status, shared_zip) = rig
            .get(
                format!("/{}/{MODULE}/@v/{SHARED}.zip", rig.virtual_key),
                true,
            )
            .await;
        // A version only the upstream carries must still download, or the
        // listing would advertise something the virtual cannot serve (#3646's
        // rule for npm).
        let (upstream_status, upstream_zip) = rig
            .get(
                format!("/{}/{MODULE}/@v/{UPSTREAM_ONLY}.zip", rig.virtual_key),
                true,
            )
            .await;
        rig.teardown().await;

        assert_eq!(status, axum::http::StatusCode::OK, "collated list must 200");
        for expected in [HOTFIX, SHARED, UPSTREAM_ONLY] {
            assert!(
                lines.contains(&expected.to_string()),
                "collated @v/list must carry {expected}; got {lines:?} — a hosted \
                 fork must no longer erase the upstream's versions (#833)"
            );
        }
        assert_eq!(
            lines.iter().filter(|l| *l == SHARED).count(),
            1,
            "a version both members carry must be listed once, not twice: {lines:?}"
        );
        assert_eq!(
            lines,
            [UPSTREAM_ONLY, HOTFIX, SHARED],
            "the collated listing is in semver order (#7409)"
        );

        assert_eq!(shared_status, axum::http::StatusCode::OK);
        assert_eq!(
            &shared_zip[..],
            HOSTED_SHARED_ZIP,
            "the EARLIER (hosted) member must win a version both members carry — \
             that is the whole point of publishing a fork at a higher priority"
        );
        assert_eq!(upstream_status, axum::http::StatusCode::OK);
        assert_eq!(
            &upstream_zip[..],
            UPSTREAM_ONLY_ZIP,
            "every version the collated listing advertises must download through \
             the same virtual repository"
        );
    }

    /// A member the caller may not read must contribute NO versions: the
    /// collated document is content, and leaking a private member's version
    /// list through a public virtual is an existence oracle over it (#3323).
    #[tokio::test]
    async fn test_virtual_go_list_hides_a_private_members_versions_833_db() {
        // Hosted member left PRIVATE; the Remote member and the virtual are public.
        let Some(rig) = setup(false, false).await else {
            return;
        };

        let (anon_status, anon_lines) = rig.list(true).await;
        // Positive control: the same request by a principal holding a read
        // grant on the private member DOES see the fork.
        tdh::grant_repo_access(&rig.fx.pool, rig.fx.repo_id, rig.fx.user_id).await;
        let (granted_status, granted_lines) = rig.list(false).await;
        rig.teardown().await;

        assert_eq!(anon_status, axum::http::StatusCode::OK);
        assert!(
            !anon_lines.contains(&HOTFIX.to_string()),
            "an anonymous caller must not learn a private member's versions \
             through the collated listing; got {anon_lines:?}"
        );
        assert_eq!(
            anon_lines,
            vec![UPSTREAM_ONLY.to_string(), SHARED.to_string()],
            "the anonymous listing must be exactly the public Remote member's \
             document: the readable member still contributes, the private one \
             contributes nothing, and no member existence is revealed"
        );

        assert_eq!(granted_status, axum::http::StatusCode::OK);
        assert!(
            granted_lines.contains(&HOTFIX.to_string()),
            "positive control: a caller granted read on the member must see its \
             versions, or the test above would pass on a broken collation too; \
             got {granted_lines:?}"
        );
    }

    /// A Remote member that never answers is SKIPPED with a log line — the
    /// collated listing is served from the members that did answer. A listing
    /// that hangs or 502s because one remote is down is worse than the feature
    /// is worth.
    #[tokio::test]
    async fn test_virtual_go_list_skips_a_dead_member_833_db() {
        // A third member whose upstream never answers, alongside the live pair.
        let Some(rig) = setup(true, true).await else {
            return;
        };

        let (status, lines) = rig.list(true).await;
        rig.teardown().await;

        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "one dead member must not fail the whole collated listing"
        );
        for expected in [HOTFIX, SHARED, UPSTREAM_ONLY] {
            assert!(
                lines.contains(&expected.to_string()),
                "every LIVE member must still contribute {expected} while the \
                 dead member is skipped: {lines:?}"
            );
        }
    }

    /// The `@latest` a virtual answers to `rig`'s anonymous caller.
    async fn virtual_latest(rig: &Rig) -> String {
        let (status, body) = rig
            .get(format!("/{}/{MODULE}/@latest", rig.virtual_key), true)
            .await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        format!("{status} {}", json["Version"].as_str().unwrap_or("-"))
    }

    async fn mount_upstream_latest(rig: &Rig, version: &str) {
        Mock::given(method("GET"))
            .and(path(format!("/{MODULE}/@latest")))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "Version": version, "Time": "2020-01-01T00:00:00Z" }),
            ))
            .mount(&rig._mock)
            .await;
    }

    /// #7409: a virtual's `@latest` is the highest of what its hosted members
    /// hold and what its Remote member calls latest, as both are in its
    /// `@v/list`. On main the hosted versions were never looked at.
    #[tokio::test]
    async fn virtual_latest_ranks_hosted_versions_with_the_upstream_7409() {
        let mut got = Vec::new();
        for (upstream, hosted_only) in [
            (Some(UPSTREAM_ONLY), false),
            (Some("v9.0.0"), false),
            (None, true),
        ] {
            let Some(rig) = setup(true, false).await else {
                return;
            };
            if let Some(version) = upstream {
                mount_upstream_latest(&rig, version).await;
            }
            if hosted_only {
                let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE member_repo_id = $1")
                    .bind(rig.remote_ids[0])
                    .execute(&rig.fx.pool)
                    .await;
            }
            got.push(virtual_latest(&rig).await);
            rig.teardown().await;
        }
        assert_eq!(
            got,
            [
                format!("200 OK {SHARED}"),
                "200 OK v9.0.0".to_string(),
                format!("200 OK {SHARED}"),
            ],
            "upstream lower, upstream higher, hosted member only"
        );
    }

    /// #7409: an upstream `@latest` this server cannot read does not hide
    /// what the hosted members hold.
    #[tokio::test]
    async fn virtual_latest_survives_an_unreadable_upstream_latest_7409() {
        let Some(rig) = setup(true, false).await else {
            return;
        };
        Mock::given(method("GET"))
            .and(path(format!("/{MODULE}/@latest")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", "gzip")
                    .set_body_bytes(b"not gzip at all".to_vec()),
            )
            .mount(&rig._mock)
            .await;
        let got = virtual_latest(&rig).await;
        rig.teardown().await;
        assert_eq!(got, format!("200 OK {SHARED}"));
    }

    /// #7409: a Remote's `@v/list` is served in semver order too.
    #[tokio::test]
    async fn remote_list_is_in_semver_order_7409() {
        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{MODULE}/@v/list")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain; charset=utf-8")
                    .set_body_string("v1.10.0\nv1.2.0\nv1.9.0\n"),
            )
            .mount(&upstream)
            .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("point the remote at its upstream");
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let cache_dir = tempfile::tempdir().expect("tempdir");
        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), &fx.storage_dir.to_string_lossy(), proxy);
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!("/{}/{MODULE}/@v/list", fx.repo_key)),
        )
        .await;
        fx.teardown().await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(&body[..], b"v1.2.0\nv1.9.0\nv1.10.0\n");
    }

    /// Collation must not change a virtual that has one member: the document is
    /// exactly that member's, as it was before #833.
    #[tokio::test]
    async fn test_virtual_go_list_single_member_is_unchanged_833_db() {
        let Some(rig) = setup(true, false).await else {
            return;
        };

        // Hosted member alone.
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE member_repo_id = $1")
            .bind(rig.remote_ids[0])
            .execute(&rig.fx.pool)
            .await;
        let (hosted_status, hosted_lines) = rig.list(true).await;

        // Remote member alone.
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE member_repo_id = $1")
            .bind(rig.fx.repo_id)
            .execute(&rig.fx.pool)
            .await;
        tdh::link_virtual_member(&rig.fx.pool, rig.virtual_id, rig.remote_ids[0], 1).await;
        let (remote_status, remote_lines) = rig.list(true).await;
        rig.teardown().await;

        assert_eq!(hosted_status, axum::http::StatusCode::OK);
        assert_eq!(
            hosted_lines,
            vec![HOTFIX.to_string(), SHARED.to_string()],
            "a hosted-only virtual must list exactly the member's versions, \
             in semver order (#7409)"
        );
        assert_eq!(remote_status, axum::http::StatusCode::OK);
        assert_eq!(
            remote_lines,
            vec![UPSTREAM_ONLY.to_string(), SHARED.to_string()],
            "a remote-only virtual must list exactly the upstream document"
        );
    }

    /// The collated document lists each version once, in semver order,
    /// whatever order the members contributed them in (#7409).
    #[test]
    fn test_render_version_list_dedups_in_semver_order_7409() {
        let merged = super::render_version_list(vec![
            "v1.2.3".to_string(),
            "v1.10.0".to_string(),
            "v1.2.3".to_string(),
            String::new(),
            "v1.9.0".to_string(),
            "v1.10.0-rc.1".to_string(),
        ]);
        assert_eq!(merged, "v1.2.3\nv1.9.0\nv1.10.0-rc.1\nv1.10.0");
    }

    /// Only an empty collation that no member could resolve is a 404.
    #[test]
    fn test_virtual_list_is_not_found_only_when_no_member_resolved_the_module() {
        assert!(super::virtual_list_is_not_found("", false));
        assert!(
            !super::virtual_list_is_not_found("", true),
            "an existing module with no tagged version lists nothing and is not a miss"
        );
        assert!(!super::virtual_list_is_not_found("v1.0.0", true));
    }

    /// A module that exists upstream but has no tagged version has an empty
    /// `@v/list`. The virtual must answer it as its Remote member does when
    /// read directly, 200 with an empty body, and keep answering 404 for a
    /// module the upstream does not know. Before the fix the virtual answered
    /// 404 for both, so `go install pkg@latest` failed through a virtual
    /// repository while it worked through the member behind it (#6211).
    #[tokio::test]
    async fn test_virtual_go_list_is_200_empty_for_an_untagged_module_db() {
        const UNTAGGED: &str = "example.com/untagged-lib";
        const ABSENT: &str = "example.com/absent-lib";

        // The fixture repo is the Remote member.
        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        // Only the untagged module's listing is mounted, with an empty body;
        // wiremock answers 404 for every other path.
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{UNTAGGED}/@v/list")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain; charset=utf-8")
                    .set_body_bytes(Vec::new()),
            )
            .mount(&upstream)
            .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("point the remote member at its upstream");
        tdh::publish_repo(&fx.pool, fx.repo_id).await;

        let (virtual_id, virtual_key, _vdir) = tdh::create_repo(&fx.pool, "virtual", "go").await;
        tdh::publish_repo(&fx.pool, virtual_id).await;
        tdh::link_virtual_member(&fx.pool, virtual_id, fx.repo_id, 0).await;

        let cache_dir = tempfile::tempdir().expect("tempdir");
        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), &fx.storage_dir.to_string_lossy(), proxy);

        let member_uri = format!("/{}/{UNTAGGED}/@v/list", fx.repo_key);
        let virtual_uri = format!("/{virtual_key}/{UNTAGGED}/@v/list");
        let absent_uri = format!("/{virtual_key}/{ABSENT}/@v/list");
        let anon = || tdh::router_anon(super::router(), state.clone());
        let (member_status, member_body) = tdh::send(anon(), tdh::get(member_uri)).await;
        let (virtual_status, virtual_body) = tdh::send(anon(), tdh::get(virtual_uri)).await;
        let (absent_status, _) = tdh::send(anon(), tdh::get(absent_uri)).await;

        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(virtual_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(member_status, axum::http::StatusCode::OK);
        assert!(
            member_body.is_empty(),
            "the Remote member serves the upstream's empty list"
        );
        assert_eq!(
            virtual_status,
            axum::http::StatusCode::OK,
            "a virtual must answer an existing untagged module as its member does, not 404"
        );
        assert!(virtual_body.is_empty());
        assert_eq!(
            absent_status,
            axum::http::StatusCode::NOT_FOUND,
            "a module no member can resolve is still a 404"
        );
    }

    /// #6577: an untagged module's empty `@v/list` is cached like a non-empty
    /// one, so repeated reads do not each go to the upstream
    #[tokio::test]
    async fn an_empty_version_list_is_cached_6577() {
        const UNTAGGED: &str = "example.com/untagged-6577";
        let Some(fx) = tdh::Fixture::setup("remote", "go").await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{UNTAGGED}/@v/list")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain; charset=UTF-8")
                    .set_body_bytes(Vec::new()),
            )
            .mount(&upstream)
            .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("point the remote at its upstream");
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let cache_dir = tempfile::tempdir().expect("tempdir");
        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), &fx.storage_dir.to_string_lossy(), proxy);

        let uri = format!("/{}/{UNTAGGED}/@v/list", fx.repo_key);
        let mut answers = Vec::new();
        for _ in 0..3 {
            answers.push(
                tdh::send(
                    tdh::router_anon(super::router(), state.clone()),
                    tdh::get(uri.clone()),
                )
                .await,
            );
        }
        let fetched = upstream.received_requests().await.unwrap_or_default().len();
        fx.teardown().await;

        for (status, body) in &answers {
            assert_eq!(*status, axum::http::StatusCode::OK);
            assert!(body.is_empty());
        }
        assert_eq!(
            fetched, 1,
            "the empty list is served from the cache after the first read"
        );
    }
}

// ---------------------------------------------------------------------------
// #3659: the native publish path must register the package catalog row.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod catalog_registration_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    /// #5662: the same module version uploads into two Go repositories on a
    /// shared cloud namespace (on main the second answered 409).
    #[tokio::test]
    async fn same_module_uploads_to_two_cloud_repositories_5662() {
        let zip = super::test_zip::test_module_zip("example.com/shared", "v1.0.0", "5662");
        tdh::assert_cloud_publish_is_repo_scoped(tdh::CloudPublishCase {
            format: "go",
            key_prefix: "go",
            router: super::router,
            publish: &|key| {
                vec![
                    tdh::put(
                        format!("/{key}/example.com/shared/@v/v1.0.0.mod"),
                        bytes::Bytes::from_static(b"module example.com/shared\n"),
                    ),
                    tdh::put(
                        format!("/{key}/example.com/shared/@v/v1.0.0.zip"),
                        zip.clone(),
                    ),
                ]
            },
            download: &|key| tdh::get(format!("/{key}/example.com/shared/@v/v1.0.0.zip")),
            expected: &zip,
        })
        .await;
    }

    /// A module zip upload must register the catalog row under the module
    /// path and version.
    #[tokio::test]
    async fn module_zip_upload_registers_catalog_row() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        let (status, body) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(
                format!("/{}/example.com/mod/@v/v1.2.3.zip", fx.repo_key),
                super::test_zip::test_module_zip("example.com/mod", "v1.2.3", "catalog"),
            ),
        )
        .await;
        assert!(
            status.is_success(),
            "module upload failed: {status} {}",
            String::from_utf8_lossy(&body)
        );

        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "example.com/mod").await;
        fx.teardown().await;

        let row = row.expect("a goproxy module upload must write a packages row (#3659)");
        assert_eq!(row.version, "v1.2.3");
        assert_eq!(row.versions, vec!["v1.2.3".to_string()]);
    }

    #[tokio::test]
    async fn module_upload_queues_push_sync_tasks_with_metadata() {
        use crate::services::peer_instance_service::{
            PeerInstanceService, RegisterPeerInstanceRequest, ReplicationMode,
        };

        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        let peer_service = PeerInstanceService::new(fx.pool.clone());
        let peer = peer_service
            .register(RegisterPeerInstanceRequest {
                name: format!("go-repl-peer-{}", fx.repo_id),
                endpoint_url: "https://peer.example.test".to_string(),
                region: None,
                cache_size_bytes: 1024 * 1024,
                sync_filter: None,
                api_key: "peer-key".to_string(),
            })
            .await
            .expect("register test peer");
        peer_service
            .assign_repository(
                peer.id,
                fx.repo_id,
                true,
                Some(ReplicationMode::Push),
                None,
                None,
            )
            .await
            .expect("assign go repo to peer");

        let router = fx.router_with_auth(super::router());
        for (file, replicated) in [
            ("v1.0.0.mod", false),
            ("v1.0.0.zip", false),
            ("v1.1.0.mod", true),
            ("v1.1.0.zip", true),
        ] {
            let body = match file.strip_suffix(".zip") {
                Some(version) => {
                    super::test_zip::test_module_zip("example.com/repl", version, "repl")
                }
                None => bytes::Bytes::from_static(b"module example.com/repl\n"),
            };
            let mut req = tdh::put(format!("/{}/example.com/repl/@v/{file}", fx.repo_key), body);
            if replicated {
                req.headers_mut().insert(
                    "x-artifact-keeper-replication",
                    axum::http::HeaderValue::from_static("true"),
                );
            }
            let (status, body) = tdh::send(router.clone(), req).await;
            assert!(
                status.is_success(),
                "upload of {file} failed: {status} {}",
                String::from_utf8_lossy(&body)
            );
        }

        let queued: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT a.path, am.format FROM sync_tasks st \
             JOIN artifacts a ON a.id = st.artifact_id \
             LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE st.peer_instance_id = $1 AND st.task_type = 'push' \
               AND a.repository_id = $2 \
             ORDER BY a.path",
        )
        .bind(peer.id)
        .bind(fx.repo_id)
        .fetch_all(&fx.pool)
        .await
        .expect("list go sync tasks");

        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
            .bind(peer.id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(
            queued,
            vec![
                (
                    "example.com/repl/v1.0.0/go.mod".to_string(),
                    Some("go".to_string())
                ),
                (
                    "example.com/repl/v1.0.0/v1.0.0.zip".to_string(),
                    Some("go".to_string())
                ),
            ]
        );
    }

    /// #4166: a native `go.mod` upload into a `scan_on_upload` repository
    /// must enqueue a scan (before, `upload_mod` never triggered one), and
    /// must not when `scan_on_upload` is off.
    #[tokio::test]
    async fn native_upload_triggers_scan_on_upload_4166() {
        for (on_upload, budget_secs, expect_scan) in [(true, 30, true), (false, 3, false)] {
            let Some(fx) = tdh::Fixture::setup("local", "go").await else {
                return;
            };
            let req = tdh::put(
                format!("/{}/example.com/scanme/@v/v1.0.0.mod", fx.repo_key),
                bytes::Bytes::from_static(b"module example.com/scanme\n"),
            );
            let scans = tdh::native_upload_probe_scans(
                &fx,
                super::router(),
                req,
                on_upload,
                std::time::Duration::from_secs(budget_secs),
            )
            .await;
            fx.teardown().await;
            assert_eq!(
                scans > 0,
                expect_scan,
                "scan_on_upload={on_upload}: {scans} scans"
            );
        }
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod republish_4812_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    /// #4812: once a release is deleted its version comes back with the same
    /// bytes only, a zip or go.mod with other bytes is 409
    #[tokio::test]
    async fn deleted_module_comes_back_with_the_same_bytes_only_4812() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        let put = |leaf: &str, body: bytes::Bytes| {
            let app = fx.router_with_auth(super::router());
            let uri = format!("/{}/example.com/again/@v/{leaf}", fx.repo_key);
            async move { tdh::send(app, tdh::put(uri, body)).await.0 }
        };
        let zip = |text| super::test_zip::test_module_zip("example.com/again", "v1.0.0", text);
        let mut got = Vec::new();
        for (leaf, stored, same, other) in [
            ("v1.0.0.zip", "v1.0.0.zip", zip("A"), zip("B")),
            (
                "v1.0.0.mod",
                "go.mod",
                bytes::Bytes::from_static(b"module example.com/again\n"),
                bytes::Bytes::from_static(b"module example.com/again\n\n// changed\n"),
            ),
        ] {
            let first = put(leaf, same.clone()).await;
            let deleted = crate::api::handlers::repositories::delete_artifact(
                axum::extract::State(fx.state.clone()),
                axum::Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
                axum::extract::Path((
                    fx.repo_key.clone(),
                    format!("example.com/again/v1.0.0/{stored}"),
                )),
                axum::extract::Query(Default::default()),
                axum::http::HeaderMap::new(),
            )
            .await;
            let changed = put(leaf, other).await;
            let restored = put(leaf, same).await;
            got.push((leaf, first, deleted.is_ok(), changed, restored));
        }
        fx.teardown().await;
        for (leaf, first, deleted, changed, restored) in got {
            assert!(first.is_success(), "{leaf}: {first}");
            assert!(deleted, "{leaf}: the admin delete lands");
            assert_eq!(changed, StatusCode::CONFLICT, "{leaf}: other bytes");
            assert!(restored.is_success(), "{leaf}: same bytes: {restored}");
        }
    }
}

/// #7409: a hosted publish is checked as a module zip or go.mod, and
/// `@latest` and `@v/list` follow Go's semver rules.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod hosted_semver_7409_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::archive_entry_paths::test_support::zip_with;
    use axum::http::StatusCode;
    use bytes::Bytes;

    async fn put(fx: &tdh::Fixture, module: &str, leaf: &str, body: Bytes) -> (StatusCode, String) {
        let uri = format!("/{}/{module}/@v/{leaf}", fx.repo_key);
        let (status, out) =
            tdh::send(fx.router_with_auth(super::router()), tdh::put(uri, body)).await;
        (status, String::from_utf8_lossy(&out).into_owned())
    }

    async fn get(fx: &tdh::Fixture, tail: &str) -> (StatusCode, Bytes) {
        let uri = format!("/{}/{tail}", fx.repo_key);
        tdh::send(fx.router_with_auth(super::router()), tdh::get(uri)).await
    }

    /// Publish the `.mod` and the `.zip` of `module@version`.
    async fn publish(fx: &tdh::Fixture, module: &str, version: &str) {
        let go_mod = Bytes::from(format!("module {module}\n"));
        let zip = super::test_zip::test_module_zip(module, version, version);
        for (leaf, body) in [
            (format!("{version}.mod"), go_mod),
            (format!("{version}.zip"), zip),
        ] {
            let (status, out) = put(fx, module, &leaf, body).await;
            assert_eq!(status, StatusCode::CREATED, "{module} {leaf}: {out}");
        }
    }

    async fn latest(fx: &tdh::Fixture, module: &str) -> String {
        let (status, body) = get(fx, &format!("{module}/@latest")).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        format!("{status} {}", json["Version"].as_str().unwrap_or("-"))
    }

    #[tokio::test]
    async fn a_body_that_is_not_the_module_zip_is_refused_7409() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        const MODULE: &str = "example.com/demo";
        let own: &[u8] = b"module example.com/demo\n";
        let zip = |entries: &[(&str, &[u8])]| Bytes::from(zip_with(entries));
        let refused = [
            ("not a zip", Bytes::from_static(b"this is not a zip")),
            ("an empty zip", zip(&[])),
            (
                "an entry outside module@version/",
                zip(&[
                    ("example.com/demo@v1.9.9/go.mod", own),
                    ("x.go", b"package x\n"),
                ]),
            ),
            (
                "another version's prefix",
                zip(&[("example.com/demo@v1.0.0/go.mod", own)]),
            ),
            (
                "a go.mod naming another module",
                zip(&[(
                    "example.com/demo@v1.9.9/go.mod",
                    b"module example.com/other\n",
                )]),
            ),
            (
                "one entry twice",
                zip(&[
                    ("example.com/demo@v1.9.9/go.mod", own),
                    (
                        "example.com/demo@v1.9.9/./go.mod",
                        b"module example.com/other\n",
                    ),
                ]),
            ),
            (
                "a .. element",
                zip(&[
                    ("example.com/demo@v1.9.9/go.mod", own),
                    ("example.com/demo@v1.9.9/a/../b.go", b"package b\n"),
                ]),
            ),
            (
                "an empty element",
                zip(&[
                    ("example.com/demo@v1.9.9/go.mod", own),
                    ("example.com/demo@v1.9.9/a//b.go", b"package b\n"),
                ]),
            ),
            (
                "a backslash",
                zip(&[
                    ("example.com/demo@v1.9.9/go.mod", own),
                    ("example.com/demo@v1.9.9/a\\b.go", b"package b\n"),
                ]),
            ),
            (
                "two entries that differ only in case",
                zip(&[
                    ("example.com/demo@v1.9.9/go.mod", own),
                    ("example.com/demo@v1.9.9/A.go", b"package a\n"),
                    ("example.com/demo@v1.9.9/a.go", b"package a\n"),
                ]),
            ),
        ];
        let mut wrong = Vec::new();
        for (case, body) in refused {
            let (status, out) = put(&fx, MODULE, "v1.9.9.zip", body).await;
            let (stored, _) = get(&fx, &format!("{MODULE}/@v/v1.9.9.zip")).await;
            if status != StatusCode::BAD_REQUEST || stored != StatusCode::NOT_FOUND {
                wrong.push(format!("zip {case}: PUT {status} {out}, GET {stored}"));
            }
        }
        for (case, body) in [
            ("naming another module", &b"module example.com/other\n"[..]),
            ("naming no module", &b"go 1.21\n"[..]),
        ] {
            let (status, out) = put(&fx, MODULE, "v1.9.9.mod", Bytes::from(body)).await;
            if status != StatusCode::BAD_REQUEST {
                wrong.push(format!("go.mod {case}: PUT {status} {out}"));
            }
        }
        // Controls: a module zip with no go.mod (a module from before
        // modules) and a full publish are taken and served as sent.
        let legacy = zip(&[("example.com/demo@v1.9.8/demo.go", b"package demo\n")]);
        let (status, out) = put(&fx, MODULE, "v1.9.8.zip", legacy.clone()).await;
        let (_, served) = get(&fx, &format!("{MODULE}/@v/v1.9.8.zip")).await;
        if status != StatusCode::CREATED || served != legacy {
            wrong.push(format!("legacy zip: PUT {status} {out}"));
        }
        publish(&fx, MODULE, "v1.9.9").await;
        fx.teardown().await;
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The chunked `/api/v1/uploads` flow and the single REST PUT also write
    /// rows the goproxy routes serve: a client-named module and version on
    /// the chunked one, the first two path segments on the REST one (a
    /// one-element module path such as `example.com`).
    #[tokio::test]
    async fn uploads_outside_the_goproxy_routes_are_checked_too_7409() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        let garbage = Bytes::from_static(b"this is not a zip");
        let mut wrong = Vec::new();
        for (version, ok) in [("v9.9.9", false), ("v1.0.0", true)] {
            let module = "example.com/demo";
            let body = if ok {
                super::test_zip::test_module_zip(module, version, "chunked")
            } else {
                garbage.clone()
            };
            let (status, out) = fx
                .chunked_upload(
                    &format!("{module}/{version}/{version}.zip"),
                    &body,
                    serde_json::json!({ "artifact_name": module, "artifact_version": version }),
                    false,
                )
                .await;
            let (served, _) = get(&fx, &format!("{module}/@v/{version}.zip")).await;
            let want = if ok {
                (true, StatusCode::OK)
            } else {
                (false, StatusCode::NOT_FOUND)
            };
            if (status.is_success(), served) != want {
                wrong.push(format!(
                    "chunked {version}: {status} {}, GET {served}",
                    String::from_utf8_lossy(&out)
                ));
            }
        }
        for (version, ok) in [("v9.9.9", false), ("v1.0.0", true)] {
            let body = if ok {
                super::test_zip::test_module_zip("example.com", version, "rest")
            } else {
                garbage.clone()
            };
            let put = crate::api::handlers::repositories::upload_artifact(
                axum::extract::State(fx.state.clone()),
                axum::Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
                axum::extract::Path((
                    fx.repo_key.clone(),
                    format!("example.com/{version}/{version}.zip"),
                )),
                axum::http::HeaderMap::new(),
                axum::body::Body::from(body),
            )
            .await;
            let (served, _) = get(&fx, &format!("example.com/@v/{version}.zip")).await;
            let want = if ok {
                (true, StatusCode::OK)
            } else {
                (false, StatusCode::NOT_FOUND)
            };
            if (put.is_ok(), served) != want {
                wrong.push(format!("REST {version}: ok={}, GET {served}", put.is_ok()));
            }
        }
        let latest = latest(&fx, "example.com/demo").await;
        fx.teardown().await;
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert_eq!(
            latest, "200 OK v1.0.0",
            "the refused v9.9.9 must not rank first"
        );
    }

    /// Counts the bytes read of a file, seeks aside.
    struct CountedReads<R> {
        inner: R,
        read: u64,
    }

    impl<R: std::io::Read> std::io::Read for CountedReads<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read += n as u64;
            Ok(n)
        }
    }

    impl<R: std::io::Seek> std::io::Seek for CountedReads<R> {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    /// The chunked and REST paths check a module zip of up to 500 MiB: the
    /// check reads its directory and go.mod, not the files in it, and still
    /// refuses what the goproxy PUT refuses.
    #[tokio::test]
    async fn a_stored_module_zip_is_not_read_whole_7409() {
        const MODULE: &str = "example.com/demo";
        const VERSION: &str = "v1.0.0";
        let big = vec![b'x'; 8 << 20];
        let zip = |go_mod: &[u8]| {
            zip_with(&[
                ("example.com/demo@v1.0.0/go.mod", go_mod),
                ("example.com/demo@v1.0.0/big.txt", &big[..]),
            ])
        };
        let good = zip(b"module example.com/demo\n");
        let other = zip(b"module example.com/other\n");

        let mut counted = CountedReads {
            inner: std::io::Cursor::new(&good[..]),
            read: 0,
        };
        let refusal = super::go_module_file_refusal(true, MODULE, VERSION, &mut counted)
            .expect("an in-memory file reads");
        assert_eq!(refusal, None);
        assert!(
            counted.read < 1 << 20,
            "read {} of {} bytes",
            counted.read,
            good.len()
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("module.zip");
        let mut verdicts = Vec::new();
        for body in [&good, &other] {
            std::fs::write(&file, body).expect("write zip");
            verdicts.push(
                super::go_stored_file_refusal("v1.0.0.zip", MODULE, Some(VERSION), &file).await,
            );
        }
        assert_eq!(
            verdicts,
            [
                None,
                Some(
                    "not a module zip for example.com/demo@v1.0.0: \
                     go.mod declares module example.com/other"
                        .to_string()
                )
            ]
        );
    }

    #[test]
    fn go_mod_module_path_reads_line_and_block_form_7409() {
        for (body, want) in [
            ("module example.com/a\n", Some("example.com/a")),
            (
                "// c\nmodule \"example.com/a\" // c\n",
                Some("example.com/a"),
            ),
            ("module (\n\texample.com/a\n)\n", Some("example.com/a")),
            ("module (\n)\n", None),
            ("go 1.21\n", None),
        ] {
            assert_eq!(
                super::go_mod_module_path(body.as_bytes()).as_deref(),
                want,
                "{body:?}"
            );
        }
    }

    #[tokio::test]
    async fn latest_is_the_highest_release_and_the_list_is_in_semver_order_7409() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        let mut got = Vec::new();
        publish(&fx, "example.com/demo", "v1.20.0").await;
        publish(&fx, "example.com/demo", "v1.3.0").await;
        got.push(latest(&fx, "example.com/demo").await);
        publish(&fx, "example.com/demo", "v1.40.0-beta.1").await;
        got.push(latest(&fx, "example.com/demo").await);
        // A prerelease ranks above a pseudo-version, whatever their precedence.
        publish(&fx, "example.com/pre", "v1.0.0-beta.1").await;
        publish(
            &fx,
            "example.com/pre",
            "v1.1.0-0.20990101000000-abcdefabcdef",
        )
        .await;
        got.push(latest(&fx, "example.com/pre").await);
        for version in ["v1.2.0", "v1.10.0", "v1.9.0", "v1.10.0-rc.1"] {
            publish(&fx, "example.com/demo2", version).await;
        }
        let (status, list) = get(&fx, "example.com/demo2/@v/list").await;
        got.push(format!(
            "{status} {}",
            String::from_utf8_lossy(&list).replace('\n', " ")
        ));
        fx.teardown().await;
        assert_eq!(
            got,
            [
                "200 OK v1.20.0",
                "200 OK v1.20.0",
                "200 OK v1.0.0-beta.1",
                "200 OK v1.2.0 v1.9.0 v1.10.0-rc.1 v1.10.0",
            ]
        );
    }

    #[test]
    fn go_versions_order_by_semver_precedence_7409() {
        let mut versions: Vec<String> = [
            "v1.10.0",
            "v2.0.0+incompatible",
            "v1.2.0",
            "not-a-version",
            "v1.10.0-rc.1",
            "v1.10.0-alpha",
            "v1.9.0",
        ]
        .map(String::from)
        .to_vec();
        versions.sort_by(|a, b| super::go_version_cmp(a, b));
        assert_eq!(
            versions,
            [
                "not-a-version",
                "v1.2.0",
                "v1.9.0",
                "v1.10.0-alpha",
                "v1.10.0-rc.1",
                "v1.10.0",
                "v2.0.0+incompatible",
            ]
        );
    }

    #[test]
    fn go_latest_follows_the_go_command_7409() {
        for (versions, want) in [
            (
                &["v1.20.0", "v1.3.0", "v1.40.0-beta.1"][..],
                Some("v1.20.0"),
            ),
            (
                &["v1.0.0-beta.1", "v1.1.0-0.20990101000000-abcdefabcdef"][..],
                Some("v1.0.0-beta.1"),
            ),
            (
                &[
                    "v0.0.0-20200101000000-aaaaaaaaaaaa",
                    "v0.0.0-20210101000000-bbbbbbbbbbbb",
                ][..],
                Some("v0.0.0-20210101000000-bbbbbbbbbbbb"),
            ),
            (
                &["v2.0.0+incompatible", "v1.9.0"][..],
                Some("v2.0.0+incompatible"),
            ),
            (&["latest", "1.0.0"][..], None),
        ] {
            assert_eq!(
                super::go_latest(versions.iter().copied()),
                want,
                "{versions:?}"
            );
        }
    }

    #[test]
    fn pseudo_versions_are_told_apart_7409() {
        let pseudo = |v: &str| super::is_go_pseudo_version(&super::go_semver(v).unwrap());
        for v in [
            "v0.0.0-20210101000000-abcdef123456",
            "v1.2.4-0.20210101000000-abcdef123456",
            "v1.2.3-pre.0.20210101000000-abcdef123456",
            "v2.0.1-0.20210101000000-abcdef123456+incompatible",
        ] {
            assert!(pseudo(v), "{v}");
        }
        for v in [
            "v1.0.0",
            "v1.0.0-beta.1",
            "v1.2.3-20210101000000-abcdef123456",
            "v0.0.0-2021010100000-abcdef123456",
            "v1.2.4-0.20210101000000-",
        ] {
            assert!(!pseudo(v), "{v}");
        }
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod release_delete_5626_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    /// A published module is a release: a repository owner who isn't an admin
    /// gets 409 deleting its zip or go.mod by the stored path
    #[tokio::test]
    async fn published_module_delete_needs_an_admin_5626() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        tdh::grant_repo_role(&fx.pool, fx.repo_id, fx.user_id, "repository-owner").await;
        for (leaf, body) in [
            (
                "v1.2.3.zip",
                super::test_zip::test_module_zip("example.com/kept", "v1.2.3", "5626"),
            ),
            (
                "v1.2.3.mod",
                bytes::Bytes::from_static(b"module example.com/kept\n"),
            ),
        ] {
            let (status, out) = tdh::send(
                fx.router_with_auth(super::router()),
                tdh::put(format!("/{}/example.com/kept/@v/{leaf}", fx.repo_key), body),
            )
            .await;
            assert!(
                status.is_success(),
                "{leaf}: {}",
                String::from_utf8_lossy(&out)
            );
        }
        let paths = [
            "example.com/kept/v1.2.3/v1.2.3.zip",
            "example.com/kept/v1.2.3/go.mod",
        ];
        let mut got = Vec::new();
        for path in paths {
            got.push(
                crate::api::handlers::repositories::delete_artifact(
                    axum::extract::State(fx.state.clone()),
                    axum::Extension(Some(tdh::make_auth(fx.user_id, &fx.username))),
                    axum::extract::Path((fx.repo_key.clone(), path.to_string())),
                    axum::extract::Query(Default::default()),
                    axum::http::HeaderMap::new(),
                )
                .await,
            );
        }
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM artifacts \
             WHERE repository_id = $1 AND path = ANY($2) AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .bind(&paths[..])
        .fetch_one(&fx.pool)
        .await
        .unwrap();
        fx.teardown().await;
        for r in &got {
            assert!(
                matches!(r, Err(crate::error::AppError::Conflict(_))),
                "{r:?}"
            );
        }
        assert_eq!(live, 2, "both files stay published");
    }
}

/// #4103: scan-on-proxy on Go module zips, Remote and Virtual, through the
/// shared archive scenarios, plus the Go identity rule.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod scan_on_proxy_4103 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{archive_scan_suite, ArchiveCase};
    use crate::api::handlers::proxy_scan_archive::{self, ArchiveIdentity};

    const MODULE: &str = "example.com/dtf/Scanned";
    const VERSION: &str = "v1.0.0";

    fn zip_of(entries: &[(&str, String)]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            for (name, data) in entries {
                zip.start_file(*name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                std::io::Write::write_all(&mut zip, data.as_bytes()).unwrap();
            }
            zip.finish().unwrap();
        }
        buf.into_inner()
    }

    /// A real module zip for `module@version` whose `go.mod` declares
    /// `declared`. The random comment keeps every fixture's digest unique.
    fn module_zip(module: &str, version: &str, declared: &str) -> Vec<u8> {
        zip_of(&[
            (
                &format!("{module}@{version}/go.mod"),
                format!("module {declared} // {}\n\ngo 1.21\n", uuid::Uuid::new_v4()),
            ),
            (
                &format!("{module}@{version}/x.go"),
                "package x\n".to_string(),
            ),
        ])
    }

    fn case(_mock: &str) -> ArchiveCase {
        let upstream = build_go_upstream_path(MODULE, VERSION, "zip");
        ArchiveCase {
            format: "go",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/{}/@v/{VERSION}.zip", encode_module_path(MODULE))),
            package_path: format!("/{upstream}"),
            extra: Vec::new(),
            body: module_zip(MODULE, VERSION, MODULE),
            recorded_path: upstream,
            file: format!("{VERSION}.zip"),
            pin: Some(crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::Go,
                MODULE,
                VERSION,
            )),
        }
    }

    archive_scan_suite!(case);

    /// #4365 item 3: a `?` in the version moves the route's suffix into the
    /// upstream query, so `v1.0.0.zip%3F.mod` asked the upstream for the
    /// module zip on the unscanned `.mod` (and `.info`) route and served it,
    /// even while the zip route withheld the same bytes. Refused with 400 on
    /// every operation of a proxying repository, before any upstream fetch.
    #[tokio::test]
    async fn a_query_smuggled_into_the_version_is_refused() {
        let Some(rig) = proxy_scan_archive::test_support::Rig::new(case, Some("fail_closed")).await
        else {
            return;
        };
        let module = encode_module_path(MODULE);
        for key in [rig.fx.repo_key.clone(), rig.virtual_key.clone()] {
            for op in [
                format!("@v/{VERSION}.zip%3F.mod"),
                format!("@v/{VERSION}.zip%3F.info"),
                format!("@v/{VERSION}.zip%3Fx.zip"),
                format!("@v/{VERSION}.zip%23.mod"),
                format!("@v/{VERSION}.zip%3B.mod"),
            ] {
                let (status, body, _) = crate::api::handlers::test_db_helpers::send_with_headers(
                    crate::api::handlers::test_db_helpers::router_anon(
                        super::router(),
                        rig.state.clone(),
                    ),
                    crate::api::handlers::test_db_helpers::get(format!("/{key}/{module}/{op}")),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{key} {op}");
                assert_ne!(&body[..], &rig.case.body[..], "{key} {op}");
            }
        }
        assert_eq!(
            rig.package_fetches().await,
            0,
            "nothing reached the upstream"
        );
        // The well-formed zip route still answers through the gate.
        let (status, _, _) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::LOCKED);
        rig.teardown().await;
    }

    #[test]
    fn a_zip_that_is_the_requested_module_is_pinned_as_it() {
        let pinned =
            ArchiveIdentity::Pinned(crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::Go,
                MODULE,
                VERSION,
            ));
        let zip = Bytes::from(module_zip(MODULE, VERSION, MODULE));
        assert_eq!(go_zip_identity(MODULE, VERSION, &zip), pinned);
        // A pre-modules zip has no go.mod; the prefix still has to hold.
        let legacy = Bytes::from(zip_of(&[(
            &format!("{MODULE}@{VERSION}/x.go"),
            "package x\n".to_string(),
        )]));
        assert_eq!(go_zip_identity(MODULE, VERSION, &legacy), pinned);
        // A quoted module path with a trailing comment is the same module.
        let quoted = Bytes::from(zip_of(&[(
            &format!("{MODULE}@{VERSION}/go.mod"),
            format!("// header\nmodule \"{MODULE}\" // c\n"),
        )]));
        assert_eq!(go_zip_identity(MODULE, VERSION, &quoted), pinned);
    }

    #[test]
    fn a_zip_that_is_not_the_requested_module_is_unestablished() {
        // go.mod names another module.
        let other = Bytes::from(module_zip(MODULE, VERSION, "example.com/other"));
        assert!(matches!(
            go_zip_identity(MODULE, VERSION, &other),
            ArchiveIdentity::Disagrees(_)
        ));
        // Files of another version (the version lives only in the prefix).
        let wrong_version = Bytes::from(module_zip(MODULE, "v2.0.0", MODULE));
        assert!(matches!(
            go_zip_identity(MODULE, VERSION, &wrong_version),
            ArchiveIdentity::Disagrees(_)
        ));
        // One stray entry outside the prefix is enough.
        let stray = Bytes::from(zip_of(&[
            (
                &format!("{MODULE}@{VERSION}/go.mod"),
                format!("module {MODULE}\n"),
            ),
            ("other@v1.0.0/x.go", "package x\n".to_string()),
        ]));
        assert!(matches!(
            go_zip_identity(MODULE, VERSION, &stray),
            ArchiveIdentity::Disagrees(_)
        ));
        // Not a zip, an empty zip, a go.mod with no module directive.
        for bytes in [
            Bytes::from_static(b"not a zip"),
            Bytes::from(zip_of(&[])),
            Bytes::from(zip_of(&[(
                &format!("{MODULE}@{VERSION}/go.mod"),
                "go 1.21\n".to_string(),
            )])),
        ] {
            assert!(matches!(
                go_zip_identity(MODULE, VERSION, &bytes),
                ArchiveIdentity::Unreadable(_)
            ));
        }
    }
}

/// #4365 item 1: Go decides by route (every `.zip` on the zip route is a
/// package); the cache key is the encoded `{module}/@v/{version}.zip` path.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn go_zip_serve_key_table() {
        for (module, version, key) in [
            (
                "golang.org/x/text",
                "v0.3.0",
                "golang.org/x/text/@v/v0.3.0.zip",
            ),
            (
                "github.com/Azure/go-sdk",
                "v1.2.3-RC1",
                "github.com/!azure/go-sdk/@v/v1.2.3-!r!c1.zip",
            ),
        ] {
            let got = go_zip_serve_key(module, version);
            assert_eq!(got.cache_key, key);
            assert!(got.scannable);
        }
    }
}

/// Archives with two entries at one path (see `services::archive_entry_paths`):
/// the format's reader takes the first copy and the scan extractor keeps the
/// last, so the gate establishes no identity for them.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod duplicate_entry_tests {
    use super::*;
    use crate::api::handlers::proxy_helpers::ProxyScanIdentity;
    use crate::api::handlers::proxy_scan_archive::test_support::archive_identities;
    use crate::models::repository::RepositoryFormat as DupFormat;
    #[allow(unused_imports)]
    use crate::services::archive_entry_paths::test_support::{tar_gz_with, tar_with, zip_with};

    fn unestablished(identity: &ProxyScanIdentity) -> bool {
        matches!(identity, ProxyScanIdentity::Unestablished)
    }

    #[tokio::test]
    async fn a_module_zip_with_two_go_mod_entries_is_not_established() {
        let module = "example.com/demo";
        let kind = || GoModuleZip {
            module,
            version: "v1.0.0",
        };
        let check = |bytes: &[u8]| archive_identities(kind(), DupFormat::Go, "v1.0.0.zip", bytes);
        let good: &[u8] = b"module example.com/demo\n";
        let other: &[u8] = b"module example.com/demo\n\nrequire example.com/other v0.0.1\n";
        let dup = zip_with(&[
            ("example.com/demo@v1.0.0/go.mod", good),
            ("example.com/demo@v1.0.0/a.go", b"package demo\n"),
            ("example.com/demo@v1.0.0/./go.mod", other),
        ]);
        let (own, gate) = check(&dup);
        assert!(
            matches!(own, ProxyScanIdentity::Established(_)),
            "the reader takes the first copy"
        );
        assert!(unestablished(&gate));
        let single = zip_with(&[
            ("example.com/demo@v1.0.0/go.mod", good),
            ("example.com/demo@v1.0.0/a.go", b"package demo\n"),
        ]);
        assert!(matches!(
            check(&single).1,
            ProxyScanIdentity::Established(_)
        ));
    }
}

/// #5344: the checksum database is cached through the Go Remote's proxy
/// cache. Each test drives the goproxy router against a mock checksum
/// database (standing in for `https://sum.golang.org`) and counts the
/// requests it receives. The Remote's mutable-path TTL is `0` throughout, so
/// a path cached as mutable is revalidated on every request: a path that is
/// requested twice but reaches the mock once is immutable. Each outage is
/// tested twice: a sumdb answering `503` to everything (`take_down`), and an
/// unreachable one, a closed port (`unreachable_sumdb`).
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod sumdb_cache_5344_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use wiremock::matchers::{method as wm_method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TILE: &str = "tile/8/0/000";
    const PARTIAL_TILE: &str = "tile/8/1/x001/234.p/5";
    const LOOKUP: &str = "lookup/golang.org/x/text@v0.14.0";
    const LATEST: &str = "latest";
    const LOOKUP_BODY: &str = "12345\n\
        golang.org/x/text v0.14.0 h1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=\n\
        golang.org/x/text v0.14.0/go.mod h1:18ZOQIKpY8NJVqYksKHtTdi31H5itFRjB5/qKTNYzSU=\n\
        \n\
        go.sum database tree\n\
        23000000\n\
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
        \n\
        \u{2014} sum.golang.org Az3grlmtEb1n\n";

    fn latest_body(size: u64) -> String {
        format!(
            "go.sum database tree\n{size}\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n\
             \u{2014} sum.golang.org Az3grlmtEb1n\n"
        )
    }

    fn hash_tile(width: usize) -> Vec<u8> {
        vec![0x5a; width * SUMDB_HASH_SIZE]
    }

    async fn mount(server: &MockServer, path: &str, body: Vec<u8>) {
        Mock::given(wm_method("GET"))
            .and(wm_path(format!("/{path}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(server)
            .await;
    }

    /// The tiles, the lookup and the tree head, mounted on `server`.
    async fn mount_sumdb(server: &MockServer, latest_size: u64) {
        mount(server, TILE, hash_tile(256)).await;
        mount(server, PARTIAL_TILE, hash_tile(5)).await;
        mount(server, LOOKUP, LOOKUP_BODY.as_bytes().to_vec()).await;
        mount(server, LATEST, latest_body(latest_size).into_bytes()).await;
    }

    /// Take the checksum database down: from now on it answers every request
    /// with `503`, and its request log starts empty. (Dropping a wiremock
    /// server does not do this: the server goes back to a shared pool and
    /// keeps listening.)
    async fn take_down(server: &MockServer) {
        server.reset().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(503))
            .mount(server)
            .await;
    }

    /// A base URL nothing listens on (a port bound and released), so a fetch
    /// from it fails with a connection error: the sumdb unreachable.
    fn unreachable_sumdb() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    }

    /// Requests `server` has received for `path`.
    async fn hits(server: &MockServer, path: &str) -> usize {
        let want = format!("/{path}");
        server
            .received_requests()
            .await
            .expect("request recording is on")
            .iter()
            .filter(|r| r.url.path() == want)
            .count()
    }

    /// GET `sumdb/sum.golang.org/{path}` on `repo_key` with the checksum
    /// database at `sumdb`.
    async fn get_sumdb(
        app: &Router,
        sumdb: &str,
        repo_key: &str,
        path: &str,
    ) -> (StatusCode, Bytes, HeaderMap) {
        SUMDB_UPSTREAM_BASE_OVERRIDE
            .scope(
                sumdb.to_string(),
                tdh::send_with_headers(
                    app.clone(),
                    tdh::get(format!("/{repo_key}/sumdb/sum.golang.org/{path}")),
                ),
            )
            .await
    }

    /// Make every mutable path of `repo_id` expire the moment it is cached.
    async fn expire_mutable_paths_at_once(pool: &PgPool, repo_id: uuid::Uuid) {
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'cache_ttl_secs', '0')",
        )
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("set cache_ttl_secs");
    }

    /// A Go Remote whose configured upstream is a module proxy that is never
    /// contacted, wired with a real proxy cache, with mutable paths expiring
    /// at once.
    async fn go_remote() -> Option<(tdh::Fixture, SharedState, tempfile::TempDir, Router)> {
        let fx = tdh::Fixture::setup("remote", "go").await?;
        expire_mutable_paths_at_once(&fx.pool, fx.repo_id).await;
        let (state, cache) = tdh::rewire_remote_proxy(&fx, "https://goproxy.example.test").await;
        let app = tdh::router_anon(super::router(), state.clone());
        Some((fx, state, cache, app))
    }

    #[tokio::test]
    async fn sumdb_tiles_and_lookup_are_served_from_cache_with_the_sumdb_unreachable() {
        let Some((fx, _state, _cache, app)) = go_remote().await else {
            return;
        };
        let server = MockServer::start().await;
        mount_sumdb(&server, 100).await;
        let sumdb = server.uri();
        let expected: [(&str, Vec<u8>); 3] = [
            (TILE, hash_tile(256)),
            (PARTIAL_TILE, hash_tile(5)),
            (LOOKUP, LOOKUP_BODY.as_bytes().to_vec()),
        ];

        for (path, body) in &expected {
            for _ in 0..2 {
                let (status, served, _) = get_sumdb(&app, &sumdb, &fx.repo_key, path).await;
                assert_eq!(status, StatusCode::OK, "{path}");
                assert_eq!(&served[..], &body[..], "{path}");
            }
        }
        for (path, _) in &expected {
            assert_eq!(
                hits(&server, path).await,
                1,
                "{path} is immutable: cached once, never revalidated"
            );
        }

        // The checksum database goes down: a second `go mod download` of the
        // seeded module still verifies, without contacting it.
        take_down(&server).await;
        for (path, body) in &expected {
            let (status, served, headers) = get_sumdb(&app, &sumdb, &fx.repo_key, path).await;
            assert_eq!(status, StatusCode::OK, "{path} offline");
            assert_eq!(&served[..], &body[..], "{path} offline");
            assert!(
                headers.get(axum::http::header::WARNING).is_none(),
                "{path}: an immutable entry is fresh, not served stale"
            );
            assert_eq!(hits(&server, path).await, 0, "{path}: no upstream contact");
        }
        // And unreachable: a connection error, not an upstream answer.
        let gone = unreachable_sumdb();
        for (path, body) in &expected {
            let (status, served, headers) = get_sumdb(&app, &gone, &fx.repo_key, path).await;
            assert_eq!(status, StatusCode::OK, "{path} unreachable");
            assert_eq!(&served[..], &body[..], "{path} unreachable");
            assert!(headers.get(axum::http::header::WARNING).is_none(), "{path}");
        }
        fx.teardown().await;
    }

    #[tokio::test]
    async fn sumdb_latest_revalidates_after_its_ttl_and_is_served_stale_when_down() {
        let Some((fx, _state, _cache, app)) = go_remote().await else {
            return;
        };
        let server = MockServer::start().await;
        mount_sumdb(&server, 100).await;
        let sumdb = server.uri();

        for _ in 0..2 {
            let (status, served, _) = get_sumdb(&app, &sumdb, &fx.repo_key, LATEST).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(served, latest_body(100).as_bytes());
        }
        assert_eq!(
            hits(&server, LATEST).await,
            2,
            "`latest` is mutable: past its TTL it is fetched again"
        );

        // The tree grows upstream; the next request past the TTL sees it.
        server.reset().await;
        mount_sumdb(&server, 200).await;
        let (status, served, headers) = get_sumdb(&app, &sumdb, &fx.repo_key, LATEST).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(served, latest_body(200).as_bytes());
        assert!(headers.get(axum::http::header::WARNING).is_none());
        assert_eq!(hits(&server, LATEST).await, 1);

        // The checksum database goes down: the last tree head is served stale.
        take_down(&server).await;
        let (status, served, headers) = get_sumdb(&app, &sumdb, &fx.repo_key, LATEST).await;
        assert_eq!(
            hits(&server, LATEST).await,
            1,
            "past its TTL it was retried"
        );
        assert_eq!(status, StatusCode::OK, "stale-if-error");
        assert_eq!(served, latest_body(200).as_bytes());
        assert_eq!(
            headers
                .get(axum::http::header::WARNING)
                .and_then(|v| v.to_str().ok()),
            Some(proxy_helpers::STALE_WARNING)
        );
        assert!(headers.get(proxy_helpers::STALE_SINCE_HEADER).is_some());

        // Unreachable (connection refused): served stale the same way.
        let (status, served, headers) =
            get_sumdb(&app, &unreachable_sumdb(), &fx.repo_key, LATEST).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "stale-if-error on a connection error"
        );
        assert_eq!(served, latest_body(200).as_bytes());
        assert_eq!(
            headers
                .get(axum::http::header::WARNING)
                .and_then(|v| v.to_str().ok()),
            Some(proxy_helpers::STALE_WARNING)
        );
        fx.teardown().await;
    }

    #[tokio::test]
    async fn sumdb_cache_only_serves_what_is_cached_and_never_contacts_the_sumdb() {
        let Some((fx, _state, _cache, app)) = go_remote().await else {
            return;
        };
        let server = MockServer::start().await;
        mount_sumdb(&server, 100).await;
        mount(&server, "tile/8/0/001", hash_tile(256)).await;
        let sumdb = server.uri();

        // Seed while online.
        for path in [TILE, LOOKUP, LATEST] {
            let (status, _, _) = get_sumdb(&app, &sumdb, &fx.repo_key, path).await;
            assert_eq!(status, StatusCode::OK, "seed {path}");
        }
        crate::services::upstream_mode::save_upstream_mode(
            &fx.pool,
            fx.repo_id,
            crate::services::upstream_mode::UpstreamMode::CacheOnly,
        )
        .await
        .expect("store cache_only");

        for path in [TILE, LOOKUP] {
            let (status, _, headers) = get_sumdb(&app, &sumdb, &fx.repo_key, path).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert!(headers.get(axum::http::header::WARNING).is_none(), "{path}");
        }
        // The expired tree head is served as it is, marked stale.
        let (status, served, headers) = get_sumdb(&app, &sumdb, &fx.repo_key, LATEST).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(served, latest_body(100).as_bytes());
        assert!(headers.get(axum::http::header::WARNING).is_some());
        // A tile that was never seeded is a miss, answered without contact.
        let (status, _, _) = get_sumdb(&app, &sumdb, &fx.repo_key, "tile/8/0/001").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        for (path, seeded) in [(TILE, 1), (LOOKUP, 1), (LATEST, 1), ("tile/8/0/001", 0)] {
            assert_eq!(
                hits(&server, path).await,
                seeded,
                "{path}: no contact once cache-only"
            );
        }
        fx.teardown().await;
    }

    #[tokio::test]
    async fn sumdb_fetches_pass_the_upstream_filter() {
        let Some((fx, _state, _cache, app)) = go_remote().await else {
            return;
        };
        crate::services::upstream_filter::save_upstream_filter(
            &fx.pool,
            fx.repo_id,
            &crate::services::upstream_filter::UpstreamFilter {
                include_patterns: Vec::new(),
                exclude_patterns: vec!["/lookup/golang\\.org/x/".to_string()],
            },
        )
        .await
        .expect("store upstream filter");
        let server = MockServer::start().await;
        mount_sumdb(&server, 100).await;
        let sumdb = server.uri();

        let (status, _, _) = get_sumdb(&app, &sumdb, &fx.repo_key, LOOKUP).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "excluded by the filter");
        let (status, _, _) = get_sumdb(&app, &sumdb, &fx.repo_key, TILE).await;
        assert_eq!(status, StatusCode::OK, "not excluded");
        assert_eq!(hits(&server, LOOKUP).await, 0);
        assert_eq!(hits(&server, TILE).await, 1);
        fx.teardown().await;
    }

    #[tokio::test]
    async fn sumdb_on_a_virtual_is_cached_through_its_remote_member() {
        let Some(fx) = tdh::Fixture::setup("virtual", "go").await else {
            return;
        };
        let (member_id, _member_key, member_dir) = tdh::create_repo(&fx.pool, "remote", "go").await;
        expire_mutable_paths_at_once(&fx.pool, member_id).await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 1)",
        )
        .bind(fx.repo_id)
        .bind(member_id)
        .execute(&fx.pool)
        .await
        .expect("add remote member");
        let cache = tempfile::tempdir().expect("tempdir");
        let cache_path = cache.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), cache_path, proxy);
        let app = tdh::router_with_auth(
            super::router(),
            state,
            tdh::admin_auth(fx.user_id, &fx.username),
        );
        let server = MockServer::start().await;
        mount_sumdb(&server, 100).await;
        let sumdb = server.uri();

        let mut statuses = Vec::new();
        for _ in 0..2 {
            statuses.push(get_sumdb(&app, &sumdb, &fx.repo_key, TILE).await.0);
        }
        let tile_hits = hits(&server, TILE).await;
        take_down(&server).await;
        let offline = get_sumdb(&app, &sumdb, &fx.repo_key, TILE).await.0;
        let offline_hits = hits(&server, TILE).await;
        let unreachable = get_sumdb(&app, &unreachable_sumdb(), &fx.repo_key, TILE)
            .await
            .0;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;
        assert_eq!(statuses, [StatusCode::OK, StatusCode::OK]);
        assert_eq!(tile_hits, 1, "cached in the Remote member");
        assert_eq!(offline, StatusCode::OK, "served from the member's cache");
        assert_eq!(offline_hits, 0);
        assert_eq!(
            unreachable,
            StatusCode::OK,
            "served with the sumdb unreachable"
        );
    }

    /// #6494 review: an anonymous checksum lookup on a public Go virtual whose
    /// members are all private keeps the pass-through to the checksum
    /// database. The `go` command uses the first `GOPROXY` entry that answers
    /// `supported`, so a 401 here failed verification of public modules
    #[tokio::test]
    async fn sumdb_on_a_public_virtual_over_private_members_passes_through_for_anonymous_6494() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (virtual_id, virtual_key, virtual_dir) = tdh::create_repo(&pool, "virtual", "go").await;
        let (member_id, _member_key, member_dir) = tdh::create_repo(&pool, "remote", "go").await;
        tdh::link_virtual_member(&pool, virtual_id, member_id, 1).await;
        tdh::publish_repo(&pool, virtual_id).await;
        let cache = tempfile::tempdir().expect("tempdir");
        let cache_path = cache.path().to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(pool.clone(), cache_path);
        let state = tdh::build_state_with_proxy(pool.clone(), cache_path, proxy);
        let app = tdh::router_anon(super::router(), state);
        let server = MockServer::start().await;
        mount_sumdb(&server, 100).await;
        let sumdb = server.uri();

        let mut answers = Vec::new();
        for path in [LOOKUP, LATEST, TILE] {
            let (status, body, _) = get_sumdb(&app, &sumdb, &virtual_key, path).await;
            answers.push((path, status, body));
        }
        let lookup_hits = hits(&server, LOOKUP).await;

        tdh::cleanup_member_repo(&pool, member_id, &member_dir).await;
        tdh::cleanup_member_repo(&pool, virtual_id, &virtual_dir).await;
        for (path, status, _) in &answers {
            assert_eq!(*status, StatusCode::OK, "{path}: not the 401 challenge");
        }
        assert_eq!(&answers[0].2[..], LOOKUP_BODY.as_bytes());
        assert_eq!(lookup_hits, 1, "answered by the checksum database");
    }

    #[test]
    fn sumdb_body_check_accepts_only_real_shapes() {
        assert!(sumdb_body_is_plausible(TILE, &hash_tile(256), None));
        assert!(!sumdb_body_is_plausible(TILE, &hash_tile(255), None));
        assert!(!sumdb_body_is_plausible(
            TILE,
            b"<html>captive portal</html>",
            None
        ));
        assert!(sumdb_body_is_plausible(PARTIAL_TILE, &hash_tile(5), None));
        assert!(!sumdb_body_is_plausible(
            PARTIAL_TILE,
            &hash_tile(256),
            None
        ));
        assert!(sumdb_body_is_plausible(
            "tile/8/data/x123/456",
            b"golang.org/x/text v0.14.0 h1:x=\n",
            None
        ));
        assert!(!sumdb_body_is_plausible("tile/8/data/000", b"", None));
        assert!(!sumdb_body_is_plausible(
            "tile/8/0/0001",
            &hash_tile(256),
            None
        ));
        assert!(!sumdb_body_is_plausible(
            "tile/8/0/000.p/256",
            &hash_tile(256),
            None
        ));
        assert!(!sumdb_body_is_plausible(
            "tile/x/0/000",
            &hash_tile(256),
            None
        ));
        assert!(sumdb_body_is_plausible(
            LOOKUP,
            LOOKUP_BODY.as_bytes(),
            None
        ));
        assert!(!sumdb_body_is_plausible(
            LOOKUP,
            b"not found: unknown module",
            None
        ));
        assert!(!sumdb_body_is_plausible(
            LOOKUP,
            LOOKUP_BODY.as_bytes(),
            Some("gzip")
        ));
        assert!(sumdb_body_is_plausible(
            LATEST,
            latest_body(1).as_bytes(),
            Some("identity")
        ));
        assert!(!sumdb_body_is_plausible(LATEST, b"", None));
    }

    #[test]
    fn sumdb_cache_path_lowercases_the_host_and_keeps_the_path() {
        assert_eq!(
            sumdb_cache_path("Sum.Golang.Org", "lookup/github.com/!azure/sdk@v1.0.0"),
            "sumdb/sum.golang.org/lookup/github.com/!azure/sdk@v1.0.0"
        );
        assert_eq!(
            sumdb_upstream_url("SUM.golang.org", "tile/8/0/000"),
            "https://sum.golang.org/tile/8/0/000"
        );
    }

    #[test]
    fn sumdb_paths_with_a_query_are_refused_on_a_proxying_repo() {
        let mut repo = tdh::make_repo_info(
            uuid::Uuid::new_v4(),
            "go-remote",
            std::path::Path::new("/tmp"),
            "remote",
            Some("https://goproxy.example.test"),
        );
        let request = GoProxyRequest::SumDb {
            host: "sum.golang.org".to_string(),
            path: "tile/8/0/000?x=/y".to_string(),
        };
        assert!(reject_ambiguous_go_request(&repo, &request).is_err());
        repo.repo_type = "hosted".to_string();
        assert!(reject_ambiguous_go_request(&repo, &request).is_ok());
    }
}

// ---------------------------------------------------------------------------
// #6214: `@v/list`, `@latest` and `.info` answer an upstream outage with the
// same retryable 502/503 as `.mod`, not with the 404 `go` reads as "missing".
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod upstream_failure_6214_unit_tests {
    use super::{upstream_failure, virtual_list_is_outage};
    use axum::http::StatusCode;

    #[test]
    fn test_only_an_unavailable_member_failure_is_surfaced() {
        let unavailable = super::proxy_helpers::member_unavailable_response();
        assert_eq!(
            upstream_failure(unavailable).map(|r| r.status()),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        let miss = axum::response::IntoResponse::into_response((StatusCode::NOT_FOUND, "miss"));
        assert!(
            upstream_failure(miss).is_none(),
            "an upstream 404 stays a miss"
        );
        // A failure marked unavailable keeps its own 5xx (`.mod`'s 502)...
        let mut bad_gateway =
            axum::response::IntoResponse::into_response((StatusCode::BAD_GATEWAY, "upstream"));
        bad_gateway
            .extensions_mut()
            .insert(super::proxy_helpers::MemberUnavailable);
        assert_eq!(
            upstream_failure(bad_gateway).map(|r| r.status()),
            Some(StatusCode::BAD_GATEWAY)
        );
        // ...and is never passed through as a 4xx `go` could fall through on.
        let mut not_5xx =
            axum::response::IntoResponse::into_response((StatusCode::NOT_FOUND, "odd"));
        not_5xx
            .extensions_mut()
            .insert(super::proxy_helpers::MemberUnavailable);
        assert_eq!(
            upstream_failure(not_5xx).map(|r| r.status()),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        // A permanent refusal (`.mod`'s 502 for an upstream 401/403) is a miss.
        let refused =
            axum::response::IntoResponse::into_response((StatusCode::BAD_GATEWAY, "refused"));
        assert!(upstream_failure(refused).is_none());
    }

    #[test]
    fn test_virtual_list_is_an_outage_only_when_nothing_answered() {
        assert!(
            !virtual_list_is_outage(&[], false, false),
            "plain misses are a 404"
        );
        assert!(virtual_list_is_outage(&[], false, true));
        assert!(
            !virtual_list_is_outage(&["v1.0.0".to_string()], false, true),
            "a partial listing is still served"
        );
        assert!(
            !virtual_list_is_outage(&[], true, true),
            "a member that answered an empty list is not an outage (#6211)"
        );
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod upstream_failure_6214_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;
    use uuid::Uuid;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The upstream answers 500 for every document of this module.
    const ERRORING: &str = "example.com/upstream-500";
    /// The upstream answers 429 for every document of this module.
    const RATE_LIMITED: &str = "example.com/upstream-429";
    /// The upstream answers 410 for every document of this module.
    const GONE: &str = "example.com/upstream-410";
    /// Not mounted: wiremock answers 404.
    const ABSENT: &str = "example.com/upstream-404";
    /// The upstream answers 401 for every document of this module.
    const UNAUTHORIZED: &str = "example.com/upstream-401";
    /// The upstream answers 403 for every document of this module.
    const FORBIDDEN: &str = "example.com/upstream-403";
    const VERSION: &str = "v1.0.0";

    /// The three metadata routes this issue is about, then `.mod`, whose
    /// status they must match.
    fn routes(repo_key: &str, module: &str) -> [(&'static str, String); 4] {
        [
            ("@v/list", format!("/{repo_key}/{module}/@v/list")),
            ("@latest", format!("/{repo_key}/{module}/@latest")),
            (".info", format!("/{repo_key}/{module}/@v/{VERSION}.info")),
            (".mod", format!("/{repo_key}/{module}/@v/{VERSION}.mod")),
        ]
    }

    struct Rig {
        fx: tdh::Fixture,
        state: crate::api::SharedState,
        extra_repos: Vec<Uuid>,
        _cache_dir: tempfile::TempDir,
        _mock: MockServer,
    }

    impl Rig {
        async fn get(&self, uri: String) -> (StatusCode, axum::http::HeaderMap) {
            let router = tdh::router_anon(super::router(), self.state.clone());
            let (status, _body, headers) = tdh::send_with_headers(router, tdh::get(uri)).await;
            (status, headers)
        }

        /// A public repository of `repo_type` the rig deletes on teardown.
        async fn repo(&mut self, repo_type: &str, upstream: Option<&str>) -> (Uuid, String) {
            let (id, key, _dir) = tdh::create_repo(&self.fx.pool, repo_type, "go").await;
            if let Some(upstream) = upstream {
                sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                    .bind(upstream)
                    .bind(id)
                    .execute(&self.fx.pool)
                    .await
                    .expect("point the remote at its upstream");
            }
            tdh::publish_repo(&self.fx.pool, id).await;
            self.extra_repos.push(id);
            (id, key)
        }

        async fn teardown(self) {
            // Virtuals were created after their members, so delete in reverse.
            for id in self.extra_repos.iter().rev() {
                let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(id)
                    .execute(&self.fx.pool)
                    .await;
            }
            self.fx.teardown().await;
        }
    }

    /// The fixture repo is a public Remote whose upstream is a wiremock.
    async fn setup() -> Option<Rig> {
        let fx = tdh::Fixture::setup("remote", "go").await?;
        let mock = MockServer::start().await;
        for (module, status) in [
            (ERRORING, 500),
            (RATE_LIMITED, 429),
            (GONE, 410),
            (UNAUTHORIZED, 401),
            (FORBIDDEN, 403),
        ] {
            Mock::given(method("GET"))
                .and(path_regex(format!("^/{module}/@")))
                .respond_with(ResponseTemplate::new(status))
                .mount(&mock)
                .await;
        }
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(mock.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("point the remote at its upstream");
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let cache_dir = tempfile::tempdir().expect("tempdir");
        let proxy =
            tdh::build_proxy_service_with_fs(fx.pool.clone(), cache_dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), &fx.storage_dir.to_string_lossy(), proxy);
        Some(Rig {
            fx,
            state,
            extra_repos: Vec::new(),
            _cache_dir: cache_dir,
            _mock: mock,
        })
    }

    /// On a Remote, an upstream that answers 5xx or 429, or cannot be reached,
    /// makes `@v/list`, `@latest` and `.info` answer what `.mod` answers: a
    /// retryable 502/503. Before the fix they answered 404 and `go` moved on
    /// to the next `GOPROXY` entry. An upstream 404 or 410 is still a 404.
    #[tokio::test]
    async fn test_remote_metadata_routes_answer_upstream_failure_like_mod_6214_db() {
        let Some(mut rig) = setup().await else {
            return;
        };
        // Port 1: nothing listens, so the fetch fails fast with a transport error.
        let (_, dead_key) = rig.repo("remote", Some("http://127.0.0.1:1")).await;
        let live_key = rig.fx.repo_key.clone();

        // Misses first, so nothing the failing fetches leave behind can be
        // what answers the 404 checks.
        let mut misses = Vec::new();
        for module in [ABSENT, GONE] {
            for (route, uri) in routes(&live_key, module) {
                misses.push((module, route, rig.get(uri).await.0));
            }
        }

        let mut failures = Vec::new();
        for (repo_key, module) in [
            (live_key.as_str(), ERRORING),
            (live_key.as_str(), RATE_LIMITED),
            (dead_key.as_str(), ABSENT),
        ] {
            let mut statuses = Vec::new();
            for (route, uri) in routes(repo_key, module) {
                statuses.push((route, rig.get(uri).await.0));
            }
            failures.push((module, statuses));
        }
        rig.teardown().await;

        for (module, statuses) in failures {
            let mod_status = statuses[3].1;
            assert!(
                matches!(
                    mod_status,
                    StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE
                ),
                "{module}: .mod answers an upstream failure with 502/503, got {mod_status}"
            );
            for (route, status) in &statuses[..3] {
                assert_eq!(
                    *status, mod_status,
                    "{module}: {route} must answer an upstream failure as .mod does, \
                     not with the 404 `go` reads as a missing module"
                );
            }
        }
        for (module, route, status) in misses {
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{module}: {route} keeps 404 for an upstream that does not have it"
            );
        }
    }

    /// Through a Virtual over a failing Remote the three routes answer the
    /// 503 + `Retry-After` the Virtual's `.mod` already answers; a module the
    /// member's upstream does not have is still a 404.
    #[tokio::test]
    async fn test_virtual_metadata_routes_answer_member_outage_with_503_6214_db() {
        let Some(mut rig) = setup().await else {
            return;
        };
        let (dead_id, _) = rig.repo("remote", Some("http://127.0.0.1:1")).await;
        let (live_virtual, live_key) = rig.repo("virtual", None).await;
        tdh::link_virtual_member(&rig.fx.pool, live_virtual, rig.fx.repo_id, 0).await;
        let (dead_virtual, dead_key) = rig.repo("virtual", None).await;
        tdh::link_virtual_member(&rig.fx.pool, dead_virtual, dead_id, 0).await;

        // Misses first: the member breaker opens after repeated failures,
        // and must not be what answers the 404 checks.
        let mut misses = Vec::new();
        for module in [ABSENT, GONE] {
            for (route, uri) in routes(&live_key, module) {
                misses.push((module, route, rig.get(uri).await.0));
            }
        }

        let mut outages = Vec::new();
        for (repo_key, module) in [
            (live_key.as_str(), ERRORING),
            (live_key.as_str(), RATE_LIMITED),
            (dead_key.as_str(), ABSENT),
        ] {
            for (route, uri) in routes(repo_key, module) {
                let (status, headers) = rig.get(uri).await;
                outages.push((module, route, status, headers.contains_key("retry-after")));
            }
        }
        rig.teardown().await;

        for (module, route, status, retry_after) in outages {
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{module}: {route} through a Virtual must answer a member outage with 503"
            );
            assert!(retry_after, "{module}: {route} 503 carries Retry-After");
        }
        for (module, route, status) in misses {
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{module}: {route} through a Virtual keeps 404 for a module no member has"
            );
        }
    }

    /// An upstream 401/403 to a Remote that has upstream credentials
    /// configured means the credentials no longer work: `@v/list`, `@latest`
    /// and `.info` answer the 502 `.mod` answers (a Virtual over it, 503 +
    /// `Retry-After`), not the 404 that sends `GOPROXY=<ak>,direct` past the
    /// scan gate. Credentials embedded in the upstream URL (`user:pass@`)
    /// count as configured. The same refusal of an anonymous Remote stays a
    /// 404 (an S3-style upstream answers 403 for a key it does not hold).
    #[tokio::test]
    async fn test_credentialed_upstream_refusal_is_not_a_miss_6214_db() {
        if std::env::var("JWT_SECRET").is_err() && std::env::var("SSO_ENCRYPTION_KEY").is_err() {
            // No key to encrypt the Remote's credentials with.
            return;
        }
        let Some(mut rig) = setup().await else {
            return;
        };
        let upstream = rig._mock.uri();
        let (cred_id, cred_key) = rig.repo("remote", Some(&upstream)).await;
        let creds = crate::services::upstream_auth::build_credentials_json(
            &crate::services::upstream_auth::UpstreamAuthType::Bearer {
                token: "expired-token".to_string(),
            },
        );
        crate::services::upstream_auth::save_upstream_auth(&rig.fx.pool, cred_id, "bearer", &creds)
            .await
            .expect("save upstream auth");
        crate::services::upstream_auth::invalidate_upstream_auth_cache(cred_id);
        let (cred_virtual, cred_virtual_key) = rig.repo("virtual", None).await;
        tdh::link_virtual_member(&rig.fx.pool, cred_virtual, cred_id, 0).await;
        // Credentials embedded in the upstream URL are sent as Basic auth
        // (#4452) but are not in the auth configuration.
        let userinfo_upstream = upstream.replacen("://", "://dtf-reader:expired@", 1);
        let (userinfo_id, userinfo_key) = rig.repo("remote", Some(&userinfo_upstream)).await;
        let (userinfo_virtual, userinfo_virtual_key) = rig.repo("virtual", None).await;
        tdh::link_virtual_member(&rig.fx.pool, userinfo_virtual, userinfo_id, 0).await;
        let anon_key = rig.fx.repo_key.clone();

        let mut anonymous = Vec::new();
        let mut credentialed = Vec::new();
        let mut through_virtual = Vec::new();
        for module in [UNAUTHORIZED, FORBIDDEN] {
            // `.mod` answers 502 for any upstream 401/403; the metadata
            // routes keep the anonymous refusal a miss.
            for (route, uri) in routes(&anon_key, module).into_iter().take(3) {
                anonymous.push((module, route, rig.get(uri).await.0));
            }
            for key in [&cred_key, &userinfo_key] {
                let mut statuses = Vec::new();
                for (route, uri) in routes(key, module) {
                    statuses.push((route, rig.get(uri).await.0));
                }
                credentialed.push((module, statuses));
            }
            for key in [&cred_virtual_key, &userinfo_virtual_key] {
                for (route, uri) in routes(key, module).into_iter().take(3) {
                    let (status, headers) = rig.get(uri).await;
                    through_virtual.push((
                        module,
                        route,
                        status,
                        headers.contains_key("retry-after"),
                    ));
                }
            }
        }
        rig.teardown().await;

        for (module, statuses) in credentialed {
            let mod_status = statuses[3].1;
            assert_eq!(
                mod_status,
                StatusCode::BAD_GATEWAY,
                "{module}: .mod answers a credentialed refusal with 502"
            );
            for (route, status) in &statuses[..3] {
                assert_eq!(
                    *status, mod_status,
                    "{module}: {route} must answer a credentialed refusal as .mod does, not 404"
                );
            }
        }
        for (module, route, status, retry_after) in through_virtual {
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{module}: {route} through a Virtual over a credentialed member that is refused"
            );
            assert!(retry_after, "{module}: {route} 503 carries Retry-After");
        }
        for (module, route, status) in anonymous {
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{module}: {route} keeps 404 for a refusal of an anonymous Remote"
            );
        }
    }
    /// `.mod` and `.zip` on a credentialed refusal (#6214). On a Remote both
    /// already answer a 5xx (the proxy error mapping renders an upstream
    /// 401/403 as a 502, the scanned fetch as a 5xx). Through a Virtual the
    /// download walk read the refusal as a miss, so a Virtual whose only
    /// other member misses answered 404 and `go` fell through to `direct`;
    /// it now answers 503 + `Retry-After`, for configured credentials,
    /// credentials in the upstream URL, and a scanning member. A Virtual over
    /// an anonymous Remote keeps the 404.
    #[tokio::test]
    async fn test_credentialed_refusal_on_mod_and_zip_6214_db() {
        if std::env::var("JWT_SECRET").is_err() && std::env::var("SSO_ENCRYPTION_KEY").is_err() {
            return;
        }
        let Some(mut rig) = setup().await else {
            return;
        };
        let upstream = rig._mock.uri();
        let creds = crate::services::upstream_auth::build_credentials_json(
            &crate::services::upstream_auth::UpstreamAuthType::Bearer {
                token: "expired-token".to_string(),
            },
        );
        let (cred_id, cred_key) = rig.repo("remote", Some(&upstream)).await;
        let (scan_id, scan_key) = rig.repo("remote", Some(&upstream)).await;
        for id in [cred_id, scan_id] {
            crate::services::upstream_auth::save_upstream_auth(&rig.fx.pool, id, "bearer", &creds)
                .await
                .expect("save upstream auth");
            crate::services::upstream_auth::invalidate_upstream_auth_cache(id);
        }
        sqlx::query(
            "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
                 scan_on_proxy, proxy_scan_action, block_on_policy_violation, severity_threshold) \
             VALUES ($1, true, false, true, 'fail_closed', false, 'high')",
        )
        .bind(scan_id)
        .execute(&rig.fx.pool)
        .await
        .expect("seed scan_configs");
        let userinfo_upstream = upstream.replacen("://", "://dtf-reader:expired@", 1);
        let (userinfo_id, userinfo_key) = rig.repo("remote", Some(&userinfo_upstream)).await;
        // A hosted member that does not have the module: the walk's other
        // members miss.
        let (hosted_id, _) = rig.repo("local", None).await;
        let mut virtuals = Vec::new();
        for (member, label) in [
            (cred_id, "configured credentials"),
            (userinfo_id, "credentials in the URL"),
            (scan_id, "scanning member, configured credentials"),
            (rig.fx.repo_id, "anonymous"),
        ] {
            let (virtual_id, virtual_key) = rig.repo("virtual", None).await;
            tdh::link_virtual_member(&rig.fx.pool, virtual_id, member, 0).await;
            tdh::link_virtual_member(&rig.fx.pool, virtual_id, hosted_id, 1).await;
            virtuals.push((virtual_key, label));
        }

        let module = UNAUTHORIZED;
        let mod_uri = |key: &str| format!("/{key}/{module}/@v/{VERSION}.mod");
        let zip_uri = |key: &str| format!("/{key}/{module}/@v/{VERSION}.zip");
        let mut remote = Vec::new();
        for (key, label) in [
            (&cred_key, "configured credentials"),
            (&userinfo_key, "credentials in the URL"),
            (&scan_key, "scanning, configured credentials"),
        ] {
            remote.push((label, ".mod", rig.get(mod_uri(key)).await.0));
            remote.push((label, ".zip", rig.get(zip_uri(key)).await.0));
        }
        let mut through_virtual = Vec::new();
        for (key, label) in &virtuals {
            for (route, uri) in [(".mod", mod_uri(key)), (".zip", zip_uri(key))] {
                let (status, headers) = rig.get(uri).await;
                through_virtual.push((*label, route, status, headers.contains_key("retry-after")));
            }
        }
        let _ = sqlx::query("DELETE FROM scan_configs WHERE repository_id = $1")
            .bind(scan_id)
            .execute(&rig.fx.pool)
            .await;
        rig.teardown().await;

        for (label, route, status) in remote {
            assert!(
                status.is_server_error(),
                "Remote ({label}): {route} answers a credentialed refusal with a 5xx, got {status}"
            );
        }
        for (label, route, status, retry_after) in through_virtual {
            if label == "anonymous" {
                assert_eq!(
                    status,
                    StatusCode::NOT_FOUND,
                    "Virtual over an anonymous Remote: {route} keeps 404"
                );
                continue;
            }
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "Virtual ({label}): {route} must answer a refused member with 503, not 404"
            );
            assert!(
                retry_after,
                "Virtual ({label}): {route} 503 carries Retry-After"
            );
        }
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod age_policy_listing_7237_tests {
    use crate::api::handlers::test_db_helpers::{self as tdh, DatedFile};
    use axum::http::StatusCode;

    fn file(path: &'static str, body: &[u8], young: bool) -> DatedFile {
        DatedFile {
            path,
            body: body.to_vec(),
            young,
        }
    }

    /// #7237: upstream dates `@v/list` and `@latest` at the last release, so
    /// on main one young version held the listing. The young zip stays held
    #[tokio::test]
    async fn age_policy_serves_go_listings_and_holds_the_young_zip_7237() {
        tdh::assert_age_policy_statuses(
            "go",
            super::router,
            vec![
                file("example.com/m/@v/list", b"v1.0.0\nv1.1.0\n", true),
                file(
                    "example.com/m/@latest",
                    br#"{"Version":"v1.1.0","Time":"2026-12-17T00:00:00Z"}"#,
                    true,
                ),
                file("example.com/m/@v/v1.1.0.zip", b"young zip", true),
            ],
            &[
                ("example.com/m/@v/list", StatusCode::OK),
                ("example.com/m/@latest", StatusCode::OK),
                ("example.com/m/@v/v1.1.0.zip", StatusCode::CONFLICT),
            ],
        )
        .await;
    }
}
