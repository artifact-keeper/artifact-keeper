//! Remote-instance CRUD and proxy handlers.
//!
//! Allows the frontend to manage remote Artifact Keeper instances whose API
//! keys are stored encrypted on the backend, and to proxy requests through
//! the backend so that API keys never leave the server.

use axum::{
    body::Body,
    extract::{Extension, Path, RawQuery, State},
    http::{header, HeaderMap, HeaderValue},
    response::Response,
    routing::{delete, get},
    Json, Router,
};
use bytes::Bytes;
use futures::Stream;
use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::remote_instance_service::{RemoteInstanceResponse, RemoteInstanceService};

use crate::api::validation::validate_outbound_url;

/// Default request-body limit (bytes) for the remote-instance proxy surface:
/// 32 MiB. The global body limit is disabled (`routes.rs`), so without a
/// route-scoped limit this management proxy would buffer an unbounded request
/// body. This is a control-plane management surface (allow-listed to `api/` /
/// `health` calls), not a bulk data plane, so a modest ceiling is appropriate.
const DEFAULT_PROXY_BODY_LIMIT_BYTES: usize = 32 * 1024 * 1024;

/// Resolve the request-body limit for the remote-instance proxy nest.
///
/// Defaults to [`DEFAULT_PROXY_BODY_LIMIT_BYTES`] (32 MiB) and is env-tunable
/// via `REMOTE_PROXY_BODY_LIMIT_BYTES` so an operator who genuinely proxies
/// larger management payloads can raise it without a code change (avoids a
/// silent 413 regression).
pub fn proxy_body_limit_bytes() -> usize {
    std::env::var("REMOTE_PROXY_BODY_LIMIT_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_PROXY_BODY_LIMIT_BYTES)
}

/// Default overall (headers + full body transfer) time budget for a single
/// proxied request, in seconds. Distinct from the client's idle read-timeout:
/// the read-timeout only bounds *inactivity*, so a cooperative-slow upstream
/// that dribbles bytes just often enough to reset the idle timer would never be
/// aborted. This absolute deadline bounds the whole relay regardless of per-read
/// activity. Generous by default because the proxy can forward large management
/// payloads; env-tunable via `REMOTE_PROXY_TOTAL_TIMEOUT_SECS` so an operator who
/// proxies genuinely large/slow downloads can raise it.
const DEFAULT_PROXY_TOTAL_TIMEOUT_SECS: u64 = 300;

/// Default cap on concurrent in-flight proxy requests **per user**. Each stalled
/// relay pins a backend task plus an upstream and a downstream socket, so an
/// unbounded number would let a single user exhaust the process file-descriptor
/// limit. A per-user cap keeps one user from starving others. Env-tunable via
/// `REMOTE_PROXY_MAX_INFLIGHT_PER_USER`.
const DEFAULT_PROXY_MAX_INFLIGHT_PER_USER: usize = 16;

/// Resolve the overall per-request time budget for a proxied relay.
fn proxy_total_timeout() -> Duration {
    let secs = std::env::var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_PROXY_TOTAL_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Resolve the per-user concurrent-proxy cap.
fn proxy_max_inflight_per_user() -> usize {
    std::env::var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_PROXY_MAX_INFLIGHT_PER_USER)
}

/// Per-user semaphores bounding concurrent in-flight proxy requests. Entries are
/// created lazily on first use; the set of distinct users is bounded, so the map
/// does not grow without limit in practice.
static PROXY_INFLIGHT: Lazy<Mutex<HashMap<Uuid, Arc<Semaphore>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Try to acquire an in-flight slot for `user_id` from `map`, creating that
/// user's semaphore with `cap` permits on first use. Returns `None` when the
/// user is already at the cap (caller maps that to 429). Split from
/// [`acquire_proxy_permit`] so the capacity logic is unit-testable without
/// touching the process-global map or environment.
fn acquire_proxy_permit_from(
    map: &Mutex<HashMap<Uuid, Arc<Semaphore>>>,
    user_id: Uuid,
    cap: usize,
) -> Option<OwnedSemaphorePermit> {
    let sem = {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entry(user_id)
            .or_insert_with(|| Arc::new(Semaphore::new(cap)))
            .clone()
    };
    sem.try_acquire_owned().ok()
}

/// Acquire an in-flight proxy slot for `user_id`, or `None` if the per-user cap
/// is reached. The returned permit must be held for the whole relay (it is moved
/// into the response body so it is released only when streaming finishes or the
/// body is dropped).
fn acquire_proxy_permit(user_id: Uuid) -> Option<OwnedSemaphorePermit> {
    acquire_proxy_permit_from(&PROXY_INFLIGHT, user_id, proxy_max_inflight_per_user())
}

/// Response body wrapper for a proxied relay that (a) enforces an absolute
/// total-time deadline over the whole body transfer — terminating the stream
/// even when the upstream trickles bytes just under the idle read-timeout or
/// stalls entirely (the timer wakes the task at the deadline regardless of
/// upstream activity) — and (b) holds the per-user concurrency permit until the
/// body finishes, so a slot is released only when the relay actually completes.
struct GuardedProxyBody {
    inner: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    deadline: Pin<Box<tokio::time::Sleep>>,
    // Held for the lifetime of the streamed body; released on drop.
    _permit: OwnedSemaphorePermit,
}

impl Stream for GuardedProxyBody {
    type Item = reqwest::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Check the absolute deadline first so it fires even if `inner` is
        // stalled: polling the Sleep registers its timer waker, which wakes this
        // task at the deadline independent of any upstream chunk arriving.
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        self.inner.as_mut().poll_next(cx)
    }
}

/// Build a small static `Response` with the given status and plain-text message.
fn proxy_status_response(status: axum::http::StatusCode, msg: &'static str) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8");
    if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
        builder = builder.header("retry-after", "1");
    }
    builder
        .body(Body::from(msg))
        .expect("static proxy status response is always valid")
}

/// Build the router for `/api/v1/instances`.
///
/// Every route, the relay and the registry alike, is behind
/// [`require_full_credential`] (GHSA-5xp5-jrw2-8334).
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", get(list_instances).post(create_instance))
        .route("/:id", delete(delete_instance))
        // Wildcard proxy: forward any sub-path to the remote instance
        .route(
            "/:id/proxy/*path",
            get(proxy_get)
                .post(proxy_post)
                .put(proxy_put)
                .patch(proxy_patch)
                .delete(proxy_delete),
        )
        .route_layer(axum::middleware::from_fn(require_full_credential))
}

/// Whether `auth` may use the remote-instance surface: a credential with no
/// action ceiling (an interactive session, or a token whose scopes grant
/// everything, `*` or `admin`) and no repository restriction.
///
/// The relay sends the owner's stored remote API key, and what that key may
/// do on the remote is not something this server can map onto its own token
/// scopes: a `GET` through it can read whatever the key reads there, and a
/// write can change whatever the key changes. So a narrowed credential (a
/// `read:artifacts` CI token, a repository-restricted token, a JWT exchanged
/// from either, a download ticket) must not reach the relay at all, nor list,
/// register or delete the owner's instance rows (GHSA-5xp5-jrw2-8334).
fn may_use_remote_instances(auth: &AuthExtension) -> bool {
    // `has_scope` passes `scopes: None` and, for a scoped credential, only a
    // list carrying the `*` / `admin` wildcard (`scopes_grant_access`).
    auth.has_scope("*")
        && matches!(
            auth.allowed_repo_ids,
            crate::models::access_scope::AccessScope::Admin
        )
}

/// Refuse, with 403 and before the request body is read, any caller that
/// [`may_use_remote_instances`] rejects. Runs inside `auth_middleware`, so a
/// request without an [`AuthExtension`] here is refused too (fail closed).
async fn require_full_credential(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    use axum::response::IntoResponse;
    match request.extensions().get::<AuthExtension>() {
        Some(auth) if may_use_remote_instances(auth) => next.run(request).await,
        Some(_) => AppError::Authorization(
            "Remote instances need a password or SSO sign-in, or a token with the `*` or \
             `admin` scope and no repository restriction: a token with limited scopes or a \
             repository restriction cannot use them"
                .to_string(),
        )
        .into_response(),
        None => AppError::Authentication("Authentication required".to_string()).into_response(),
    }
}

// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

/// List all remote instances for the authenticated user
#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/instances",
    tag = "admin",
    responses(
        (status = 200, description = "List of remote instances", body = Vec<RemoteInstanceResponse>),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn list_instances(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<RemoteInstanceResponse>>> {
    let instances = RemoteInstanceService::list(&state.db, auth.user_id).await?;
    Ok(Json(instances))
}

#[derive(Debug, Deserialize, ToSchema)]
struct CreateInstanceRequest {
    name: String,
    url: String,
    api_key: String,
}

/// Create a new remote instance
#[utoipa::path(
    post,
    path = "",
    context_path = "/api/v1/instances",
    tag = "admin",
    request_body = CreateInstanceRequest,
    responses(
        (status = 200, description = "Created remote instance", body = RemoteInstanceResponse),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn create_instance(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<CreateInstanceRequest>,
) -> Result<Json<RemoteInstanceResponse>> {
    // Validate URL to prevent SSRF via the proxy endpoints
    validate_outbound_url(&req.url, "Remote instance URL")?;

    let instance =
        RemoteInstanceService::create(&state.db, auth.user_id, &req.name, &req.url, &req.api_key)
            .await?;
    Ok(Json(instance))
}

/// Delete a remote instance
#[utoipa::path(
    delete,
    path = "/{id}",
    context_path = "/api/v1/instances",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Remote instance ID"),
    ),
    responses(
        (status = 200, description = "Instance deleted"),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn delete_instance(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    RemoteInstanceService::delete(&state.db, id, auth.user_id).await
}

// ---------------------------------------------------------------------------
// Proxy helpers
// ---------------------------------------------------------------------------

/// Validate that the proxy path is safe and does not contain attempts to
/// escape to arbitrary hosts or internal services.
fn validate_proxy_path(path: &str) -> Result<()> {
    // Reject paths that could manipulate the URL to reach other hosts
    if path.contains("://") || path.starts_with("//") {
        return Err(AppError::Validation(
            "Proxy path must not contain a URL scheme or protocol-relative prefix".into(),
        ));
    }
    // The path is joined into the target URL as it is: a `?` or `#` would end
    // it early, a `\` is read as `/` and a control character is dropped, so
    // the checks below would see another path than the one requested.
    if path.contains(['?', '#', '\\']) || path.contains(|c: char| c.is_ascii_control()) {
        return Err(AppError::Validation(
            "Proxy path must not contain '?', '#', '\\' or control characters".into(),
        ));
    }
    // Reject path traversal attempts, on the path the remote decodes. URL
    // parsing folds `.` as well as `..`, in every encoded spelling, and drops
    // spaces at the end.
    let decoded = crate::services::proxy_service::fully_decoded_path(path.trim_end());
    if decoded
        .split(['/', '\\'])
        .any(crate::services::proxy_service::is_dot_segment)
    {
        return Err(AppError::Validation(
            "Proxy path must not contain path traversal sequences".into(),
        ));
    }
    require_allowed_route(path)
}

/// The relay's allow-list: `api/` and `health` on the remote, and not the
/// remote's own instance registry. Applied to the caller's path and again to
/// the path that is really sent ([`relay_target`]).
fn require_allowed_route(path: &str) -> Result<()> {
    // Only allow proxying to /api/ paths on the remote instance
    let normalized = path.trim_start_matches('/');
    if !normalized.starts_with("api/") && !normalized.starts_with("health") {
        return Err(AppError::Validation(
            "Proxy path must start with api/ or health".into(),
        ));
    }
    // Refuse relay-of-relay: the remote's own `/api/v1/instances` surface
    // (instance management and its proxy) must not be reachable through this
    // relay, otherwise one relay could chain to another server. Compare on a
    // decoded, lowercased, slash-collapsed form so `api//v1/Instances/` and
    // `api/v1/%69nstances` are caught too.
    let decoded = crate::services::proxy_service::fully_decoded_path(normalized.trim_end());
    let collapsed = decoded
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join("/")
        .to_ascii_lowercase();
    if collapsed == "api/v1/instances" || collapsed.starts_with("api/v1/instances/") {
        return Err(AppError::Validation(
            "Proxy path must not target api/v1/instances: relaying to another \
             instance's relay or instance registry is not allowed"
                .into(),
        ));
    }
    Ok(())
}

/// Build the full target URL on the remote instance.
fn build_target_url(base: &str, path: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), path)
}

/// The URL one relayed request goes to, checked as the URL parser reads it
/// (GHSA-34wp-89ww-mq7v).
///
/// [`validate_proxy_path`] judges the caller's text, but the parser rewrites
/// that text: it drops tabs, newlines and trailing spaces, reads `\` as `/`,
/// ends the path at `?` or `#`, and resolves `.` and `..` segments, also
/// percent-encoded ones. So the allow-list runs again on the parsed path, which
/// must also still lie under the path of the registered base URL. It runs on
/// the fully percent-decoded form, because a proxy in front of the remote may
/// decode an escape that the parser keeps.
fn relay_target(base: &str, path: &str, query: Option<&str>) -> Result<String> {
    let refuse = |reason: &str| AppError::Validation(format!("Proxy path {reason}"));
    let parse =
        |url: &str| url::Url::parse(url).map_err(|_| refuse("does not form a valid target URL"));
    let base_url = parse(base)?;
    let target = parse(&build_target_url(base, path))?;
    if target.query().is_some() || target.fragment().is_some() {
        return Err(refuse("must not contain a query or fragment delimiter"));
    }
    let sent = target
        .path()
        .strip_prefix(base_url.path().trim_end_matches('/'))
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|_| target.origin() == base_url.origin())
        .ok_or_else(|| refuse("must stay under the remote instance's URL"))?;
    let sent = decode_fully(sent)
        .ok_or_else(|| refuse("is percent-encoded too many times"))?
        .replace('\\', "/");
    if sent.split('/').any(|segment| matches!(segment, "." | "..")) {
        return Err(refuse("must not contain path traversal sequences"));
    }
    require_allowed_route(&sent)?;
    Ok(append_query(target.into(), query))
}

/// `path` with its percent-escapes decoded until none is left, or `None` when
/// that takes more than a few rounds. Only for checking, never for sending.
fn decode_fully(path: &str) -> Option<String> {
    let mut path = path.to_string();
    for _ in 0..5 {
        let decoded =
            String::from_utf8_lossy(&urlencoding::decode_binary(path.as_bytes())).into_owned();
        if decoded == path {
            return Some(path);
        }
        path = decoded;
    }
    None
}

/// Append the caller's raw query string (as received, still percent-encoded)
/// to the target URL so pagination, search and filter parameters reach the
/// remote. An absent or empty query leaves the URL unchanged.
fn append_query(target: String, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{target}?{q}"),
        _ => target,
    }
}

/// Upstream response headers relayed back to the caller. `content-length` is
/// forwarded only when the upstream sent one (a chunked upstream stays chunked);
/// hop-by-hop headers (`transfer-encoding`, `connection`, ...) and headers that
/// would point the caller at the remote host (`location`, `set-cookie`) are
/// deliberately not relayed.
const FORWARDED_RESPONSE_HEADERS: &[header::HeaderName] = &[
    header::CONTENT_TYPE,
    header::CONTENT_LENGTH,
    header::CONTENT_DISPOSITION,
    header::CONTENT_RANGE,
    header::ACCEPT_RANGES,
    header::ETAG,
    header::LAST_MODIFIED,
    header::CACHE_CONTROL,
    header::LINK,
    header::RETRY_AFTER,
];

/// Non-standard upstream response headers relayed back to the caller
/// (pagination counters some API responses carry).
const FORWARDED_RESPONSE_EXTRA_HEADERS: &[&str] = &["x-total-count"];

/// Build the upstream request. The caller's `content-type` is passed through
/// for verbs that carry a body; when the caller sent none the relay keeps its
/// historical `application/json` default so existing JSON callers are
/// unaffected.
fn build_upstream_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    target: &str,
    api_key: &str,
    content_type: Option<&HeaderValue>,
    body: Option<axum::body::Bytes>,
) -> reqwest::RequestBuilder {
    let mut req = client.request(method, target).bearer_auth(api_key);
    if let Some(body) = body {
        let ct = content_type
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("application/json"));
        req = req
            .header(header::CONTENT_TYPE, ct)
            .body(reqwest::Body::from(body));
    }
    req
}

/// Convert a reqwest response into an axum response, forwarding status and
/// the [`FORWARDED_RESPONSE_HEADERS`] allow-list.
///
/// The upstream body is *streamed* straight through to the client via
/// [`Body::from_stream`] rather than being buffered into memory first. This
/// path is a pure pass-through — it performs no checksum verification and no
/// cache-tee, so nothing here needs the whole body resident. Streaming removes
/// the unbounded-memory (OOM) vector for arbitrarily large or endless upstream
/// responses while preserving correctness for any size (large legitimate
/// proxied downloads keep working with no artificial ceiling).
///
/// The stream is wrapped in a [`GuardedProxyBody`] that enforces the overall
/// `deadline` (total-timeout) over the whole body transfer and holds the
/// concurrency `permit` until streaming finishes.
fn reqwest_to_axum(
    resp: reqwest::Response,
    deadline: tokio::time::Instant,
    permit: OwnedSemaphorePermit,
) -> Result<Response> {
    let status = axum::http::StatusCode::from_u16(resp.status().as_u16())
        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    // Forward an allow-list of upstream headers. content-length is forwarded
    // only when present; for chunked upstreams it is omitted
    // (Body::from_stream yields a chunked response) rather than fabricated.
    let mut forwarded = HeaderMap::new();
    for name in FORWARDED_RESPONSE_HEADERS {
        for value in resp.headers().get_all(name) {
            forwarded.append(name.clone(), value.clone());
        }
    }
    for name in FORWARDED_RESPONSE_EXTRA_HEADERS {
        for value in resp.headers().get_all(*name) {
            forwarded.append(header::HeaderName::from_static(name), value.clone());
        }
    }

    let body = GuardedProxyBody {
        inner: Box::pin(resp.bytes_stream()),
        deadline: Box::pin(tokio::time::sleep_until(deadline)),
        _permit: permit,
    };

    let mut response = Response::builder()
        .status(status)
        .body(Body::from_stream(body))
        .map_err(|e| AppError::Internal(format!("Failed to build response: {e}")))?;
    response.headers_mut().extend(forwarded);
    Ok(response)
}

/// Shared proxy dispatch for all five verbs. Validates the sub-path, resolves
/// the decrypted remote URL + API key, checks the resulting target URL
/// ([`relay_target`]), forwards the request to the remote instance and streams
/// the response back. `body` is `Some` only for verbs
/// that carry a request body (POST/PUT/PATCH); it is attached zero-copy via
/// [`reqwest::Body::from`] with the caller's content-type (JSON when absent).
/// The caller's raw query string is appended to the target URL.
///
/// Three layers bound resource use so a hostile/slow upstream cannot exhaust the
/// backend: the proxy client's idle connect/read timeout (bounds inactivity), an
/// overall total-time budget applied to both the header phase and the streamed
/// body via [`GuardedProxyBody`] (bounds a cooperative trickle that never idles),
/// and a per-user concurrency cap (bounds file-descriptor/socket exhaustion;
/// over the cap → 429).
#[allow(clippy::too_many_arguments)]
async fn send_proxy_request(
    state: &SharedState,
    auth: &AuthExtension,
    id: Uuid,
    path: &str,
    query: Option<&str>,
    method: reqwest::Method,
    content_type: Option<&HeaderValue>,
    body: Option<axum::body::Bytes>,
) -> Result<Response> {
    validate_proxy_path(path)?;

    // Bound concurrent in-flight proxy relays per user. The permit is held for
    // the whole relay (moved into the response body below) and released only
    // when streaming completes or the body is dropped.
    let permit = match acquire_proxy_permit(auth.user_id) {
        Some(permit) => permit,
        None => {
            return Ok(proxy_status_response(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "Too many concurrent proxy requests for this user; retry shortly",
            ));
        }
    };

    let (url, api_key) = RemoteInstanceService::get_decrypted(&state.db, id, auth.user_id).await?;
    let target = relay_target(&url, path, query)?;

    // Absolute deadline for the entire relay (headers + full body transfer).
    let deadline = tokio::time::Instant::now() + proxy_total_timeout();

    let req = build_upstream_request(
        &crate::services::http_client::proxy_client(),
        method,
        &target,
        &api_key,
        content_type,
        body,
    );

    // Bound the header/connect phase by the same total budget; the body phase is
    // bounded by GuardedProxyBody using the shared deadline.
    let resp = match tokio::time::timeout_at(deadline, req.send()).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => return Err(AppError::Internal(format!("Proxy request failed: {e}"))),
        Err(_elapsed) => {
            return Ok(proxy_status_response(
                axum::http::StatusCode::GATEWAY_TIMEOUT,
                "Upstream proxy request exceeded the total time budget",
            ));
        }
    };

    reqwest_to_axum(resp, deadline, permit)
}

// ---------------------------------------------------------------------------
// Proxy handlers
// ---------------------------------------------------------------------------

/// Relay a body-carrying request (POST/PUT/PATCH) to the remote instance.
///
/// The three verbs differ only in the upstream method; sharing this entry point
/// keeps their content-type passthrough and body handling identical instead of
/// letting a newly added verb drift (#4795).
#[allow(clippy::too_many_arguments)]
async fn relay_with_body(
    state: SharedState,
    auth: AuthExtension,
    id: Uuid,
    path: String,
    query: Option<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
    method: reqwest::Method,
) -> Result<Response> {
    send_proxy_request(
        &state,
        &auth,
        id,
        &path,
        query.as_deref(),
        method,
        headers.get(header::CONTENT_TYPE),
        Some(body),
    )
    .await
}

/// Proxy a GET request to a remote instance
#[utoipa::path(
    get,
    path = "/{id}/proxy/{path}",
    context_path = "/api/v1/instances",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Remote instance ID"),
        ("path" = String, Path, description = "Sub-path to proxy"),
    ),
    responses(
        (status = 200, description = "Proxied response"),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn proxy_get(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((id, path)): Path<(Uuid, String)>,
    RawQuery(query): RawQuery,
) -> Result<Response> {
    send_proxy_request(
        &state,
        &auth,
        id,
        &path,
        query.as_deref(),
        reqwest::Method::GET,
        None,
        None,
    )
    .await
}

/// Proxy a POST request to a remote instance
#[utoipa::path(
    post,
    path = "/{id}/proxy/{path}",
    context_path = "/api/v1/instances",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Remote instance ID"),
        ("path" = String, Path, description = "Sub-path to proxy"),
    ),
    request_body(content = inline(String), content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Proxied response"),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn proxy_post(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((id, path)): Path<(Uuid, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response> {
    relay_with_body(
        state,
        auth,
        id,
        path,
        query,
        headers,
        body,
        reqwest::Method::POST,
    )
    .await
}

/// Proxy a PUT request to a remote instance
#[utoipa::path(
    put,
    path = "/{id}/proxy/{path}",
    context_path = "/api/v1/instances",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Remote instance ID"),
        ("path" = String, Path, description = "Sub-path to proxy"),
    ),
    request_body(content = inline(String), content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Proxied response"),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn proxy_put(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((id, path)): Path<(Uuid, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response> {
    relay_with_body(
        state,
        auth,
        id,
        path,
        query,
        headers,
        body,
        reqwest::Method::PUT,
    )
    .await
}

/// Proxy a PATCH request to a remote instance
#[utoipa::path(
    patch,
    path = "/{id}/proxy/{path}",
    context_path = "/api/v1/instances",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Remote instance ID"),
        ("path" = String, Path, description = "Sub-path to proxy"),
    ),
    request_body(content = inline(String), content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Proxied response"),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn proxy_patch(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((id, path)): Path<(Uuid, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response> {
    relay_with_body(
        state,
        auth,
        id,
        path,
        query,
        headers,
        body,
        reqwest::Method::PATCH,
    )
    .await
}

/// Proxy a DELETE request to a remote instance
#[utoipa::path(
    delete,
    path = "/{id}/proxy/{path}",
    context_path = "/api/v1/instances",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Remote instance ID"),
        ("path" = String, Path, description = "Sub-path to proxy"),
    ),
    responses(
        (status = 200, description = "Proxied response"),
        (status = 401, description = "Not authenticated", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "The credential has limited scopes or a repository restriction: remote instances need a password or SSO sign-in (a session or basic auth), or a token with the `*` or `admin` scope and no repository restriction (GHSA-5xp5-jrw2-8334)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn proxy_delete(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path((id, path)): Path<(Uuid, String)>,
    RawQuery(query): RawQuery,
) -> Result<Response> {
    send_proxy_request(
        &state,
        &auth,
        id,
        &path,
        query.as_deref(),
        reqwest::Method::DELETE,
        None,
        None,
    )
    .await
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_instances,
        create_instance,
        delete_instance,
        proxy_get,
        proxy_post,
        proxy_put,
        proxy_patch,
        proxy_delete,
    ),
    components(schemas(CreateInstanceRequest, RemoteInstanceResponse,))
)]
pub struct RemoteInstancesApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json;

    // -----------------------------------------------------------------------
    // build_target_url
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_target_url_basic() {
        let url = build_target_url("http://example.com", "api/v1/packages");
        assert_eq!(url, "http://example.com/api/v1/packages");
    }

    #[test]
    fn test_build_target_url_trailing_slash_removed() {
        let url = build_target_url("http://example.com/", "api/v1/packages");
        assert_eq!(url, "http://example.com/api/v1/packages");
    }

    #[test]
    fn test_build_target_url_multiple_trailing_slashes() {
        let url = build_target_url("http://example.com///", "api/v1");
        // trim_end_matches('/') removes all trailing slashes
        assert_eq!(url, "http://example.com/api/v1");
    }

    #[test]
    fn test_build_target_url_no_trailing_slash() {
        let url = build_target_url("http://example.com", "health");
        assert_eq!(url, "http://example.com/health");
    }

    #[test]
    fn test_build_target_url_with_port() {
        let url = build_target_url("http://localhost:8080", "api/v1/repos");
        assert_eq!(url, "http://localhost:8080/api/v1/repos");
    }

    #[test]
    fn test_build_target_url_with_port_trailing_slash() {
        let url = build_target_url("http://localhost:8080/", "api/v1/repos");
        assert_eq!(url, "http://localhost:8080/api/v1/repos");
    }

    #[test]
    fn test_build_target_url_empty_path() {
        let url = build_target_url("http://example.com", "");
        assert_eq!(url, "http://example.com/");
    }

    #[test]
    fn test_build_target_url_with_base_path() {
        let url = build_target_url("http://example.com/prefix", "api/v1/data");
        assert_eq!(url, "http://example.com/prefix/api/v1/data");
    }

    #[test]
    fn test_build_target_url_with_base_path_trailing_slash() {
        let url = build_target_url("http://example.com/prefix/", "api/v1/data");
        assert_eq!(url, "http://example.com/prefix/api/v1/data");
    }

    #[test]
    fn test_build_target_url_https() {
        let url = build_target_url("https://registry.example.com", "api/v1/artifacts");
        assert_eq!(url, "https://registry.example.com/api/v1/artifacts");
    }

    // -----------------------------------------------------------------------
    // CreateInstanceRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_instance_request_deserialize() {
        let json = serde_json::json!({
            "name": "production-registry",
            "url": "https://registry.prod.example.com",
            "api_key": "secret-api-key-123"
        });
        let req: CreateInstanceRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "production-registry");
        assert_eq!(req.url, "https://registry.prod.example.com");
        assert_eq!(req.api_key, "secret-api-key-123");
    }

    #[test]
    fn test_create_instance_request_missing_name_fails() {
        let json = serde_json::json!({
            "url": "http://example.com",
            "api_key": "key"
        });
        let result: std::result::Result<CreateInstanceRequest, _> = serde_json::from_value(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_instance_request_missing_url_fails() {
        let json = serde_json::json!({
            "name": "test",
            "api_key": "key"
        });
        let result: std::result::Result<CreateInstanceRequest, _> = serde_json::from_value(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_instance_request_missing_api_key_fails() {
        let json = serde_json::json!({
            "name": "test",
            "url": "http://example.com"
        });
        let result: std::result::Result<CreateInstanceRequest, _> = serde_json::from_value(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_instance_request_empty_strings() {
        let json = serde_json::json!({
            "name": "",
            "url": "",
            "api_key": ""
        });
        // Should succeed at deserialization level (validation is handled elsewhere)
        let req: CreateInstanceRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "");
        assert_eq!(req.url, "");
        assert_eq!(req.api_key, "");
    }

    #[test]
    fn test_create_instance_request_special_chars_in_name() {
        let json = serde_json::json!({
            "name": "My Registry (Production) - v2",
            "url": "https://registry.example.com",
            "api_key": "key-with-dashes_and_underscores"
        });
        let req: CreateInstanceRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.name, "My Registry (Production) - v2");
    }

    // -----------------------------------------------------------------------
    // Edge cases for build_target_url used by proxy handlers
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_target_url_deeply_nested_path() {
        let url = build_target_url(
            "http://registry.internal",
            "api/v1/repos/my-repo/packages/my-pkg/versions/1.0.0",
        );
        assert_eq!(
            url,
            "http://registry.internal/api/v1/repos/my-repo/packages/my-pkg/versions/1.0.0"
        );
    }

    #[test]
    fn test_build_target_url_with_query_in_path() {
        // The path could include query strings since it comes from the wildcard
        let url = build_target_url("http://example.com", "api/v1/search?q=hello&page=1");
        assert_eq!(url, "http://example.com/api/v1/search?q=hello&page=1");
    }

    #[test]
    fn test_build_target_url_preserves_path_slashes() {
        let url = build_target_url("http://example.com", "a/b/c/d/e");
        assert_eq!(url, "http://example.com/a/b/c/d/e");
    }

    // -----------------------------------------------------------------------
    // reqwest_to_axum — streaming pass-through
    // -----------------------------------------------------------------------

    /// Build a mock `reqwest::Response` from an in-memory `http::Response`
    /// (no network), so the conversion can be exercised offline.
    fn mock_reqwest_response(
        status: u16,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> reqwest::Response {
        let mut builder = http::response::Builder::new().status(status);
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        builder = builder.header("content-length", body.len().to_string());
        reqwest::Response::from(builder.body(body).unwrap())
    }

    /// A far-future deadline and a fresh permit for exercising `reqwest_to_axum`
    /// without a total-timeout firing. Must be called inside a tokio runtime.
    fn test_deadline_and_permit() -> (tokio::time::Instant, OwnedSemaphorePermit) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let permit = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("permit available");
        (deadline, permit)
    }

    #[tokio::test]
    async fn test_reqwest_to_axum_forwards_status_and_content_type() {
        let resp = mock_reqwest_response(201, Some("application/json"), b"{\"ok\":true}".to_vec());
        let (deadline, permit) = test_deadline_and_permit();
        let axum_resp = reqwest_to_axum(resp, deadline, permit).expect("conversion should succeed");

        assert_eq!(axum_resp.status().as_u16(), 201);
        assert_eq!(
            axum_resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );

        // Test-only: drain the streamed body to assert its full contents.
        #[allow(clippy::disallowed_methods)]
        let bytes = axum::body::to_bytes(axum_resp.into_body(), usize::MAX)
            .await
            .expect("body readable");
        assert_eq!(&bytes[..], b"{\"ok\":true}");
    }

    #[tokio::test]
    async fn test_reqwest_to_axum_forwards_error_status_without_content_type() {
        let resp = mock_reqwest_response(502, None, b"upstream error".to_vec());
        let (deadline, permit) = test_deadline_and_permit();
        let axum_resp = reqwest_to_axum(resp, deadline, permit).expect("conversion should succeed");

        assert_eq!(axum_resp.status().as_u16(), 502);
        assert!(axum_resp.headers().get("content-type").is_none());
    }

    #[tokio::test]
    async fn test_reqwest_to_axum_streams_large_body_without_buffering() {
        // A large (16 MiB) upstream body must pass through intact. The handler
        // wraps it in a streaming body (`Body::from_stream`) rather than a
        // pre-buffered `Bytes`, so it never holds the whole payload before the
        // client starts receiving it.
        let size = 16 * 1024 * 1024;
        let payload = vec![0xABu8; size];
        let resp = mock_reqwest_response(200, Some("application/octet-stream"), payload.clone());
        let (deadline, permit) = test_deadline_and_permit();
        let axum_resp = reqwest_to_axum(resp, deadline, permit).expect("conversion should succeed");

        assert_eq!(axum_resp.status().as_u16(), 200);
        // content-length forwarded from the upstream when present.
        assert_eq!(
            axum_resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some(size.to_string().as_str())
        );

        // Test-only: drain the streamed body to assert its full contents.
        #[allow(clippy::disallowed_methods)]
        let bytes = axum::body::to_bytes(axum_resp.into_body(), usize::MAX)
            .await
            .expect("body readable");
        assert_eq!(bytes.len(), size);
        assert_eq!(&bytes[..], &payload[..]);
    }

    // -----------------------------------------------------------------------
    // proxy_body_limit_bytes — env-tunable request-body ceiling
    // -----------------------------------------------------------------------

    // Default + env override are checked in one test: both mutate the same
    // process-global env var, so keeping them serial avoids a parallel-run race.
    #[test]
    fn test_proxy_body_limit_default_and_env_override() {
        let saved = std::env::var("REMOTE_PROXY_BODY_LIMIT_BYTES").ok();

        // Default (no override) is 32 MiB.
        std::env::remove_var("REMOTE_PROXY_BODY_LIMIT_BYTES");
        assert_eq!(proxy_body_limit_bytes(), 32 * 1024 * 1024);

        // A valid numeric override is honored.
        std::env::set_var("REMOTE_PROXY_BODY_LIMIT_BYTES", "1048576");
        assert_eq!(proxy_body_limit_bytes(), 1_048_576);

        // A non-numeric value falls back to the default.
        std::env::set_var("REMOTE_PROXY_BODY_LIMIT_BYTES", "not-a-number");
        assert_eq!(proxy_body_limit_bytes(), 32 * 1024 * 1024);

        match saved {
            Some(v) => std::env::set_var("REMOTE_PROXY_BODY_LIMIT_BYTES", v),
            None => std::env::remove_var("REMOTE_PROXY_BODY_LIMIT_BYTES"),
        }
    }

    // -----------------------------------------------------------------------
    // total-timeout + per-user concurrency knobs
    // -----------------------------------------------------------------------

    #[test]
    fn test_proxy_total_timeout_default_and_override() {
        let saved = std::env::var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS").ok();

        std::env::remove_var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS");
        assert_eq!(proxy_total_timeout(), Duration::from_secs(300));

        std::env::set_var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS", "15");
        assert_eq!(proxy_total_timeout(), Duration::from_secs(15));

        // Zero / non-numeric fall back to the default (never a 0-length budget).
        std::env::set_var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS", "0");
        assert_eq!(proxy_total_timeout(), Duration::from_secs(300));
        std::env::set_var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS", "nope");
        assert_eq!(proxy_total_timeout(), Duration::from_secs(300));

        match saved {
            Some(v) => std::env::set_var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS", v),
            None => std::env::remove_var("REMOTE_PROXY_TOTAL_TIMEOUT_SECS"),
        }
    }

    #[test]
    fn test_proxy_max_inflight_default_and_override() {
        let saved = std::env::var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER").ok();

        std::env::remove_var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER");
        assert_eq!(proxy_max_inflight_per_user(), 16);

        std::env::set_var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER", "3");
        assert_eq!(proxy_max_inflight_per_user(), 3);

        // Zero / non-numeric fall back to the default (never an unusable 0 cap).
        std::env::set_var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER", "0");
        assert_eq!(proxy_max_inflight_per_user(), 16);
        std::env::set_var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER", "x");
        assert_eq!(proxy_max_inflight_per_user(), 16);

        match saved {
            Some(v) => std::env::set_var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER", v),
            None => std::env::remove_var("REMOTE_PROXY_MAX_INFLIGHT_PER_USER"),
        }
    }

    #[test]
    fn test_proxy_permit_caps_and_releases_per_user() {
        // Uses a local map + explicit cap so it is deterministic and does not
        // touch the process-global state or environment.
        let map = Mutex::new(HashMap::new());
        let user = Uuid::new_v4();

        let p1 = acquire_proxy_permit_from(&map, user, 2);
        let p2 = acquire_proxy_permit_from(&map, user, 2);
        let p3 = acquire_proxy_permit_from(&map, user, 2);
        assert!(
            p1.is_some() && p2.is_some(),
            "up to the cap must be admitted"
        );
        assert!(p3.is_none(), "over the cap must be refused (caller -> 429)");

        // A different user has an independent slot allowance.
        let other = acquire_proxy_permit_from(&map, Uuid::new_v4(), 2);
        assert!(
            other.is_some(),
            "cap is per-user; one user cannot starve another"
        );

        // Releasing a permit frees a slot for the same user.
        drop(p2);
        assert!(
            acquire_proxy_permit_from(&map, user, 2).is_some(),
            "releasing an in-flight slot admits the next request"
        );
    }

    #[tokio::test]
    async fn test_guarded_body_aborts_stalled_stream_at_deadline() {
        // A stream that never yields a chunk (endless/stalled upstream). The
        // absolute deadline must terminate the body rather than hang forever.
        let pending = futures::stream::pending::<reqwest::Result<Bytes>>();
        let permit = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("permit available");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
        let body = GuardedProxyBody {
            inner: Box::pin(pending),
            deadline: Box::pin(tokio::time::sleep_until(deadline)),
            _permit: permit,
        };

        let start = tokio::time::Instant::now();
        // Test-only: drain the guarded body; it must end at the deadline.
        #[allow(clippy::disallowed_methods)]
        let bytes = axum::body::to_bytes(Body::from_stream(body), usize::MAX)
            .await
            .expect("guarded body terminates cleanly");
        assert!(bytes.is_empty(), "stalled stream yields no bytes");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "must abort at the ~150ms deadline, not hang"
        );
    }

    // -----------------------------------------------------------------------
    // #4776: query forwarding, content-type passthrough, response headers,
    // relay-of-relay refusal
    // -----------------------------------------------------------------------

    #[test]
    fn test_append_query_forwards_raw_query_string() {
        let target = build_target_url("http://remote.example", "api/v1/repositories");
        assert_eq!(
            append_query(target.clone(), Some("per_page=5&page=2&q=a%20b")),
            "http://remote.example/api/v1/repositories?per_page=5&page=2&q=a%20b"
        );
        assert_eq!(append_query(target.clone(), None), target);
        assert_eq!(append_query(target.clone(), Some("")), target);
    }

    #[test]
    fn test_validate_proxy_path_refuses_relay_of_relay() {
        let id = Uuid::new_v4();
        for path in [
            format!("api/v1/instances/{id}/proxy/health"),
            format!("/api/v1/instances/{id}/proxy/api/v1/repositories"),
            "api/v1/instances".to_string(),
            "api/v1/instances/".to_string(),
            format!("api//v1/Instances/{id}"),
            "api/V1/INSTANCES".to_string(),
            // Decoded once by the router, once more by the remote.
            format!("api/v1/%69nstances/{id}/proxy/health"),
            format!("api/v1%2Finstances/{id}"),
            "api/v1/instances ".to_string(),
        ] {
            let err = validate_proxy_path(&path).expect_err(&path);
            assert!(
                matches!(&err, AppError::Validation(msg) if msg.contains("api/v1/instances")),
                "{path}: {err:?}"
            );
        }
    }

    /// Every spelling URL parsing folds is refused, whatever stands around it.
    /// `api/v1/./instances/x` reached the remote's relay past the check above.
    #[test]
    fn test_validate_proxy_path_refuses_every_dot_segment() {
        for path in [
            "api/v1/./instances/x",
            "api/v1/%2e/instances/x",
            "api/v1/x/../instances/x",
            "api/v1/x/%2e%2e/instances/x",
            "api/v1/x/.%2E/instances/x",
            "api/v1/x/%252e%252e/instances/x",
            "api/v1/x%2f..%2finstances/x",
            "api/../admin",
            "health/..",
            "api/v1/x/.. ",
            // Not a dot segment as written, but one, or a cut, to the parser.
            "api/v1/x\\..\\instances",
            "api/v1/.\t./instances/x",
            "api/v1/instances?x",
            "api/v1/instances#x",
        ] {
            assert!(
                matches!(validate_proxy_path(path), Err(AppError::Validation(_))),
                "{path:?}"
            );
        }
    }

    #[test]
    fn test_validate_proxy_path_still_allows_regular_paths() {
        for path in [
            // Dots inside a name, and an escape meant for the remote.
            "api/v1/repositories/my..repo",
            "api/v1/repositories/r/artifacts/a%2Fb-1.0..tgz",
            "api/v1/repositories/r/artifacts/.hidden/x%3Fy",
            "api/v1/repositories",
            "/api/v1/repositories/my-repo",
            "api/v1/instances-stats",
            "api/v1/system/instances",
            "health",
        ] {
            assert!(validate_proxy_path(path).is_ok(), "{path}");
        }
    }

    #[test]
    fn test_build_upstream_request_passes_caller_content_type() {
        let client = reqwest::Client::new();
        let ct = HeaderValue::from_static("multipart/form-data; boundary=xyz");
        let req = build_upstream_request(
            &client,
            reqwest::Method::POST,
            "http://remote.example/api/v1/upload",
            "key",
            Some(&ct),
            Some(Bytes::from_static(b"--xyz--")),
        )
        .build()
        .expect("request builds");
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "multipart/form-data; boundary=xyz"
        );
        assert_eq!(req.headers().get("authorization").unwrap(), "Bearer key");
    }

    #[test]
    fn test_build_upstream_request_defaults_body_content_type_to_json() {
        let client = reqwest::Client::new();
        let req = build_upstream_request(
            &client,
            reqwest::Method::PUT,
            "http://remote.example/api/v1/x",
            "key",
            None,
            Some(Bytes::from_static(b"{}")),
        )
        .build()
        .expect("request builds");
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "application/json"
        );

        // Bodyless verbs carry no content-type at all.
        let ct = HeaderValue::from_static("application/json");
        let req = build_upstream_request(
            &client,
            reqwest::Method::GET,
            "http://remote.example/api/v1/x?page=2",
            "key",
            Some(&ct),
            None,
        )
        .build()
        .expect("request builds");
        assert!(req.headers().get("content-type").is_none());
        assert_eq!(req.url().query(), Some("page=2"));
    }

    /// GHSA-5xp5-jrw2-8334: only a credential with no action ceiling and no
    /// repository restriction may use the remote-instance surface.
    #[test]
    fn remote_instances_need_an_unrestricted_credential() {
        use crate::models::access_scope::AccessScope;
        let auth = |scopes: Option<&[&str]>, repos: AccessScope| AuthExtension {
            scopes: scopes.map(|s| s.iter().map(|s| s.to_string()).collect()),
            allowed_repo_ids: repos,
            is_api_token: scopes.is_some(),
            ..crate::api::handlers::test_db_helpers::make_auth(Uuid::nil(), "u")
        };
        let restricted = || AccessScope::Restricted(vec![Uuid::new_v4()]);
        for (scopes, ok) in [
            (None, true),
            (Some(&["*"][..]), true),
            (Some(&["admin"][..]), true),
            (Some(&["read:artifacts"][..]), false),
            (Some(&["write:artifacts"][..]), false),
            (
                Some(
                    &[
                        "read:artifacts",
                        "write:artifacts",
                        "read:repositories",
                        "write:repositories",
                    ][..],
                ),
                false,
            ),
            (Some(&["write"][..]), false),
        ] {
            assert_eq!(
                may_use_remote_instances(&auth(scopes, AccessScope::Admin)),
                ok,
                "scopes {scopes:?}, no repository restriction"
            );
            assert!(
                !may_use_remote_instances(&auth(scopes, restricted())),
                "scopes {scopes:?} with a repository restriction"
            );
        }
        assert!(!may_use_remote_instances(&auth(
            None,
            AccessScope::Restricted(Vec::new())
        )));
    }

    // -----------------------------------------------------------------------
    // #4795: PATCH relay
    // -----------------------------------------------------------------------

    /// The relay used to answer `405 Method Not Allowed` for PATCH, so the web
    /// UI could not forward a partial update (repository settings edits,
    /// chunked-upload session updates) to a remote instance. Drive the real
    /// router with a PATCH and a wiremock upstream, asserting the method, body,
    /// query string and content-type reach the remote and its response comes
    /// back.
    #[tokio::test]
    async fn test_relay_patch_forwards_partial_update() {
        use crate::api::handlers::test_db_helpers as tdh;
        use tower::ServiceExt;
        use wiremock::matchers::{body_bytes, header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fixture) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/api/v1/repositories/repo-1"))
            .and(query_param("force", "true"))
            .and(header("authorization", "Bearer peer-key"))
            .and(header("content-type", "application/json"))
            .and(body_bytes(r#"{"description":"updated"}"#))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(
                        r#"{"id":"repo-1","description":"updated"}"#,
                        "application/json",
                    )
                    .insert_header("etag", "\"v2\""),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        let instance = RemoteInstanceService::create(
            &fixture.pool,
            fixture.user_id,
            "peer",
            &upstream.uri(),
            "peer-key",
        )
        .await
        .expect("create remote instance");

        let app = tdh::router_with_auth_ext(
            router(),
            fixture.state.clone(),
            tdh::make_auth(fixture.user_id, &fixture.username),
        );
        let request = axum::http::Request::builder()
            .method("PATCH")
            .uri(format!(
                "/{}/proxy/api/v1/repositories/repo-1?force=true",
                instance.id
            ))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"description":"updated"}"#))
            .expect("build request");

        let response = app.oneshot(request).await.expect("router handles PATCH");

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert_eq!(
            response.headers().get("etag").and_then(|v| v.to_str().ok()),
            Some("\"v2\"")
        );
        // Test-only: drain the streamed body to assert it was relayed intact.
        #[allow(clippy::disallowed_methods)]
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body readable");
        assert_eq!(&body[..], br#"{"id":"repo-1","description":"updated"}"#);
        upstream.verify().await;
    }

    /// #4795: PATCH goes through the same guards as the other verbs. A path
    /// outside the relay allow-list, a relay-of-relay path and another user's
    /// instance are all refused before anything reaches the upstream.
    #[tokio::test]
    async fn test_relay_patch_keeps_path_and_owner_guards() {
        use crate::api::handlers::test_db_helpers as tdh;
        use tower::ServiceExt;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fixture) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&upstream)
            .await;

        let instance = RemoteInstanceService::create(
            &fixture.pool,
            fixture.user_id,
            "peer",
            &upstream.uri(),
            "peer-key",
        )
        .await
        .expect("create remote instance");
        let (other_id, other_name) = tdh::create_user(&fixture.pool).await;

        let patch = |auth: AuthExtension, uri: String| {
            let app = tdh::router_with_auth_ext(router(), fixture.state.clone(), auth);
            let req = axum::http::Request::builder()
                .method("PATCH")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"description":"x"}"#))
                .expect("build request");
            async move { app.oneshot(req).await.expect("router").status() }
        };
        let owner = tdh::make_auth(fixture.user_id, &fixture.username);

        for sub in [
            "admin/settings",
            "api/v1/instances/00000000-0000-0000-0000-000000000000",
            "api/../admin",
        ] {
            assert_eq!(
                patch(owner.clone(), format!("/{}/proxy/{sub}", instance.id)).await,
                axum::http::StatusCode::BAD_REQUEST,
                "PATCH to {sub} must be refused"
            );
        }
        assert_eq!(
            patch(
                tdh::make_auth(other_id, &other_name),
                format!("/{}/proxy/api/v1/repositories/r", instance.id)
            )
            .await,
            axum::http::StatusCode::NOT_FOUND,
            "another user's instance must not be relayable"
        );

        upstream.verify().await;
        tdh::cleanup_user(&fixture.pool, other_id).await;
    }

    #[tokio::test]
    async fn test_reqwest_to_axum_forwards_allow_listed_headers_only() {
        let upstream = http::response::Builder::new()
            .status(200)
            .header("content-type", "application/octet-stream")
            .header("content-length", "3")
            .header("content-disposition", "attachment; filename=\"a.tgz\"")
            .header("etag", "\"abc\"")
            .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
            .header("x-total-count", "42")
            .header("link", "</api/v1/x?page=2>; rel=\"next\"")
            .header("set-cookie", "remote=1")
            .header("location", "http://remote.example/elsewhere")
            .body(b"abc".to_vec())
            .unwrap();
        let (deadline, permit) = test_deadline_and_permit();
        let resp = reqwest_to_axum(reqwest::Response::from(upstream), deadline, permit)
            .expect("conversion should succeed");
        let h = resp.headers();
        assert_eq!(h.get("content-type").unwrap(), "application/octet-stream");
        assert_eq!(h.get("content-length").unwrap(), "3");
        assert_eq!(
            h.get("content-disposition").unwrap(),
            "attachment; filename=\"a.tgz\""
        );
        assert_eq!(h.get("etag").unwrap(), "\"abc\"");
        assert_eq!(
            h.get("last-modified").unwrap(),
            "Wed, 21 Oct 2015 07:28:00 GMT"
        );
        assert_eq!(h.get("x-total-count").unwrap(), "42");
        assert_eq!(h.get("link").unwrap(), "</api/v1/x?page=2>; rel=\"next\"");
        assert!(h.get("set-cookie").is_none());
        assert!(h.get("location").is_none());
    }
}

/// GHSA-5xp5-jrw2-8334: the remote-instance surface sends the owner's stored
/// remote API key, so a narrowed credential must not reach it. Router-level:
/// every request goes through `create_router`, so `auth_middleware` on the
/// `/instances` nest and the token-mint route are the production ones. The
/// remote is a wiremock server on the host's non-loopback address
/// (`validate_outbound_url` refuses loopback when the owner registers it),
/// allow-listed for the test by `tdh::non_loopback_mock_server`.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod relay_credential_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use uuid::Uuid;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const REMOTE_KEY: &str = "REMOTE-KEY-stored-by-owner";

    struct Rig {
        pool: sqlx::PgPool,
        app: axum::Router,
        user_id: Uuid,
        username: String,
        /// `Bearer <JWT>` for the owner's interactive session.
        jwt: String,
        instance_id: Uuid,
        upstream: MockServer,
        _no_proxy: tdh::NoProxyGuard,
        _ssrf: tdh::SsrfTestAllowlistGuard,
        dir: std::path::PathBuf,
        repos: Vec<Uuid>,
    }

    async fn call(
        app: &axum::Router,
        method: &str,
        uri: &str,
        auth: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, String) {
        let mut b = Request::builder().method(method).uri(uri);
        if !auth.is_empty() {
            b = b.header("authorization", auth);
        }
        let body = match body {
            Some(v) => {
                b = b.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let (status, bytes) = tdh::send(app.clone(), b.body(body).expect("request")).await;
        (
            status,
            String::from_utf8_lossy(&bytes).chars().take(300).collect(),
        )
    }

    impl Rig {
        async fn new() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (upstream, ssrf) = tdh::non_loopback_mock_server().await;
            let no_proxy = tdh::pin_no_proxy(&upstream);
            Mock::given(wiremock::matchers::any())
                .respond_with(ResponseTemplate::new(200).set_body_string("remote-ok"))
                .mount(&upstream)
                .await;
            let (user_id, username) = tdh::create_user(&pool).await;
            let dir = std::env::temp_dir().join(format!("relay-cred-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("storage dir");
            let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
            let jwt = tdh::bearer_for(&state, user_id).await;
            let app = crate::api::routes::create_router(state);
            // The owner registers the remote through the API, as the UI does.
            let (status, body) = call(
                &app,
                "POST",
                "/api/v1/instances",
                &jwt,
                Some(serde_json::json!({
                    "name": "relay-remote",
                    "url": upstream.uri(),
                    "api_key": REMOTE_KEY,
                })),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "control: the owner's session registers the remote: {body}"
            );
            let instance_id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .expect("instance id");
            Some(Self {
                pool,
                app,
                user_id,
                username,
                jwt,
                instance_id,
                upstream,
                _no_proxy: no_proxy,
                _ssrf: ssrf,
                dir,
                repos: Vec::new(),
            })
        }

        /// Mint an API token for the owner through `POST /api/v1/auth/tokens`
        /// with the owner's session.
        async fn mint(&self, body: serde_json::Value) -> String {
            let (status, text) = call(
                &self.app,
                "POST",
                "/api/v1/auth/tokens",
                &self.jwt,
                Some(body.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "setup: mint {body} -> {text}");
            let token = serde_json::from_str::<serde_json::Value>(&text).unwrap()["token"]
                .as_str()
                .expect("token")
                .to_string();
            format!("Bearer {token}")
        }

        /// Exchange the API token in `bearer` for a JWT through the OCI token
        /// endpoint (`GET /v2/token`, Basic `<user>:<token>`), as `docker
        /// login` does. The JWT carries the token's scope ceiling.
        async fn exchange(&self, bearer: &str) -> String {
            use base64::Engine;
            let token = bearer.strip_prefix("Bearer ").expect("bearer");
            let basic = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{token}", self.username));
            // Not `call`: it shortens the body, and the JWT is longer.
            let req = Request::builder()
                .method("GET")
                .uri("/v2/token")
                .header("authorization", format!("Basic {basic}"))
                .body(Body::empty())
                .expect("request");
            let (status, bytes) = tdh::send(self.app.clone(), req).await;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            assert_eq!(status, StatusCode::OK, "setup: /v2/token -> {text}");
            let jwt = serde_json::from_str::<serde_json::Value>(&text).unwrap()["token"]
                .as_str()
                .expect("token in /v2/token response")
                .to_string();
            format!("Bearer {jwt}")
        }

        /// A single-use download ticket minted by the owner's session.
        async fn ticket(&self) -> String {
            let (status, text) = call(
                &self.app,
                "POST",
                "/api/v1/auth/ticket",
                &self.jwt,
                Some(serde_json::json!({"purpose": "relay-test"})),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "setup: mint ticket -> {text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()["ticket"]
                .as_str()
                .expect("ticket")
                .to_string()
        }

        /// `(method, path, Authorization)` of every request the remote
        /// received after the first `skip`.
        async fn seen_since(&self, skip: usize) -> Vec<(String, String, String)> {
            self.upstream
                .received_requests()
                .await
                .unwrap_or_default()
                .into_iter()
                .skip(skip)
                .map(|r| {
                    let auth = r
                        .headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    (r.method.to_string(), r.url.path().to_string(), auth)
                })
                .collect()
        }

        async fn seen_count(&self) -> usize {
            self.upstream
                .received_requests()
                .await
                .unwrap_or_default()
                .len()
        }

        async fn instance_rows(&self) -> i64 {
            sqlx::query_scalar("SELECT COUNT(*) FROM remote_instances WHERE user_id = $1")
                .bind(self.user_id)
                .fetch_one(&self.pool)
                .await
                .expect("count instances")
        }

        async fn cleanup(self) {
            let _ = sqlx::query("DELETE FROM remote_instances WHERE user_id = $1")
                .bind(self.user_id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(self.user_id)
                .execute(&self.pool)
                .await;
            for repo in &self.repos {
                let _ = sqlx::query("DELETE FROM role_assignments WHERE repository_id = $1")
                    .bind(repo)
                    .execute(&self.pool)
                    .await;
                let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(repo)
                    .execute(&self.pool)
                    .await;
            }
            tdh::cleanup_user(&self.pool, self.user_id).await;
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Every route on the nest, as `(method, uri, body)`: the relay with each
    /// verb it accepts (through `instance_id`) and the registry (list,
    /// register, and delete of `doomed_id`, so that a delete that goes
    /// through does not take the relayed instance with it).
    fn surface(
        instance_id: Uuid,
        doomed_id: Uuid,
    ) -> Vec<(&'static str, String, Option<serde_json::Value>)> {
        let proxy = format!("/api/v1/instances/{instance_id}/proxy");
        vec![
            ("GET", "/api/v1/instances".into(), None),
            (
                "POST",
                "/api/v1/instances".into(),
                Some(serde_json::json!({
                    "name": "second", "url": "https://remote.example", "api_key": "k",
                })),
            ),
            ("DELETE", format!("/api/v1/instances/{doomed_id}"), None),
            ("GET", format!("{proxy}/api/v1/repositories"), None),
            (
                "POST",
                format!("{proxy}/api/v1/repositories"),
                Some(serde_json::json!({"key": "via-relay", "name": "x",
                    "format": "generic", "repo_type": "local"})),
            ),
            (
                "PUT",
                format!("{proxy}/api/v1/repositories/target"),
                Some(serde_json::json!({"description": "overwritten via relay"})),
            ),
            (
                "PATCH",
                format!("{proxy}/api/v1/repositories/target"),
                Some(serde_json::json!({"description": "patched via relay"})),
            ),
            (
                "DELETE",
                format!("{proxy}/api/v1/repositories/target"),
                None,
            ),
        ]
    }

    #[tokio::test]
    async fn narrowed_tokens_cannot_use_remote_instances() {
        let Some(mut rig) = Rig::new().await else {
            return;
        };
        let (repo_id, _repo_key, repo_dir) = tdh::create_repo(&rig.pool, "local", "generic").await;
        tdh::grant_repo_access(&rig.pool, repo_id, rig.user_id).await;
        rig.repos.push(repo_id);
        let _ = std::fs::remove_dir_all(&repo_dir);

        let read_only = rig
            .mint(serde_json::json!({"name": "ro", "scopes": ["read:artifacts"]}))
            .await;
        let exchanged = rig.exchange(&read_only).await;
        let tokens = [
            ("read:artifacts", read_only),
            (
                "JWT exchanged from the read:artifacts token via /v2/token",
                exchanged,
            ),
            (
                "write:artifacts restricted to one repository",
                rig.mint(serde_json::json!({
                    "name": "restricted",
                    "scopes": ["write:artifacts"],
                    "repo_selector": {"match_repos": [repo_id]},
                }))
                .await,
            ),
            (
                "read/write artifacts and repositories, unrestricted",
                rig.mint(serde_json::json!({
                    "name": "broad",
                    "scopes": ["read:artifacts", "write:artifacts",
                               "read:repositories", "write:repositories"],
                }))
                .await,
            ),
        ];
        let proxy = format!("/api/v1/instances/{}/proxy", rig.instance_id);

        // Control: the owner's session lists, and relays a GET and a DELETE
        // with the stored key.
        let (s, b) = call(&rig.app, "GET", "/api/v1/instances", &rig.jwt, None).await;
        assert_eq!(s, StatusCode::OK, "control: session lists instances: {b}");
        let before = rig.seen_count().await;
        for method in ["GET", "DELETE"] {
            let uri = format!("{proxy}/api/v1/repositories/control");
            let (s, b) = call(&rig.app, method, &uri, &rig.jwt, None).await;
            println!("[session] {method} {uri} -> {s} {b}");
            assert_eq!(s, StatusCode::OK, "control: session relays {method}: {b}");
        }
        let seen = rig.seen_since(before).await;
        assert_eq!(
            seen.iter().map(|(m, _, _)| m.as_str()).collect::<Vec<_>>(),
            ["GET", "DELETE"],
            "control: the session's relays reach the remote: {seen:?}"
        );
        assert!(seen
            .iter()
            .all(|(_, _, a)| a == &format!("Bearer {REMOTE_KEY}")));

        // Control: each token authenticates, and the read-only one cannot
        // mint a write token (its ceiling holds elsewhere).
        for (label, token) in &tokens {
            let (s, b) = call(&rig.app, "GET", "/api/v1/repositories", token, None).await;
            assert_eq!(
                s,
                StatusCode::OK,
                "control: {label} token authenticates: {b}"
            );
        }
        let (s, _) = call(
            &rig.app,
            "POST",
            "/api/v1/auth/tokens",
            &tokens[0].1,
            Some(serde_json::json!({"name": "up", "scopes": ["write:artifacts"]})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "control: read-only mint ceiling");

        // The finding: every route on the nest, with each narrowed token.
        let mut wrong = Vec::new();
        for (i, (label, token)) in tokens.iter().enumerate() {
            let doomed = super::RemoteInstanceService::create(
                &rig.pool,
                rig.user_id,
                &format!("doomed-{i}"),
                "https://remote.example",
                "k",
            )
            .await
            .expect("second instance")
            .id;
            let rows = rig.instance_rows().await;
            for (method, uri, body) in surface(rig.instance_id, doomed) {
                let before = rig.seen_count().await;
                let (s, b) = call(&rig.app, method, &uri, token, body).await;
                let seen = rig.seen_since(before).await;
                println!("[{label}] {method} {uri} -> {s} {b}; remote saw {seen:?}");
                if s != StatusCode::FORBIDDEN || !seen.is_empty() {
                    wrong.push(format!(
                        "[{label}] {method} {uri} -> {s}; remote saw {seen:?}"
                    ));
                }
            }
            let rows_after = rig.instance_rows().await;
            if rows_after != rows {
                wrong.push(format!(
                    "[{label}] the owner's instance rows went from {rows} to {rows_after}"
                ));
            }
        }

        // A download ticket (`?ticket=`, no Authorization header) carries
        // `read:artifacts`: refused by this surface's gate on GET, and by
        // `auth_middleware` on every other method (tickets are read-only).
        let doomed = super::RemoteInstanceService::create(
            &rig.pool,
            rig.user_id,
            "doomed-ticket",
            "https://remote.example",
            "k",
        )
        .await
        .expect("second instance")
        .id;
        let rows = rig.instance_rows().await;
        for (method, uri, body) in surface(rig.instance_id, doomed) {
            let ticket = rig.ticket().await;
            let uri = format!("{uri}?ticket={ticket}");
            let before = rig.seen_count().await;
            let (s, b) = call(&rig.app, method, &uri, "", body).await;
            let seen = rig.seen_since(before).await;
            println!("[download ticket] {method} {uri} -> {s} {b}; remote saw {seen:?}");
            let refused = if method == "GET" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            if s != refused || !seen.is_empty() {
                wrong.push(format!(
                    "[download ticket] {method} {uri} -> {s} (want {refused}); remote saw {seen:?}"
                ));
            }
        }
        let rows_after = rig.instance_rows().await;
        if rows_after != rows {
            wrong.push(format!(
                "[download ticket] the owner's instance rows went from {rows} to {rows_after}"
            ));
        }
        rig.cleanup().await;
        assert!(
            wrong.is_empty(),
            "a narrowed token must get 403 on every /api/v1/instances route, nothing \
             may reach the remote and no instance row may change: {wrong:#?}"
        );
    }

    /// A token whose scopes grant everything (`*`, which only an admin can
    /// mint) still uses the relay; the same token restricted to one
    /// repository does not.
    #[tokio::test]
    async fn wildcard_token_uses_the_relay_unless_repository_restricted() {
        let Some(mut rig) = Rig::new().await else {
            return;
        };
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(rig.user_id)
            .execute(&rig.pool)
            .await
            .expect("make the owner an admin");
        let (repo_id, _key, repo_dir) = tdh::create_repo(&rig.pool, "local", "generic").await;
        rig.repos.push(repo_id);
        let _ = std::fs::remove_dir_all(&repo_dir);
        let wildcard = rig
            .mint(serde_json::json!({"name": "all", "scopes": ["*"]}))
            .await;
        let wildcard_restricted = rig
            .mint(serde_json::json!({
                "name": "all-one-repo",
                "scopes": ["*"],
                "repo_selector": {"match_repos": [repo_id]},
            }))
            .await;
        let uri = format!(
            "/api/v1/instances/{}/proxy/api/v1/repositories",
            rig.instance_id
        );

        let before = rig.seen_count().await;
        let (s, b) = call(
            &rig.app,
            "POST",
            &uri,
            &wildcard,
            Some(serde_json::json!({})),
        )
        .await;
        let seen = rig.seen_since(before).await;
        println!("[*] POST {uri} -> {s} {b}; remote saw {seen:?}");
        let (ls, _) = call(&rig.app, "GET", "/api/v1/instances", &wildcard, None).await;

        let before_r = rig.seen_count().await;
        let (rs, rb) = call(&rig.app, "GET", &uri, &wildcard_restricted, None).await;
        let seen_r = rig.seen_since(before_r).await;
        println!("[* restricted] GET {uri} -> {rs} {rb}; remote saw {seen_r:?}");
        rig.cleanup().await;

        assert_eq!(s, StatusCode::OK, "a `*` token relays: {b}");
        assert_eq!(seen.len(), 1, "the `*` token's POST reached the remote");
        assert_eq!(ls, StatusCode::OK, "a `*` token lists instances");
        assert_eq!(
            rs,
            StatusCode::FORBIDDEN,
            "repository restriction binds: {rb}"
        );
        assert!(seen_r.is_empty(), "nothing reached the remote: {seen_r:?}");
    }
}
