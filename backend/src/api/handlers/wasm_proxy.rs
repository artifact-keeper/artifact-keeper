//! WASM plugin protocol proxy handler.
//!
//! Routes HTTP requests to WASM plugins that implement the request-handler
//! interface (v2 WIT). This allows plugins to serve native client protocols
//! like PEP 503 (pip) or repodata (dnf) directly from WASM.

use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, Method, Response, StatusCode},
    routing::any,
    Extension, Router,
};

use crate::api::extractors::RequestBaseUrl;
use crate::api::handlers::repositories::require_visible;
use crate::api::middleware::auth::{unauthorized_response, AuthExtension};
use crate::api::SharedState;
use crate::error::AppError;
use crate::services::repository_service::RepositoryService;
use crate::services::wasm_bindings::{WasmHttpRequest, WasmRepoContext};
#[allow(unused_imports)]
use crate::services::wasm_runtime::WasmMetadata;

/// Create the WASM proxy router.
///
/// Mounts at `/ext` and handles `/:format_key/:repo_key/*path`.
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/:format_key/:repo_key", any(handle_wasm_request))
        .route("/:format_key/:repo_key/", any(handle_wasm_request))
        .route("/:format_key/:repo_key/*path", any(handle_wasm_request))
}

/// Extract a named parameter from the path params list.
fn extract_param<'a>(params: &'a [(String, String)], key: &str) -> &'a str {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

/// Normalize a sub-path to always have a leading slash.
fn normalize_path(sub_path: &str) -> String {
    if sub_path.is_empty() {
        "/".to_string()
    } else if sub_path.starts_with('/') {
        sub_path.to_string()
    } else {
        format!("/{}", sub_path)
    }
}

/// Headers the /ext proxy forwards into plugin memory.
///
/// GHSA-9rqp-mgmw-5879: the proxy previously copied ALL client request
/// headers into the WASM request, including `Authorization: Bearer`,
/// `Cookie`, and `Proxy-Authorization` — handing the caller's credentials to
/// plugin code that has no legitimate need for them (and that a malicious or
/// compromised plugin could exfiltrate). Only the benign protocol /
/// content-negotiation headers a protocol plugin legitimately needs are
/// forwarded; credential and hop-by-hop headers are never copied. Header
/// names in a `HeaderMap` are already lowercase, so the allowlist is matched
/// lowercase.
const FORWARDED_HEADER_ALLOWLIST: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "content-length",
    "content-type",
    "host",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "range",
    "user-agent",
];

/// Response headers a plugin may set, besides `x-` headers of its own.
///
/// An `/ext` response is served from the instance's origin, so a header that
/// acts on more than this response is not the plugin's to set: `Set-Cookie`
/// could replace the signed-in user's session, `Clear-Site-Data` end it, and
/// `Refresh` or `Link` load something else. Only headers that describe the
/// response itself pass; everything else is dropped. `Cache-Control` and
/// `Location` pass in part ([`own_cache_control`], [`own_location`]).
const RESPONSE_HEADER_ALLOWLIST: &[&str] = &[
    "accept-ranges",
    "allow",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-range",
    "content-security-policy",
    "content-type",
    "etag",
    "last-modified",
    "location",
    "retry-after",
    "vary",
];

/// `x-` headers that a browser or a reverse proxy in front of this server
/// acts on. `x-accel-redirect` and `x-sendfile` make a proxy serve another
/// file.
const RESPONSE_HEADER_DENIED_PREFIXES: &[&str] = &[
    "x-accel-",
    "x-content-type-options",
    "x-dns-prefetch-control",
    "x-forwarded-",
    "x-frame-options",
    "x-lighttpd-",
    "x-litespeed-",
    "x-permitted-cross-domain-policies",
    "x-reproxy-",
    "x-robots-tag",
    "x-sendfile",
    "x-xss-protection",
];

/// Whether a plugin may set the response header `name` (lowercase).
fn is_plugin_response_header(name: &str) -> bool {
    RESPONSE_HEADER_ALLOWLIST.contains(&name)
        || (name.starts_with("x-")
            && !RESPONSE_HEADER_DENIED_PREFIXES
                .iter()
                .any(|denied| name.starts_with(denied)))
}

/// A plugin's `Cache-Control`, limited to what it may decide: how long the
/// client itself keeps the response. A plugin that sends none gets the same as
/// for an empty value. Whether a shared cache may store it
/// depends on who can read the repository, which the plugin does not know, so
/// the result is always `private`.
fn own_cache_control(value: &str) -> String {
    let mut directives = vec!["private".to_string()];
    for directive in value.split(',') {
        let directive = directive.trim().to_ascii_lowercase();
        let is_max_age = directive
            .strip_prefix("max-age=")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if is_max_age
            || matches!(
                directive.as_str(),
                "no-store" | "no-cache" | "must-revalidate" | "no-transform" | "immutable"
            )
        {
            directives.push(directive);
        }
    }
    directives.join(", ")
}

/// The path of a redirect to `location`, sent in answer to `request_path`, if
/// it stays in this repository: under the plugin's own `/ext` URL or the
/// repository's download URL. It is resolved the way a browser does before it
/// is compared, so `..`, `//host` and `\\host` do not get past the check, and
/// the resolved path is what is sent, so the client cannot resolve it to
/// something else.
fn own_location(location: &str, request_path: &str, context: &WasmRepoContext) -> Option<String> {
    let target = url::Url::parse(&format!("{}{}", context.base_url, request_path))
        .ok()?
        .join(location)
        .ok()?;
    let is_own = [&context.base_url, &context.download_base_url]
        .into_iter()
        .filter_map(|base| url::Url::parse(base).ok())
        .any(|base| {
            target
                .as_str()
                .strip_prefix(base.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
        });
    is_own.then(|| target[url::Position::BeforePath..].to_string())
}

/// Convert HTTP headers to a list of string pairs, skipping non-UTF-8 values
/// and any header outside [`FORWARDED_HEADER_ALLOWLIST`].
fn headers_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| FORWARDED_HEADER_ALLOWLIST.contains(&k.as_str()))
        .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.to_string(), v.to_string())))
        .collect()
}

/// Check whether a repository's format key matches the expected format key.
/// Returns an error message string if they don't match, or None if they match.
fn check_format_key_match(
    repo_key: &str,
    repo_format_key: Option<&str>,
    expected_format_key: &str,
) -> Option<String> {
    if repo_format_key != Some(expected_format_key) {
        Some(format!(
            "Repository '{}' uses format '{}', not '{}'",
            repo_key,
            repo_format_key.unwrap_or("none"),
            expected_format_key
        ))
    } else {
        None
    }
}

/// Convert raw artifact row data to WasmMetadata.
fn artifact_to_wasm_metadata(
    path: String,
    version: Option<String>,
    content_type: String,
    size_bytes: i64,
    checksum_sha256: String,
) -> WasmMetadata {
    WasmMetadata {
        path,
        version,
        content_type,
        size_bytes: size_bytes as u64,
        checksum_sha256: Some(checksum_sha256),
    }
}

async fn handle_wasm_request(
    State(state): State<SharedState>,
    method: Method,
    headers: HeaderMap,
    base_url: RequestBaseUrl,
    Path(params): Path<Vec<(String, String)>>,
    Extension(auth): Extension<Option<AuthExtension>>,
    request: axum::extract::Request,
) -> Result<Response<Body>, Response<Body>> {
    let (parts, body) = request.into_parts();
    let format_key = extract_param(&params, "format_key");
    let repo_key = extract_param(&params, "repo_key");
    let sub_path = extract_param(&params, "path");
    let request_path = normalize_path(sub_path);

    // 1. Check plugin registry exists
    let registry = state
        .plugin_registry
        .as_ref()
        .ok_or_else(|| error_response(StatusCode::NOT_FOUND, "WASM plugins not enabled"))?;

    // 2. Check plugin exists and supports handle_request
    if !registry.has_handle_request(format_key).await {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            &format!("No protocol handler for format '{}'", format_key),
        ));
    }

    // 3. Look up repo and verify format_key matches
    let repo_service = RepositoryService::new(state.db.clone());
    let repo = repo_service.get_by_key(repo_key).await.map_err(|_| {
        error_response(
            StatusCode::NOT_FOUND,
            &format!("Repository '{}' not found", repo_key),
        )
    })?;

    let repo_format_key = repo_service.get_format_key(repo.id).await.map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to look up format key",
        )
    })?;

    if let Some(msg) = check_format_key_match(repo_key, repo_format_key.as_deref(), format_key) {
        return Err(error_response(StatusCode::BAD_REQUEST, &msg));
    }

    // 3b. Defense in depth (GHSA-9rqp-mgmw-5879): enforce the canonical
    // visibility gate in the handler itself, not just in
    // `repo_visibility_middleware`. This handler hands the plugin the repo's
    // full artifact metadata, so it must not rely solely on the middleware
    // having resolved the right path segment. Reuse the REST
    // `require_visible` helper rather than open-coding a policy: public repos
    // are open to everyone (including anonymous); private repos require an
    // authenticated caller with admin rights or a role assignment, and
    // repository-scoped API tokens must cover this repo.
    if let Err(e) = require_visible(&repo, &auth, &repo_service).await {
        return Err(visibility_denial_response(&auth, e));
    }

    // 3c. GHSA-qv9j-ffjx-mj3j: the plugin takes the body by value, so it is
    // received whole, but no larger than the smallest of the plugin's input
    // limit (its guest memory limit), MAX_UPLOAD_SIZE (a raw `Body` is
    // outside `DefaultBodyLimit`) and half the upload memory budget (the
    // guest copy takes the other half), refused 413 on `Content-Length`
    // before a byte is read. It is charged to the upload memory budget as it
    // arrives, so a bodyless GET costs nothing, and the charge is held until
    // the plugin call returns (`_input_hold`, below).
    let Some(plugin_limit) = registry.input_limit_bytes(format_key).await else {
        // Unregistered since step 2.
        return Err(error_response(
            StatusCode::NOT_FOUND,
            &format!("No protocol handler for format '{}'", format_key),
        ));
    };
    let budget = crate::api::handlers::upload_body::request_upload_budget(&parts.extensions);
    let (limit, what) = crate::api::handlers::upload_body::plugin_input_cap(
        plugin_limit,
        state.config.max_upload_size_bytes,
        &budget,
    );
    let input = crate::api::handlers::upload_body::receive_plugin_input(
        body,
        crate::api::handlers::upload_body::declared_content_length(&headers),
        limit,
        what,
        &budget,
    )
    .await
    .map_err(axum::response::IntoResponse::into_response)?;
    // A named binding, not `_`: it keeps the charge until the handler returns,
    // after the plugin call (`ext_holds_the_budget_through_the_plugin_call`).
    let (body, _input_hold) = input.into_parts();

    // 4. Gather artifact metadata from DB
    let artifacts = fetch_repo_artifacts(&state, repo.id).await.map_err(|e| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to fetch artifacts", &e),
        )
    })?;

    // 5. Build request and context
    let (wasm_request, wasm_context) = build_wasm_request(
        &headers,
        &method,
        base_url.as_str(),
        request_path,
        body,
        format_key,
        repo_key,
    );

    // 6. Execute plugin
    // The request is moved into the call (GHSA-qv9j); a redirect in the answer
    // is resolved against its path.
    let request_path = wasm_request.path.clone();
    let mut response = registry
        .execute_handle_request(format_key, wasm_request, &wasm_context, &artifacts)
        .await
        .map_err(|e| {
            tracing::error!("WASM handle_request error: {}", e);
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Plugin error: {}", e),
            )
        })?;

    // 7. Convert WASM response to HTTP response, without a redirect that
    // leaves the repository
    response.headers.retain_mut(|(name, value)| {
        if !name.eq_ignore_ascii_case("location") {
            return true;
        }
        match own_location(value, &request_path, &wasm_context) {
            Some(path) => {
                *value = path;
                true
            }
            None => false,
        }
    });
    wasm_response_to_http(response)
}

/// Build the WASM request and repo context from HTTP request components.
fn build_wasm_request(
    headers: &HeaderMap,
    method: &Method,
    request_base_url: &str,
    request_path: String,
    body: Vec<u8>,
    format_key: &str,
    repo_key: &str,
) -> (WasmHttpRequest, WasmRepoContext) {
    let base_url = format!("{}/ext/{}/{}", request_base_url, format_key, repo_key);
    let download_base_url = format!(
        "{}/api/v1/repositories/{}/download",
        request_base_url, repo_key
    );
    let header_pairs = headers_to_pairs(headers);

    let wasm_request = WasmHttpRequest {
        method: method.to_string(),
        path: request_path,
        query: String::new(),
        headers: header_pairs,
        body,
    };
    let wasm_context = WasmRepoContext {
        repo_key: repo_key.to_string(),
        base_url,
        download_base_url,
    };
    (wasm_request, wasm_context)
}

/// Convert a WASM HTTP response to an axum HTTP response, keeping only the
/// headers a plugin may set ([`RESPONSE_HEADER_ALLOWLIST`]).
#[allow(clippy::result_large_err)]
fn wasm_response_to_http(
    response: crate::services::wasm_bindings::WasmHttpResponse,
) -> Result<Response<Body>, Response<Body>> {
    let mut builder = Response::builder().status(response.status);
    if !response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
    {
        // Without one, a shared cache may store the response by its own rules.
        builder = builder.header("cache-control", own_cache_control(""));
    }
    for (key, value) in &response.headers {
        let name = key.to_ascii_lowercase();
        if !is_plugin_response_header(&name) {
            tracing::debug!(header = %name, "Dropped a response header a plugin may not set");
        } else if name == "cache-control" {
            builder = builder.header(name, own_cache_control(value));
        } else {
            builder = builder.header(name, value.as_str());
        }
    }
    builder
        .body(Body::from(response.body))
        .map_err(|e| error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))
}

/// Fetch all non-deleted artifacts for a repository as WasmMetadata.
async fn fetch_repo_artifacts(
    state: &SharedState,
    repo_id: uuid::Uuid,
) -> std::result::Result<Vec<WasmMetadata>, AppError> {
    #[derive(sqlx::FromRow)]
    struct ArtifactRow {
        path: String,
        version: Option<String>,
        content_type: String,
        size_bytes: i64,
        checksum_sha256: String,
    }

    let rows = sqlx::query_as::<_, ArtifactRow>(
        "SELECT path, version, content_type, size_bytes, checksum_sha256 \
         FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
    )
    .bind(repo_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(rows
        .into_iter()
        .map(|r| {
            artifact_to_wasm_metadata(
                r.path,
                r.version,
                r.content_type,
                r.size_bytes,
                r.checksum_sha256,
            )
        })
        .collect())
}

/// Map a `require_visible` denial on an /ext request to the same answer the
/// rest of the codebase gives (GHSA-9rqp-mgmw-5879). Anonymous callers get
/// the identical 401 + `WWW-Authenticate` challenge `repo_visibility_middleware`
/// emits, so package clients still retry with credentials; authenticated
/// callers without a grant get the existence-hiding 404, matching both the
/// REST path and the middleware's rule-less private-repo branch. A DB failure
/// inside the access check fails closed with a 500, never open.
fn visibility_denial_response(auth: &Option<AuthExtension>, err: AppError) -> Response<Body> {
    match err {
        AppError::NotFound(msg) => {
            if auth.is_none() {
                unauthorized_response()
            } else {
                error_response(StatusCode::NOT_FOUND, &msg)
            }
        }
        other => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Repository access check failed: {}", other),
        ),
    }
}

/// Build a JSON error response.
fn error_response(status: StatusCode, message: &str) -> Response<Body> {
    let body = serde_json::json!({
        "code": status.canonical_reason().unwrap_or("ERROR"),
        "message": message,
    });
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap_or_default()))
        .unwrap()
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    // -----------------------------------------------------------------------
    // router
    // -----------------------------------------------------------------------

    #[test]
    fn test_router_creates_without_panic() {
        // Verifies the router function constructs all routes successfully.
        // The Router<SharedState> requires state at serve-time, not construction.
        let _r = router();
    }

    // -----------------------------------------------------------------------
    // extract_param
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_param_found() {
        let params = vec![
            ("format_key".to_string(), "pypi-custom".to_string()),
            ("repo_key".to_string(), "my-repo".to_string()),
        ];
        assert_eq!(extract_param(&params, "format_key"), "pypi-custom");
        assert_eq!(extract_param(&params, "repo_key"), "my-repo");
    }

    #[test]
    fn test_extract_param_missing() {
        let params = vec![("format_key".to_string(), "rpm".to_string())];
        assert_eq!(extract_param(&params, "repo_key"), "");
        assert_eq!(extract_param(&params, "path"), "");
    }

    #[test]
    fn test_extract_param_empty_list() {
        let params: Vec<(String, String)> = vec![];
        assert_eq!(extract_param(&params, "anything"), "");
    }

    // -----------------------------------------------------------------------
    // normalize_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_normalize_path_empty() {
        assert_eq!(normalize_path(""), "/");
    }

    #[test]
    fn test_normalize_path_already_slash() {
        assert_eq!(normalize_path("/"), "/");
    }

    #[test]
    fn test_normalize_path_with_leading_slash() {
        assert_eq!(normalize_path("/simple/"), "/simple/");
        assert_eq!(normalize_path("/packages/my-lib"), "/packages/my-lib");
    }

    #[test]
    fn test_normalize_path_without_leading_slash() {
        assert_eq!(normalize_path("simple/"), "/simple/");
        assert_eq!(normalize_path("packages/my-lib"), "/packages/my-lib");
    }

    // -----------------------------------------------------------------------
    // headers_to_pairs
    // -----------------------------------------------------------------------

    #[test]
    fn test_headers_to_pairs_empty() {
        let headers = HeaderMap::new();
        assert!(headers_to_pairs(&headers).is_empty());
    }

    #[test]
    fn test_headers_to_pairs_basic() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        headers.insert("accept", HeaderValue::from_static("application/json"));
        let pairs = headers_to_pairs(&headers);
        assert_eq!(pairs.len(), 2);
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "content-type" && v == "text/html"));
        assert!(pairs
            .iter()
            .any(|(k, v)| k == "accept" && v == "application/json"));
    }

    // -----------------------------------------------------------------------
    // error_response
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_error_response_not_found() {
        let resp = error_response(StatusCode::NOT_FOUND, "repo not found");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/json"
        );
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "Not Found");
        assert_eq!(json["message"], "repo not found");
    }

    #[tokio::test]
    async fn test_error_response_internal() {
        let resp = error_response(StatusCode::INTERNAL_SERVER_ERROR, "something broke");
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "Internal Server Error");
        assert_eq!(json["message"], "something broke");
    }

    #[tokio::test]
    async fn test_error_response_bad_request() {
        let resp = error_response(StatusCode::BAD_REQUEST, "wrong format");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "Bad Request");
        assert_eq!(json["message"], "wrong format");
    }

    // -----------------------------------------------------------------------
    // headers_to_pairs (non-UTF-8 filtering)
    // -----------------------------------------------------------------------

    #[test]
    fn test_headers_to_pairs_skips_non_utf8() {
        let mut headers = HeaderMap::new();
        headers.insert("accept", HeaderValue::from_static("valid"));
        headers.insert(
            "user-agent",
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        let pairs = headers_to_pairs(&headers);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "accept");
        assert_eq!(pairs[0].1, "valid");
    }

    // -----------------------------------------------------------------------
    // headers_to_pairs credential filtering (GHSA-9rqp-mgmw-5879)
    // -----------------------------------------------------------------------

    #[test]
    fn test_headers_to_pairs_never_forwards_credentials() {
        // GHSA-9rqp-mgmw-5879: before the fix every client header was copied
        // into plugin memory, so a plugin received the caller's
        // `Authorization: Bearer` token (and any cookie / proxy credential).
        // Credential headers must be stripped; benign protocol headers pass.
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer secret-token"),
        );
        headers.insert("cookie", HeaderValue::from_static("session=abc"));
        headers.insert(
            "proxy-authorization",
            HeaderValue::from_static("Basic eA=="),
        );
        headers.insert("x-api-key", HeaderValue::from_static("ak_secret"));
        headers.insert("x-nuget-apikey", HeaderValue::from_static("nuget-secret"));
        headers.insert("accept", HeaderValue::from_static("text/html"));
        headers.insert("user-agent", HeaderValue::from_static("pip/24.0"));
        headers.insert("range", HeaderValue::from_static("bytes=0-1023"));
        let pairs = headers_to_pairs(&headers);
        assert_eq!(
            pairs.len(),
            3,
            "only the benign allowlisted headers may reach the plugin"
        );
        for (name, value) in &pairs {
            assert!(
                FORWARDED_HEADER_ALLOWLIST.contains(&name.as_str()),
                "non-allowlisted header '{}' leaked into the WASM request",
                name
            );
            assert!(
                !value.contains("secret") && !value.contains("session=abc"),
                "credential material leaked into the WASM request"
            );
        }
        assert!(pairs.iter().any(|(k, _)| k == "accept"));
        assert!(pairs.iter().any(|(k, _)| k == "user-agent"));
        assert!(pairs.iter().any(|(k, _)| k == "range"));
    }

    #[test]
    fn test_build_wasm_request_omits_authorization_header() {
        // GHSA-9rqp-mgmw-5879, end-to-end through build_wasm_request: the
        // caller's Authorization header must not be present in the headers
        // the plugin sees.
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer secret-token"),
        );
        headers.insert("accept", HeaderValue::from_static("application/json"));
        let (req, _ctx) = build_wasm_request(
            &headers,
            &Method::GET,
            "http://localhost:8080",
            "/simple/".to_string(),
            Vec::new(),
            "pypi-custom",
            "my-pypi",
        );
        assert_eq!(req.headers.len(), 1);
        assert_eq!(req.headers[0].0, "accept");
        assert!(!req.headers.iter().any(|(k, _)| k == "authorization"));
    }

    // -----------------------------------------------------------------------
    // visibility_denial_response (GHSA-9rqp-mgmw-5879)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_visibility_denial_anonymous_gets_401_challenge() {
        // Anonymous on an inaccessible repo: the same 401 + WWW-Authenticate
        // challenge repo_visibility_middleware emits, so package clients
        // retry with credentials instead of treating the repo as missing.
        let resp = visibility_denial_response(
            &None,
            AppError::NotFound("Repository 'private' not found".to_string()),
        );
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get("WWW-Authenticate").is_some());
    }

    #[tokio::test]
    async fn test_visibility_denial_authenticated_gets_existence_hiding_404() {
        // Authenticated WITHOUT a grant: existence-hiding 404, matching the
        // REST `require_visible` contract — the caller must not be able to
        // distinguish "private repo I can't see" from "no such repo".
        let auth = Some(AuthExtension {
            user_id: uuid::Uuid::new_v4(),
            username: "alice".to_string(),
            ..Default::default()
        });
        let resp = visibility_denial_response(
            &auth,
            AppError::NotFound("Repository 'private' not found".to_string()),
        );
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_visibility_denial_db_error_fails_closed_500() {
        // A DB failure inside the access check must fail closed (500), never
        // fall through to serving the repo.
        let resp = visibility_denial_response(&None, AppError::Database("down".to_string()));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // -----------------------------------------------------------------------
    // check_format_key_match
    // -----------------------------------------------------------------------

    #[test]
    fn test_format_key_match_ok() {
        assert!(check_format_key_match("my-repo", Some("pypi-custom"), "pypi-custom").is_none());
    }

    #[test]
    fn test_format_key_mismatch() {
        let msg = check_format_key_match("my-repo", Some("rpm-custom"), "pypi-custom").unwrap();
        assert!(msg.contains("my-repo"));
        assert!(msg.contains("rpm-custom"));
        assert!(msg.contains("pypi-custom"));
    }

    #[test]
    fn test_format_key_none() {
        let msg = check_format_key_match("my-repo", None, "pypi-custom").unwrap();
        assert!(msg.contains("none"));
        assert!(msg.contains("pypi-custom"));
    }

    // -----------------------------------------------------------------------
    // artifact_to_wasm_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_to_wasm_metadata_basic() {
        let meta = artifact_to_wasm_metadata(
            "pkg/lib-1.0.tar.gz".to_string(),
            Some("1.0".to_string()),
            "application/gzip".to_string(),
            4096,
            "abc123".to_string(),
        );
        assert_eq!(meta.path, "pkg/lib-1.0.tar.gz");
        assert_eq!(meta.version, Some("1.0".to_string()));
        assert_eq!(meta.content_type, "application/gzip");
        assert_eq!(meta.size_bytes, 4096);
        assert_eq!(meta.checksum_sha256, Some("abc123".to_string()));
    }

    #[test]
    fn test_artifact_to_wasm_metadata_no_version() {
        let meta = artifact_to_wasm_metadata(
            "data.bin".to_string(),
            None,
            "application/octet-stream".to_string(),
            0,
            "def456".to_string(),
        );
        assert_eq!(meta.version, None);
        assert_eq!(meta.size_bytes, 0);
        assert_eq!(meta.checksum_sha256, Some("def456".to_string()));
    }

    #[test]
    fn test_artifact_to_wasm_metadata_large_size() {
        let meta = artifact_to_wasm_metadata(
            "big.iso".to_string(),
            Some("22.04".to_string()),
            "application/x-iso9660-image".to_string(),
            4_294_967_296, // > u32::MAX
            "sha".to_string(),
        );
        assert_eq!(meta.size_bytes, 4_294_967_296);
    }

    // -----------------------------------------------------------------------
    // build_wasm_request
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_wasm_request_localhost() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:8080"));
        headers.insert("accept", HeaderValue::from_static("text/html"));
        let (req, ctx) = build_wasm_request(
            &headers,
            &Method::GET,
            "http://localhost:8080",
            "/simple/".to_string(),
            Vec::new(),
            "pypi-custom",
            "my-pypi",
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/simple/");
        assert!(req.body.is_empty());
        assert_eq!(req.headers.len(), 2);
        assert_eq!(ctx.repo_key, "my-pypi");
        assert_eq!(
            ctx.base_url,
            "http://localhost:8080/ext/pypi-custom/my-pypi"
        );
        assert_eq!(
            ctx.download_base_url,
            "http://localhost:8080/api/v1/repositories/my-pypi/download"
        );
    }

    #[test]
    fn test_build_wasm_request_uses_supplied_base_url() {
        let mut headers = HeaderMap::new();
        headers.insert("accept", HeaderValue::from_static("application/json"));
        let (req, ctx) = build_wasm_request(
            &headers,
            &Method::POST,
            "https://registry.example.com",
            "/upload".to_string(),
            vec![0xde, 0xad],
            "rpm-custom",
            "centos-repo",
        );
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, vec![0xde, 0xad]);
        assert_eq!(req.headers.len(), 1);
        assert_eq!(ctx.repo_key, "centos-repo");
        assert_eq!(
            ctx.base_url,
            "https://registry.example.com/ext/rpm-custom/centos-repo"
        );
        assert_eq!(
            ctx.download_base_url,
            "https://registry.example.com/api/v1/repositories/centos-repo/download"
        );
    }

    #[test]
    fn test_build_wasm_request_uses_fallback_base_url() {
        let headers = HeaderMap::new();
        let (_, ctx) = build_wasm_request(
            &headers,
            &Method::GET,
            "http://localhost",
            "/".to_string(),
            Vec::new(),
            "fmt",
            "repo",
        );
        assert_eq!(ctx.base_url, "http://localhost/ext/fmt/repo");
    }

    // -----------------------------------------------------------------------
    // wasm_response_to_http
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_wasm_response_to_http_ok() {
        let wasm_resp = crate::services::wasm_bindings::WasmHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".to_string(), "text/html".to_string()),
                ("x-plugin".to_string(), "pypi-custom".to_string()),
            ],
            body: b"<html>index</html>".to_vec(),
        };
        let resp = wasm_response_to_http(wasm_resp).unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.headers().get("content-type").unwrap(), "text/html");
        assert_eq!(resp.headers().get("x-plugin").unwrap(), "pypi-custom");
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert_eq!(body.as_ref(), b"<html>index</html>");
    }

    #[tokio::test]
    async fn test_wasm_response_to_http_empty() {
        let wasm_resp = crate::services::wasm_bindings::WasmHttpResponse {
            status: 404,
            headers: vec![],
            body: vec![],
        };
        let resp = wasm_response_to_http(wasm_resp).unwrap();
        assert_eq!(resp.status().as_u16(), 404);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn test_wasm_response_to_http_binary() {
        let wasm_resp = crate::services::wasm_bindings::WasmHttpResponse {
            status: 200,
            headers: vec![(
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body: vec![0x1f, 0x8b, 0x08, 0x00],
        };
        let resp = wasm_response_to_http(wasm_resp).unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        assert_eq!(body.as_ref(), &[0x1f, 0x8b, 0x08, 0x00]);
    }

    /// A plugin cannot set headers that act on the whole origin or on a cache
    /// other clients share, in any letter case. Control: headers that describe
    /// the response, and an `x-` header of its own, reach the client.
    #[test]
    fn test_wasm_response_drops_headers_that_reach_beyond_the_response() {
        let header = |name: &str, value: &str| (name.to_string(), value.to_string());
        let response = wasm_response_to_http(crate::services::wasm_bindings::WasmHttpResponse {
            status: 200,
            headers: vec![
                header("content-type", "text/plain"),
                header("ETag", "\"abc\""),
                header("allow", "GET, HEAD"),
                header("x-plugin", "1"),
                header("cache-control", "Public, max-age=60, s-maxage=31536000"),
                header("Set-Cookie", "ak_access_token=chosen"),
                header("clear-site-data", "\"cookies\""),
                header("refresh", "0; url=https://other.example/"),
                header("access-control-allow-origin", "*"),
                header("strict-transport-security", "max-age=0"),
                header("X-Accel-Redirect", "/internal/file"),
                header("x-frame-options", "ALLOWALL"),
            ],
            body: b"body".to_vec(),
        })
        .unwrap();
        let mut names: Vec<_> = response.headers().keys().map(|k| k.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["allow", "cache-control", "content-type", "etag", "x-plugin"]
        );
        assert_eq!(response.headers()["cache-control"], "private, max-age=60");
    }

    /// A plugin that says nothing about caching does not leave its response to
    /// a shared cache's own rules.
    #[test]
    fn test_wasm_response_without_cache_control_is_private() {
        let response = wasm_response_to_http(crate::services::wasm_bindings::WasmHttpResponse {
            status: 200,
            headers: vec![(
                "last-modified".to_string(),
                "Wed, 21 Oct 2015 07:28:00 GMT".to_string(),
            )],
            body: b"body".to_vec(),
        })
        .unwrap();
        let sent: Vec<_> = response.headers().get_all("cache-control").iter().collect();
        assert_eq!(sent, ["private"]);
    }

    #[test]
    fn test_plugin_redirects_stay_in_the_repository() {
        let (request, context) = build_wasm_request(
            &HeaderMap::new(),
            &Method::GET,
            "https://ak.example:8443",
            "/simple/lib/".to_string(),
            Vec::new(),
            "pypi-custom",
            "my-pypi",
        );
        for (own, sent) in [
            (
                "https://ak.example:8443/ext/pypi-custom/my-pypi/simple/",
                "/ext/pypi-custom/my-pypi/simple/",
            ),
            (
                "https://ak.example:8443/api/v1/repositories/my-pypi/download/lib-1.0.whl",
                "/api/v1/repositories/my-pypi/download/lib-1.0.whl",
            ),
            ("/ext/pypi-custom/my-pypi", "/ext/pypi-custom/my-pypi"),
            ("../other/", "/ext/pypi-custom/my-pypi/simple/other/"),
            (
                "lib.whl?x=1",
                "/ext/pypi-custom/my-pypi/simple/lib/lib.whl?x=1",
            ),
        ] {
            assert_eq!(
                own_location(own, &request.path, &context).as_deref(),
                Some(sent),
                "{own}"
            );
        }
        for other in [
            "https://other.example/",
            "//other.example/ext/pypi-custom/my-pypi/",
            "\\\\other.example\\",
            "https://ak.example:8443@other.example/ext/pypi-custom/my-pypi/",
            "http://ak.example:8443/ext/pypi-custom/my-pypi/",
            "/ext/pypi-custom/my-pypi-2/",
            "/ext/pypi-custom/my-pypi/%2e%2e/private/",
            "../../../../../api/v1/users",
            "/",
            "javascript:alert(1)",
        ] {
            assert_eq!(
                own_location(other, &request.path, &context),
                None,
                "{other}"
            );
        }
    }

    /// A plugin's headers reach the browser through the global security
    /// headers layer. A policy whose first `sandbox` grants script stays
    /// permissive even with a strict `sandbox` after it (the browser ignores
    /// the second), so the layer must still add a strict policy of its own.
    #[tokio::test]
    async fn test_plugin_csp_with_a_late_strict_sandbox_is_still_confined() {
        use tower::ServiceExt;
        let own = "sandbox allow-scripts allow-same-origin; sandbox";
        let app = axum::Router::new()
            .route(
                "/ext/p/r/index.html",
                axum::routing::get(move || async move {
                    wasm_response_to_http(crate::services::wasm_bindings::WasmHttpResponse {
                        status: 200,
                        headers: vec![
                            ("content-type".to_string(), "text/html".to_string()),
                            ("content-security-policy".to_string(), own.to_string()),
                        ],
                        body: b"<script>1</script>".to_vec(),
                    })
                    .unwrap()
                }),
            )
            .layer(axum::middleware::from_fn(
                crate::api::middleware::security_headers::security_headers_middleware,
            ));
        let req = axum::http::Request::builder()
            .uri("/ext/p/r/index.html")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let csps: Vec<_> = resp
            .headers()
            .get_all("content-security-policy")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(csps, vec![own, "sandbox"]);
        assert_eq!(
            resp.headers().get("content-disposition").unwrap(),
            "attachment"
        );
    }
}

/// GHSA-qv9j-ffjx-mj3j: a WASM format plugin takes its input by value, so the
/// host receives the whole body before the call. These tests send streamed
/// bodies through `create_router` to a repository bound to a plugin and check
/// that the host reads no more than the plugin's input limit (its guest
/// memory limit) on both carriers: the generic artifact upload, which hands
/// the body to `validate` and `parse-metadata`, and `/ext`, which hands it to
/// `handle-request`.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod plugin_input_limit_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::models::plugin::{PluginCapabilities, PluginResourceLimits};
    use crate::services::plugin_registry::PluginRegistry;
    use crate::services::wasm_runtime::wasm_test_fixtures as fx;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use uuid::Uuid;

    /// The plugins below get the smallest memory a test can give them, so the
    /// bodies stay small; the limit scales with `memory_mb`.
    const MEMORY_MB: u32 = 16;
    const LIMIT: usize = MEMORY_MB as usize * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;
    const OVERSIZED: usize = 64 * 1024 * 1024;

    /// How a test's plugin is registered.
    #[derive(Clone, Copy)]
    struct Setup {
        handle_request: bool,
        validate_artifact: bool,
        parse_metadata: bool,
        /// `handle-request` loops until the store runs out of fuel.
        spin: bool,
        /// `MAX_UPLOAD_SIZE` in bytes, when not the default.
        max_upload: Option<u64>,
    }

    impl Setup {
        fn new(handle_request: bool) -> Self {
            Self {
                handle_request,
                validate_artifact: true,
                parse_metadata: true,
                spin: false,
                max_upload: None,
            }
        }
    }

    async fn plugin_repo(
        handle_request: bool,
    ) -> Option<(tdh::Fixture, crate::api::SharedState, String, String)> {
        plugin_repo_setup(Setup::new(handle_request)).await
    }

    /// [`plugin_repo`], with `MAX_UPLOAD_SIZE` set to `max_upload` bytes.
    async fn plugin_repo_with(
        handle_request: bool,
        max_upload: Option<u64>,
    ) -> Option<(tdh::Fixture, crate::api::SharedState, String, String)> {
        plugin_repo_setup(Setup {
            max_upload,
            ..Setup::new(handle_request)
        })
        .await
    }

    async fn plugin_repo_setup(
        setup: Setup,
    ) -> Option<(tdh::Fixture, crate::api::SharedState, String, String)> {
        let Setup {
            handle_request,
            validate_artifact,
            parse_metadata,
            spin,
            max_upload,
        } = setup;
        let fxt = tdh::Fixture::setup("local", "generic").await?;
        let key = format!("plin{}", &Uuid::new_v4().simple().to_string()[..8]);
        sqlx::query("UPDATE repositories SET format_key = $2 WHERE id = $1")
            .bind(fxt.repo_id)
            .bind(&key)
            .execute(&fxt.pool)
            .await
            .expect("bind repository to the plugin");
        let reply = fx::HttpReply {
            status: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
            body: b"plugin-reply".to_vec(),
            spin,
        };
        let registry = Arc::new(PluginRegistry::new().expect("registry"));
        registry
            .register(
                Uuid::new_v4(),
                key.clone(),
                key.clone(),
                "1.0.0".into(),
                fx::component(&fx::validate_report_len(), handle_request.then_some(&reply))
                    .as_bytes(),
                PluginCapabilities {
                    parse_metadata,
                    generate_index: false,
                    validate_artifact,
                    handle_request,
                },
                PluginResourceLimits {
                    memory_mb: MEMORY_MB,
                    timeout_secs: if spin { 30 } else { 5 },
                    // A spinning call runs for a few seconds on this.
                    fuel: if spin { 3_000_000_000 } else { 500_000_000 },
                },
            )
            .await
            .expect("register plugin");
        assert_eq!(
            registry.input_limit_bytes(&key).await,
            Some(LIMIT as u64),
            "control: the input limit is the plugin's memory limit"
        );
        let mut state = (*fxt.state).clone();
        state.plugin_registry = Some(registry);
        if let Some(max) = max_upload {
            state.config.max_upload_size_bytes = max;
        }
        let state = Arc::new(state);
        let bearer = tdh::bearer_for(&state, fxt.user_id).await;
        Some((fxt, state, key, bearer))
    }

    /// Send `total` bytes in 64 KiB chunks (with `Content-Length` when
    /// `declare`); return the status, the response body and the number of
    /// body bytes the server polled.
    async fn send_streamed(
        state: &crate::api::SharedState,
        method: &str,
        uri: String,
        bearer: &str,
        total: usize,
        declare: bool,
    ) -> (StatusCode, String, usize) {
        let app = crate::api::routes::create_router(state.clone());
        send_streamed_to(app, method, uri, bearer, total, declare).await
    }

    /// [`send_streamed`] through `app`.
    async fn send_streamed_to(
        app: axum::Router,
        method: &str,
        uri: String,
        bearer: &str,
        total: usize,
        declare: bool,
    ) -> (StatusCode, String, usize) {
        let polled = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&polled);
        let chunks = total.div_ceil(CHUNK);
        let stream = futures::stream::iter((0..chunks).map(move |i| {
            let len = CHUNK.min(total - i * CHUNK);
            counter.fetch_add(len, Ordering::SeqCst);
            Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b'a'; len]))
        }));
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", bearer)
            .header("content-type", "application/octet-stream");
        if declare {
            req = req.header("content-length", total);
        }
        let (status, body) = tdh::send(app, req.body(Body::from_stream(stream)).unwrap()).await;
        (
            status,
            String::from_utf8_lossy(&body).into_owned(),
            polled.load(Ordering::SeqCst),
        )
    }

    fn vm_hwm_kib() -> Option<u64> {
        std::fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find(|l| l.starts_with("VmHWM:"))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    }

    /// The generic upload into a plugin repository: a body within the limit
    /// still reaches `validate` whole (the plugin reports its length), a
    /// larger one is refused 413 with the plugin's limit before the staged
    /// file is read into memory.
    #[tokio::test]
    async fn plugin_format_upload_is_bounded_by_the_plugin_input_limit() {
        let Some((fxt, state, _key, bearer)) = plugin_repo(false).await else {
            return;
        };
        let uri = |p: &str| format!("/api/v1/repositories/{}/artifacts/{p}", fxt.repo_key);

        for size in [1024, 4 * 1024 * 1024] {
            let (status, body, _) =
                send_streamed(&state, "PUT", uri("small.bin"), &bearer, size, false).await;
            println!("PUT {size} bytes -> {status} {body}");
            assert_eq!(status, StatusCode::BAD_REQUEST, "the plugin's Err is a 400");
            assert!(
                body.contains(&format!("\"{size}\"")),
                "the plugin received the whole {size}-byte body in one call: {body}"
            );
        }

        let before = vm_hwm_kib();
        let (status, body, _) =
            send_streamed(&state, "PUT", uri("big.bin"), &bearer, OVERSIZED, false).await;
        let after = vm_hwm_kib();
        println!(
            "PUT {OVERSIZED} bytes (limit {LIMIT}) -> {status} {body}; VmHWM {before:?} KiB -> {after:?} KiB"
        );
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "an upload over the plugin's input limit is refused: {body}"
        );
        let json: serde_json::Value = serde_json::from_str(&body).expect("JSON refusal");
        assert_eq!(json["code"], "PAYLOAD_TOO_LARGE");
        assert_eq!(json["limit_bytes"], LIMIT as u64, "{body}");
        if let (Some(before), Some(after)) = (before, after) {
            assert!(
                after.saturating_sub(before) < (OVERSIZED / 2 / 1024) as u64,
                "the {OVERSIZED}-byte body was not read into memory: VmHWM grew by {} KiB",
                after - before
            );
        }
        let stored: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = 'big.bin'",
        )
        .bind(fxt.repo_id)
        .fetch_one(&fxt.pool)
        .await
        .expect("count");
        assert_eq!(stored, 0, "nothing is stored for a refused upload");
    }

    /// `/ext` hands the request body to `handle-request`: a small body gets
    /// the plugin's reply, a larger one than the plugin's input limit is
    /// refused 413 after at most the limit is read, and one that declares a
    /// larger `Content-Length` before any byte is read.
    #[tokio::test]
    async fn ext_request_body_is_bounded_by_the_plugin_input_limit() {
        let Some((fxt, state, key, bearer)) = plugin_repo(true).await else {
            return;
        };
        tdh::publish_repo(&fxt.pool, fxt.repo_id).await;
        let uri = format!("/ext/{key}/{}/upload", fxt.repo_key);

        let (status, body, _) =
            send_streamed(&state, "POST", uri.clone(), &bearer, 1024, true).await;
        println!("POST /ext 1 KiB -> {status} {body}");
        assert_eq!(status, StatusCode::OK, "control: the plugin answered");
        assert_eq!(body, "plugin-reply");

        for declare in [false, true] {
            let (status, body, read) =
                send_streamed(&state, "POST", uri.clone(), &bearer, OVERSIZED, declare).await;
            println!(
                "POST /ext {OVERSIZED} bytes (Content-Length {declare}, limit {LIMIT}) -> {status} {body}; read {read}"
            );
            assert_eq!(
                status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "a body over the plugin's input limit is refused: {body}"
            );
            let bound = if declare { 0 } else { LIMIT + CHUNK };
            assert!(
                read <= bound,
                "read {read} bytes of a {OVERSIZED}-byte body (bound {bound})"
            );
        }
    }

    /// The commonest `/ext` request, a GET with no body and no
    /// `Content-Length`, reaches the plugin and costs no upload budget, even
    /// a budget smaller than the plugin's input limit.
    #[tokio::test]
    async fn bodyless_ext_get_costs_no_upload_budget() {
        let Some((fxt, state, key, bearer)) = plugin_repo(true).await else {
            return;
        };
        tdh::publish_repo(&fxt.pool, fxt.repo_id).await;
        let budget = crate::api::handlers::upload_body::UploadMemoryBudget::new(1024 * 1024);
        let app = crate::api::routes::create_router(state.clone())
            .layer(axum::Extension(Arc::clone(&budget)));
        let req = Request::builder()
            .method("GET")
            .uri(format!("/ext/{key}/{}/simple/", fxt.repo_key))
            .header("authorization", &bearer)
            .body(Body::empty())
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        let body = String::from_utf8_lossy(&body);
        println!("GET /ext (no body, 1 MiB budget) -> {status} {body}");
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, "plugin-reply");
        assert_eq!(budget.available_bytes(), 1024 * 1024);
    }

    /// `/ext` takes a raw body, which `DefaultBodyLimit` does not reach, so
    /// it applies MAX_UPLOAD_SIZE itself when that is below the plugin's
    /// limit.
    #[tokio::test]
    async fn ext_body_is_bounded_by_max_upload_size_too() {
        let max = 1024 * 1024;
        let Some((fxt, state, key, bearer)) = plugin_repo_with(true, Some(max)).await else {
            return;
        };
        tdh::publish_repo(&fxt.pool, fxt.repo_id).await;
        let uri = format!("/ext/{key}/{}/upload", fxt.repo_key);
        for declare in [false, true] {
            let (status, body, read) = send_streamed(
                &state,
                "POST",
                uri.clone(),
                &bearer,
                2 * max as usize,
                declare,
            )
            .await;
            println!(
                "POST /ext 2 MiB (MAX_UPLOAD_SIZE 1 MiB, plugin limit {LIMIT}, Content-Length {declare}) -> {status} {body}; read {read}"
            );
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
            let json: serde_json::Value = serde_json::from_str(&body).expect("JSON refusal");
            assert_eq!(json["limit_bytes"], max, "{body}");
            assert!(read <= max as usize + CHUNK, "read {read}");
        }
    }

    /// A plugin that does not validate uploads never refused one for its
    /// size: the only call that takes the body is `parse-metadata`, whose
    /// failure is only logged. An upload larger than its input limit is
    /// still stored, without plugin metadata and without being read into
    /// memory; with neither call the body is not read at all.
    #[tokio::test]
    async fn uploads_the_plugin_does_not_validate_are_stored_past_its_input_limit() {
        const SIZE: usize = LIMIT + 1024 * 1024;
        let mut growth = Vec::new();
        for parse_metadata in [true, false] {
            let Some((fxt, state, _key, bearer)) = plugin_repo_setup(Setup {
                validate_artifact: false,
                parse_metadata,
                ..Setup::new(false)
            })
            .await
            else {
                return;
            };
            let uri = |p: &str| format!("/api/v1/repositories/{}/artifacts/{p}", fxt.repo_key);
            // Within the limit the body still reaches the plugin; these also
            // settle the process's first-request allocations before VmHWM
            // is read.
            for size in [1024, 4 * 1024 * 1024] {
                let (status, body, _) = send_streamed(
                    &state,
                    "PUT",
                    uri(&format!("small-{size}.bin")),
                    &bearer,
                    size,
                    false,
                )
                .await;
                assert!(
                    status.is_success(),
                    "control: {size} bytes stored: {status} {body}"
                );
            }
            let before = vm_hwm_kib();
            let (status, body, _) =
                send_streamed(&state, "PUT", uri("big.bin"), &bearer, SIZE, false).await;
            let after = vm_hwm_kib();
            println!(
                "validate off, parse_metadata {parse_metadata}: PUT {SIZE} bytes (limit {LIMIT}) -> {status} {body}; VmHWM {before:?} KiB -> {after:?} KiB"
            );
            assert!(
                status.is_success(),
                "parse_metadata {parse_metadata}: stored as on main, not refused: {status} {body}"
            );
            let stored: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = 'big.bin'",
            )
            .bind(fxt.repo_id)
            .fetch_one(&fxt.pool)
            .await
            .expect("count");
            assert_eq!(stored, 1, "parse_metadata {parse_metadata}: stored");
            if let (Some(before), Some(after)) = (before, after) {
                growth.push((parse_metadata, after.saturating_sub(before)));
            }
        }
        for (parse_metadata, kib) in growth {
            assert!(
                kib < (SIZE / 2 / 1024) as u64,
                "parse_metadata {parse_metadata}: the {SIZE}-byte body was not read into memory: VmHWM grew by {kib} KiB"
            );
        }
    }

    /// The body and the guest copy must both fit the upload memory budget,
    /// so an `/ext` body over half of it is refused 413 naming that limit:
    /// before any of it is read when it declares its length, as soon as it
    /// passes the limit otherwise.
    #[tokio::test]
    async fn ext_body_over_half_the_budget_is_refused_before_it_is_read() {
        let Some((fxt, state, key, bearer)) = plugin_repo(true).await else {
            return;
        };
        tdh::publish_repo(&fxt.pool, fxt.repo_id).await;
        const BUDGET: u64 = 4 * 1024 * 1024;
        let budget = crate::api::handlers::upload_body::UploadMemoryBudget::new(BUDGET);
        let app = crate::api::routes::create_router(state.clone())
            .layer(axum::Extension(Arc::clone(&budget)));
        let uri = format!("/ext/{key}/{}/upload", fxt.repo_key);
        let size = 3 * 1024 * 1024;
        for declare in [true, false] {
            let (status, body, read) =
                send_streamed_to(app.clone(), "POST", uri.clone(), &bearer, size, declare).await;
            println!(
                "POST /ext {size} bytes (budget {BUDGET}, plugin limit {LIMIT}, Content-Length {declare}) -> {status} {body}; read {read}"
            );
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
            let json: serde_json::Value = serde_json::from_str(&body).expect("JSON refusal");
            assert_eq!(json["limit_bytes"], BUDGET / 2, "the real limit: {body}");
            let bound = if declare {
                0
            } else {
                BUDGET as usize / 2 + CHUNK
            };
            assert!(read <= bound, "read {read} bytes (bound {bound})");
            assert_eq!(budget.available_bytes(), BUDGET, "nothing kept");
        }
        let (status, body, _) =
            send_streamed_to(app, "POST", uri, &bearer, BUDGET as usize / 2, true).await;
        println!(
            "POST /ext {} bytes (half the budget) -> {status} {body}",
            BUDGET / 2
        );
        assert_eq!(
            status,
            StatusCode::OK,
            "control: an input at the cap fits: {body}"
        );
    }

    /// `/ext` holds the body's charge (buffer and guest copy) until the
    /// plugin call returns, not just while the body is received: the budget
    /// is read while the plugin is still running.
    #[tokio::test]
    async fn ext_holds_the_budget_through_the_plugin_call() {
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};
        let Some((fxt, state, key, bearer)) = plugin_repo_setup(Setup {
            spin: true,
            ..Setup::new(true)
        })
        .await
        else {
            return;
        };
        tdh::publish_repo(&fxt.pool, fxt.repo_id).await;
        const BUDGET: u64 = 8 * 1024 * 1024;
        const SIZE: usize = 1024 * 1024;
        const HELD: u64 = 2 * SIZE as u64;
        let budget = crate::api::handlers::upload_body::UploadMemoryBudget::new(BUDGET);
        let app = crate::api::routes::create_router(state.clone())
            .layer(axum::Extension(Arc::clone(&budget)));
        let req = Request::builder()
            .method("POST")
            .uri(format!("/ext/{key}/{}/upload", fxt.repo_key))
            .header("authorization", &bearer)
            .header("content-length", SIZE)
            .body(Body::from(vec![b'a'; SIZE]))
            .unwrap();
        // Sample the budget from a thread of its own (the plugin call does
        // not yield to the runtime while it spins) until the request ends.
        // Receiving the body takes a moment; the plugin then spins for a
        // second or more. The charge must stay on for that whole stretch,
        // not just while the body is received.
        let done = Arc::new(AtomicBool::new(false));
        let sampler = {
            let budget = Arc::clone(&budget);
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                let started = Instant::now();
                let mut longest = Duration::ZERO;
                let mut since: Option<Instant> = None;
                let mut first_held = None;
                while !done.load(Ordering::SeqCst) {
                    let now = Instant::now();
                    if BUDGET - budget.available_bytes() == HELD {
                        first_held.get_or_insert(now - started);
                        let from = *since.get_or_insert(now);
                        longest = longest.max(now - from);
                    } else {
                        since = None;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                (first_held, longest)
            })
        };
        let started = Instant::now();
        let response = tower::ServiceExt::oneshot(app, req)
            .await
            .expect("infallible");
        let total = started.elapsed();
        done.store(true, Ordering::SeqCst);
        let (first_held, longest) = sampler.join().expect("sampler");
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .map(|b| String::from_utf8_lossy(&b.to_bytes()).into_owned())
            .unwrap_or_default();
        println!(
            "/ext {SIZE}-byte body, plugin spinning: {HELD} bytes first held at {first_held:?}, \
             held for {longest:?} without a break; answered {status} {body} after {total:?}"
        );
        assert!(
            longest >= Duration::from_millis(300),
            "the body and its guest copy stay charged while the plugin runs \
             (held for {longest:?} of a {total:?} request)"
        );
        assert_eq!(
            budget.available_bytes(),
            BUDGET,
            "released when the request ends"
        );
    }

    /// Anonymous `/ext` requests that send one byte and stall must not hold
    /// the process-wide upload memory budget: `/ext` is not a byte-transfer
    /// route, so nothing but the 120 s request timeout ends them. While they
    /// stall, an ordinary npm publish (an `UploadBody` route charged to the
    /// same budget) must still go through. An anonymous POST is refused 401
    /// before the handler, but a GET with a chunked body reaches it.
    #[tokio::test]
    async fn stalled_anonymous_ext_requests_do_not_starve_other_uploads() {
        use crate::api::handlers::upload_body as ub;
        // The process-wide budget is built on first use from this variable;
        // nextest runs each test in its own process.
        const BUDGET: u64 = LIMIT as u64;
        std::env::set_var(ub::UPLOAD_MEMORY_BUDGET_ENV, BUDGET.to_string());
        assert_eq!(
            ub::global_upload_memory_budget().total_bytes(),
            BUDGET,
            "the process-wide budget was built before this test set it"
        );
        let Some((fxt, state, key, bearer)) = plugin_repo(true).await else {
            return;
        };
        tdh::publish_repo(&fxt.pool, fxt.repo_id).await;
        let (npm_repo, npm_key, npm_dir) = tdh::create_repo(&fxt.pool, "local", "npm").await;
        tdh::grant_repo_access(&fxt.pool, npm_repo, fxt.user_id).await;
        let app = crate::api::routes::create_router(state.clone());

        let publish = |version: &'static str| {
            use base64::Engine;
            let tgz = base64::engine::general_purpose::STANDARD.encode(b"tgz");
            let body = serde_json::json!({
                "name": "starve-probe",
                "versions": { version: { "name": "starve-probe", "version": version } },
                "_attachments": { format!("starve-probe-{version}.tgz"): { "data": tgz } }
            })
            .to_string();
            Request::builder()
                .method("PUT")
                .uri(format!("/npm/{npm_key}/starve-probe"))
                .header("authorization", &bearer)
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap()
        };
        let (status, body) = tdh::send(app.clone(), publish("1.0.0")).await;
        println!(
            "[control] npm publish 1.0.0 -> {status} {}",
            String::from_utf8_lossy(&body)
        );
        assert!(status.is_success(), "control: npm publish works");

        // Four anonymous chunked GETs that send one byte and stall.
        const STALLED: usize = 4;
        let polled = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..STALLED {
            let counter = Arc::clone(&polled);
            let first = futures::stream::once(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"a"))
            });
            let body =
                Body::from_stream(futures::StreamExt::chain(first, futures::stream::pending()));
            let req = Request::builder()
                .method("GET")
                .uri(format!("/ext/{key}/{}/simple/", fxt.repo_key))
                .header("content-type", "application/octet-stream")
                .body(body)
                .unwrap();
            tasks.push(tokio::spawn(tower::ServiceExt::oneshot(app.clone(), req)));
        }
        // Wait until each one is either stalled after its byte or answered.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let answered = tasks.iter().filter(|t| t.is_finished()).count();
            if polled.load(Ordering::SeqCst) + answered >= STALLED {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "stalled requests never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let free = ub::global_upload_memory_budget().available_bytes();
        let answered = tasks.iter().filter(|t| t.is_finished()).count();
        println!(
            "{STALLED} stalled anonymous /ext GETs: {} stalled, {answered} answered; budget {free} of {BUDGET} bytes free",
            polled.load(Ordering::SeqCst)
        );

        let (status, body) = tdh::send(app.clone(), publish("1.0.1")).await;
        let body = String::from_utf8_lossy(&body).into_owned();
        println!("npm publish 1.0.1 while they stall -> {status} {body}");
        let free_after_publish = ub::global_upload_memory_budget().available_bytes();
        for t in tasks {
            if t.is_finished() {
                match t.await {
                    Ok(Ok(resp)) => {
                        println!("  a stalled /ext GET was answered {}", resp.status())
                    }
                    other => println!("  a stalled /ext GET ended: {other:?}"),
                }
            } else {
                t.abort();
                let _ = t.await;
            }
        }
        let free_after_abort = ub::global_upload_memory_budget().available_bytes();
        println!(
            "budget free: {free_after_publish} after the publish, {free_after_abort} once the stalled GETs are dropped"
        );
        let _ = sqlx::query("DELETE FROM role_assignments WHERE repository_id = $1")
            .bind(npm_repo)
            .execute(&fxt.pool)
            .await;
        let _ = std::fs::remove_dir_all(&npm_dir);
        assert!(
            status.is_success(),
            "an npm publish must not be refused because anonymous /ext requests \
             hold the upload budget: {status} {body}"
        );
        assert_eq!(
            answered, 0,
            "no stalled /ext request was refused for budget"
        );
        // The smallest growth step of a plugin input (one budget unit).
        let step = 64 * 1024;
        assert_eq!(
            free,
            BUDGET - STALLED as u64 * step,
            "each stalled request holds one step for the byte it sent"
        );
        assert_eq!(
            free_after_publish, free,
            "the publish released its own charge"
        );
        assert_eq!(
            free_after_abort, BUDGET,
            "dropping the requests releases it all"
        );
    }
}
