//! Guest-access guard middleware (issue #850).
//!
//! Enforces a server-wide policy that disables anonymous (unauthenticated)
//! access. The policy is read at request time from the runtime
//! [`GuestAccessPolicy`] handle (#867: `AK_GUEST_ACCESS_ENABLED` when set
//! explicitly, else the admin-managed `system_settings` row, else `true`), so
//! an admin flip applies without a restart. When it is `false`, this middleware
//! returns `401 Unauthorized` for any request that does not present valid
//! credentials, with a small allowlist for endpoints that must remain
//! reachable so users and package clients can authenticate:
//!
//! * `/api/v1/auth/*`              login, refresh, logout, SSO callbacks
//! * `/api/v1/setup/*`             initial setup wizard
//! * `/api/v1/system/config`       web UI fetches before login
//! * `/api/v1/banners`             active maintenance banners (#2155)
//! * `/api/v1/webhooks/jwks`       public keys webhook receivers verify with
//! * `/device`, `/device/app.js`,
//!   `/device/app.css`             device authorization page (#3461)
//! * `/health`, `/healthz`,
//!   `/ready`, `/readyz`, `/livez`  Kubernetes / load-balancer probes
//! * `/v2/token`                   OCI credential exchange (see below)
//!
//! **The OCI content surface is not exempt** (#3854). `/v2`, `/v2/` and every
//! manifest, blob, tag and referrer path are gated like any other
//! content-serving endpoint, so an anonymous `docker pull` of a `public`
//! repository is refused while the flag is off. The allowlist used to carry the
//! whole `/v2` subtree, but that was a response-*shape* workaround rather than a
//! policy carve-out: the guard's REST-shaped 401 names a bare realm that no
//! container client can fetch a token from. The refusal is now built by
//! [`oci_unauthorized_response`], which returns the distribution-spec error
//! envelope with a `Bearer` challenge naming this registry's token endpoint, so
//! the allowlist has nothing left to work around there.
//!
//! On an OCI read (`GET`/`HEAD` under `/v2`) a `Bearer` is validated the way
//! the OCI routes validate it, which also accepts the built-in image scan's
//! per-scan token (GHSA-6cjp-mm5w-47wx); the read routes then hold that token
//! to the one repository it was minted for. Everywhere else the guard refuses
//! a per-scan token, as the general validator does.
//!
//! **`/v2/token` is the exception, and the guard cannot decide it.** The guard
//! resolves credentials from request headers. The token endpoint is where
//! credentials are *exchanged*, and one of the shapes reaching it — the OAuth2
//! refresh grant that every container client switches to after `docker login` —
//! carries its credential in the form body, where this layer cannot see it.
//! Gating the route therefore refuses authenticated pulls, not just anonymous
//! ones. The policy is applied inside `token()` instead, at the single exit that
//! hands a capability to a caller who presented none; every other credential the
//! endpoint accepts is authenticated there exactly as before.
//!
//! When `guest_access_enabled` is `true` (the default), the middleware is a
//! no-op so existing deployments are unaffected.
//!
//! ### Why we resolve auth ourselves
//!
//! The guard is registered as an outer (global) layer in `routes::create_router`,
//! which means it runs **before** the inner `auth_middleware` /
//! `optional_auth_middleware` / `repo_visibility_middleware` layers populate
//! request extensions. To make the gating decision we therefore resolve auth
//! directly and short-circuit if the path is not allowlisted. We resolve via
//! [`extract_visibility_token`] — the same channel-aware extractor the
//! repo-visibility middleware uses — so the guard honours every credential
//! channel the handlers accept, including the conda URL-embedded token and the
//! NuGet push `X-NuGet-ApiKey` header (not just the standard `Authorization` /
//! `X-API-Key` headers). Inner middlewares run again on requests that pass the
//! guard and populate the extensions used by handlers.
//!
//! We resolve via [`try_resolve_auth_outcome`] and match on the full
//! [`AuthOutcome`] rather than a boolean "is there a principal?" check, so a
//! transient [`AuthOutcome::Overloaded`] shed (the bcrypt-capacity cap
//! saturating) becomes a retryable **503**, not a 401. Flattening `Overloaded`
//! into an "unauthenticated" 401 would fail requests carrying valid credentials
//! under load — the exact regression `AuthOutcome::Overloaded` exists to prevent
//! (a saturated auth cap is retryable; non-retrying clients such as twine abort
//! on 401). The guard therefore returns the same 503 the inner middlewares do.
//!
//! ### The guard never binds against the directory (#4933)
//!
//! The opt-in LDAP Basic-auth passthrough (#3830) belongs to the package-route
//! middlewares. This global layer decides only from local credentials: a
//! directory password is invisible to it. When local resolution rejects a
//! Basic credential on a package surface (a format route, or the generic
//! `/api/v1/repositories/{key}/download/...` route), the guard passes the
//! request to that route, which runs the passthrough once. On the management
//! API and `/v2` the guard answers the rejection itself, so those requests
//! never cause a directory bind or a package-manager `LOGIN_FAILED` row.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use crate::api::extractors::request_base_url_from_request;
use crate::api::middleware::auth::{
    extract_ticket_from_query, extract_visibility_token, extracted_basic_credentials,
    is_browser_request, record_basic_refusal, service_unavailable_response,
    try_resolve_auth_outcome_deferring_audit, AuthOutcome, ExtractedToken,
};
use crate::api::middleware::oci_errors::{is_oci_v2_path, oci_unauthorized_response};
use crate::services::auth_service::AuthService;
use crate::services::guest_access_policy::GuestAccessPolicy;

/// Shared state for the guest-access guard.
///
/// Holds the runtime policy handle and the `AuthService` needed to validate
/// tokens. The policy is the same `Arc` the admin settings endpoint writes
/// through (#867), so a flip is enforced on the next request without a
/// restart: the write refreshes the handle's cache with the new value.
#[derive(Clone)]
pub struct GuestAccessState {
    pub policy: Arc<GuestAccessPolicy>,
    pub auth_service: Arc<AuthService>,
}

/// Endpoints that remain reachable without authentication even when
/// `guest_access_enabled` is `false`.
///
/// The list is intentionally tight: only the endpoints required for users to
/// log in, finish first-run setup, or run liveness probes. No content-serving
/// endpoint is exempt — the OCI Distribution *content* surface included
/// (#3854). An OCI client still learns where to authenticate, because the
/// refusal it gets carries the token-endpoint challenge; see the module docs.
///
/// `/api/v1/webhooks/jwks` (#921) serves only public keys: webhook
/// receivers hold no Artifact Keeper credentials and must still be able to
/// verify `v2=` signatures. Exact match; the rest of `/api/v1/webhooks`
/// stays gated.
///
/// `/.well-known/terraform.json` is exempt because Terraform/OpenTofu fetch
/// host-level service discovery before they can attach credentials; it only
/// names the registry mount point (and 404s unless `TERRAFORM_DEFAULT_REPO` is
/// set). The registry endpoints it points at remain gated.
///
/// `/v2/token` is the one OCI entry, and it is not a carve-out for anonymity:
/// it is the endpoint by which credentials are *obtained*, the OCI analogue of
/// `/api/v1/auth/login` above, and the anonymous mint is refused inside the
/// handler instead. The guard cannot decide this route — it resolves
/// credentials from headers, and the OAuth2 refresh grant every container
/// client uses after `docker login` carries its credential in the form body,
/// so gating it breaks authenticated `docker pull`, not just anonymous ones.
/// Matched by exact equality, never as a prefix: `/v2/tokenX` and
/// `/v2/token/<anything>` stay gated and fail closed.
fn is_allowlisted(path: &str) -> bool {
    // Exact-match health and readiness paths.
    matches!(
        path,
        "/health"
            | "/healthz"
            | "/ready"
            | "/readyz"
            | "/livez"
            | "/api/v1/system/config"
            | "/api/v1/banners"
            | "/api/v1/webhooks/jwks"
            | "/v2/token"
            | "/.well-known/terraform.json"
            | "/device"
            | "/device/app.js"
            | "/device/app.css"
    ) || path.starts_with("/api/v1/auth/")
        || path == "/api/v1/auth"
        || path.starts_with("/api/v1/setup/")
        || path == "/api/v1/setup"
}

/// 401 response body returned when guest access is disabled.
/// Includes `WWW-Authenticate` headers (Basic, Bearer, Cargo) so
/// RFC 7235-compliant clients (Maven, pip, npm, etc.) can determine
/// the auth scheme and retry with credentials.
///
/// When the request is browser-originated (`for_browser`, see
/// [`is_browser_request`]), the `Basic` and `Cargo` challenges are omitted so
/// the browser does not raise its native Basic credential popup over the web
/// UI's own login screen (#2936 / #3082). The `Bearer` challenge is kept for
/// RFC 7235 compliance — it never triggers a popup — and the web UI reacts to
/// the 401 body by routing to its login / OIDC flow. Package-manager clients
/// (pip, npm, docker, cargo, maven, …) are never classified as browsers and
/// keep the full challenge set.
fn unauthorized_response(for_browser: bool) -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "GUEST_ACCESS_DISABLED",
            "message": "This instance requires authentication. Please log in.",
        })),
    )
        .into_response();

    if !for_browser {
        response.headers_mut().append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"artifact-keeper\""),
        );
    }
    response.headers_mut().append(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"artifact-keeper\", charset=\"UTF-8\""),
    );
    if !for_browser {
        response
            .headers_mut()
            .append(header::WWW_AUTHENTICATE, HeaderValue::from_static("Cargo"));
    }

    response
}

/// Map a resolved [`AuthOutcome`] to the guard's short-circuit response, or
/// `None` when the request should be allowed through to the inner layers.
///
/// This is the load-bearing distinction: an `Overloaded` shed must yield a
/// retryable **503**, NOT a 401. Collapsing it into the "unauthenticated" 401
/// would make valid credentials fail under transient auth-cap saturation. Kept
/// as a pure function so the mapping is unit-testable without a live auth backend.
///
/// `for_browser` selects the popup-free challenge variant of the 401 for
/// browser-originated requests (#2936 / #3082); it never changes the status.
///
/// `oci_base_url` is `Some(base_url)` when the request is on the OCI
/// Distribution surface, and selects the distribution-spec refusal instead of
/// the REST one (#3854). It applies to the 401 only: an `Overloaded` shed stays
/// the retryable plain-text 503 with `Retry-After` on `/v2` exactly as it is
/// everywhere else. The spec constrains the body of JSON `4XX` responses; a
/// plain-text `5XX` is already conformant, and dressing a capacity shed up as a
/// registry error would misreport it — while collapsing it into the new 401
/// would fail valid credentials under load, the regression `AuthOutcome::
/// Overloaded` exists to prevent.
fn guard_short_circuit(
    outcome: &AuthOutcome,
    for_browser: bool,
    oci_base_url: Option<&str>,
) -> Option<Response> {
    match outcome {
        // A principal resolved — let the request through; inner middlewares
        // re-resolve and populate request extensions for handlers.
        AuthOutcome::Resolved(_) => None,
        // Transient bcrypt-capacity shed: retryable 503, never a 401 — on the
        // OCI surface as on every other.
        AuthOutcome::Overloaded => Some(service_unavailable_response()),
        // The shared login limiter refused a passthrough bind (#3830).
        AuthOutcome::RateLimited(retry_after) => {
            Some(super::auth::rate_limited_response(*retry_after))
        }
        // No/invalid credential presented: guest access is disabled → 401,
        // shaped for the protocol the client is speaking.
        AuthOutcome::NoCredential | AuthOutcome::InvalidCredential => Some(match oci_base_url {
            Some(base_url) => oci_unauthorized_response(base_url),
            None => unauthorized_response(for_browser),
        }),
    }
}

/// Whether `path` is handled by a route that itself runs the LDAP Basic-auth
/// passthrough (`repo_visibility_middleware` on the format routers, or
/// `repository_download_auth_middleware` on the generic download route).
///
/// The guard uses this only to decide whether to *defer* an invalid Basic
/// credential: on these surfaces the inner middleware owns the one bind and
/// the one audit row. Every other surface answers the credential locally,
/// with no directory traffic.
///
/// The management API (`/api/v1/*`) and the OCI Distribution API (`/v2/*`)
/// are deliberately not passthrough surfaces. `/api/v1` authenticates with
/// `allow_basic_api_token = false` and never runs the passthrough; OCI
/// authenticates through its own token exchange. The generic repository
/// download route is the one `/api/v1` path that does run it.
///
/// The prefixes below are exactly the mounts merged into `format_routes` in
/// `api/routes.rs` (plus the wasm `/ext` proxy), not every non-`/api/v1` path:
/// deferring a bad Basic credential on `/auth`, `/metrics`, `/swagger` or the
/// host-level `/.well-known/terraform.json` would hand those surfaces a request
/// the guest guard is supposed to refuse.
fn defers_to_package_route(path: &str) -> bool {
    if path.starts_with("/api/v1") {
        return is_repository_download_path(path);
    }
    if is_oci_v2_path(path) {
        return false;
    }
    const PACKAGE_PREFIXES: &[&str] = &[
        "/general",
        "/npm",
        "/maven",
        "/pypi",
        "/debian",
        "/nuget",
        "/rpm",
        "/cargo",
        "/api/cargo",
        "/gems",
        "/lfs",
        "/pub",
        "/go",
        "/helm",
        "/api/helm",
        "/composer",
        "/conan",
        "/alpine",
        "/pacman",
        "/conda",
        "/conda/t",
        "/t",
        "/swift",
        "/terraform",
        "/cocoapods",
        "/hex",
        "/huggingface",
        "/mcp",
        "/jetbrains",
        "/agentplugins",
        "/chef",
        "/puppet",
        "/ansible",
        "/cran",
        "/bazel",
        "/ivy",
        "/vscode",
        "/proto",
        "/incus",
        "/lxc",
        "/ext",
    ];
    PACKAGE_PREFIXES.iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| path.len() == prefix.len() || rest.starts_with('/'))
    })
}

/// `GET /api/v1/repositories/{key}/download/{path}` — the one management-API
/// prefix layered with [`repository_download_auth_middleware`] instead of the
/// ordinary `optional_auth_middleware`.
fn is_repository_download_path(path: &str) -> bool {
    path.strip_prefix("/api/v1/repositories/")
        .and_then(|rest| rest.split_once("/download/"))
        .is_some_and(|(key, _)| !key.is_empty() && !key.contains('/'))
}

/// A read on the OCI Distribution surface: `GET` or `HEAD` under `/v2`.
fn is_oci_read(method: &axum::http::Method, path: &str) -> bool {
    (method == axum::http::Method::GET || method == axum::http::Method::HEAD)
        && is_oci_v2_path(path)
}

/// Middleware that blocks unauthenticated requests when guest access is
/// disabled server-wide. See module docs for behaviour and allowlist.
pub async fn guest_access_guard(
    State(state): State<GuestAccessState>,
    request: Request,
    next: Next,
) -> Response {
    // Allowlisted paths pass whatever the policy says, so they are decided
    // before it is read. A policy refresh reads system_settings through the
    // request pool; with the database hung it waited out the pool's acquire
    // timeout, so every few seconds a /readyz or /health took 5 s longer than
    // its own bounded checks (#5651).
    let path = request.uri().path();
    if is_allowlisted(path) {
        return next.run(request).await;
    }

    if state.policy.is_enabled().await {
        return next.run(request).await;
    }

    // On the OCI Distribution surface the refusal must be the distribution
    // spec's error envelope carrying a challenge that names the token endpoint
    // as the realm, or a container client cannot render it and has nowhere to
    // authenticate (#3854). Resolve the realm's base URL through the same
    // function the OCI handlers use (`AK_EXTERNAL_URL`, then `X-Forwarded-*`,
    // then the URI authority, then `Host`) rather than a second copy that would
    // drift: a drifted realm points clients at the wrong host and fails in a
    // way nobody notices until a reverse proxy changes. Computed before the
    // request is moved into `next.run`.
    let oci_base_url = is_oci_v2_path(path)
        .then(|| request_base_url_from_request(request.headers(), Some(request.uri())));

    // Resolve auth via `extract_visibility_token` (NOT the header-only
    // `extract_token`) so the guard recognises the SAME credential channels the
    // repo-visibility middleware and format handlers accept — including the
    // conda URL-embedded token (`/conda/t/<TOKEN>/...`) and the NuGet push
    // `X-NuGet-ApiKey` header. Using the narrower `extract_token` here treated a
    // legitimately-authenticated conda/nuget client as a guest and 401'd it when
    // guest access was disabled, rendering issues #2631 / #2644 inert. We then
    // match the full outcome so a transient `AuthOutcome::Overloaded` shed
    // becomes a retryable 503 rather than a spurious 401 — see module docs.
    // Inner middlewares re-resolve and populate request extensions for handlers
    // on requests that pass the guard.
    let extracted = extract_visibility_token(&request);
    // The built-in image scan pulls with a per-scan token, which the general
    // validator refuses (GHSA-6cjp-mm5w-47wx) and only the OCI read routes
    // accept, holding it to its repository pin. So on an OCI read, a Bearer
    // is checked the way those routes check it. This passes nothing the
    // guard would not pass with guest access on: the route's own
    // authentication still decides. Writes and every other surface keep the
    // general validator below, which refuses a scan token.
    if is_oci_read(request.method(), path) {
        if let ExtractedToken::Bearer(token) = extracted {
            match state
                .auth_service
                .validate_registry_access_token_live(token)
                .await
            {
                Ok(_) => return next.run(request).await,
                Err(e) if e.is_db_unavailable() => return service_unavailable_response(),
                // Not a valid access token: resolved below like any other
                // credential (an API token or a base64 pair in the Bearer).
                Err(_) => {}
            }
        }
    }
    // Local decision only (#4933). This global layer runs BEFORE the inner
    // middlewares and must not bind against the directory: a Basic request to
    // the management API or `/v2` would otherwise cause directory traffic and
    // a package-manager audit row for a credential the inner layer never tries.
    // Pass `allow_basic_api_token=true`: a package client pulling a format
    // endpoint with `-u any:<api_token>` must clear this gate exactly as it did
    // before the #2806 boundary fix. It does NOT grant /api/v1 access: the inner
    // `optional_auth_middleware` / `admin_middleware` re-resolve with
    // `allow_basic_api_token=false` and still refuse an API token as the Basic
    // password on the management API.
    // The `LOGIN_FAILED` row of a refused Basic password (#5653) is written
    // below by whichever layer answers: here, unless the request is deferred
    // to the package route, whose middleware re-resolves and records it.
    let mut refused = None;
    let outcome = try_resolve_auth_outcome_deferring_audit(
        &state.auth_service,
        extracted,
        true,
        &mut refused,
    )
    .await;
    // Browser-originated requests get the popup-free 401 variant so the web
    // UI can show its login / OIDC screen instead of the native Basic dialog
    // (#2936 / #3082). Classified from request headers only (Fetch Metadata /
    // `Accept: text/html`), so package clients are unaffected.
    let for_browser = is_browser_request(request.headers());
    // A directory credential is invisible to the local decision above. On a
    // package surface, hand it to the route's own auth middleware, which owns
    // the passthrough: exactly one directory bind and one LOGIN_FAILED row per
    // rejected request (#4933). Management and OCI requests are still answered
    // here, so they never bind.
    //
    // Not when the request also carries a `?ticket=`: the route would accept
    // the ticket in place of the rejected credential, and with guest access
    // off a ticket alone does not open this guard. Such a request is answered
    // here, exactly as it would be without the Basic header.
    if matches!(outcome, AuthOutcome::InvalidCredential)
        && defers_to_package_route(path)
        && extracted_basic_credentials(extracted).is_some()
        && extract_ticket_from_query(request.uri().query()).is_none()
    {
        return next.run(request).await;
    }
    // GHSA-fgc8-hm6g-q68p: a correct password refused only because the
    // account must change it is still a known principal to the management API,
    // which answers it with 428 and lets it reach its recovery routes
    // (`POST /api/v1/users/me/password`). This guard resolves with the format
    // routes' policy, which refuses that password; on a non-package path,
    // defer to the inner layer instead of answering 401 GUEST_ACCESS_DISABLED.
    // The inner middleware re-resolves the credential and audits it.
    if matches!(outcome, AuthOutcome::InvalidCredential)
        && oci_base_url.is_none()
        && !defers_to_package_route(path)
        && refused
            .as_ref()
            .is_some_and(|r| r.is_password_change_required())
    {
        return next.run(request).await;
    }
    record_basic_refusal(&state.auth_service, refused, None).await;
    match guard_short_circuit(&outcome, for_browser, oci_base_url.as_deref()) {
        Some(response) => response,
        None => next.run(request).await,
    }
}

/// The startup notice for a server that accepts anonymous requests.
///
/// `AK_GUEST_ACCESS_ENABLED` defaults to `true` for backward compatibility
/// (#850, #866): every repository is still private unless someone marks it
/// public, so a fresh install exposes nothing. What an operator who never set
/// the variable lacks is a *signal* that the instance is serving anonymous
/// pulls at all, and how much of it is exposed. This returns that signal --
/// `Some(message)` only when anonymous access is on and at least one
/// repository is public -- so `main` can emit it the way it emits
/// `setup_required` (#3489).
pub fn startup_notice(guest_access_enabled: bool, public_repositories: i64) -> Option<String> {
    if !guest_access_enabled || public_repositories <= 0 {
        return None;
    }
    let plural = if public_repositories == 1 {
        "repository is"
    } else {
        "repositories are"
    };
    Some(format!(
        "Guest access is on and {public_repositories} {plural} public: anonymous clients can \
         list and download from them. To refuse anonymous access server-wide, turn guest access \
         off with PATCH /api/v1/admin/settings/system {{\"guest_access_enabled\": false}} \
         (or pin it with AK_GUEST_ACCESS_ENABLED=false), or mark the repositories private \
         individually."
    ))
}

/// Number of repositories anonymous clients could read right now.
pub async fn public_repository_count(pool: &sqlx::PgPool) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM repositories WHERE is_public = true")
        .fetch_one(pool)
        .await
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // -- is_oci_read (GHSA-6cjp-mm5w-47wx) --

    #[test]
    fn oci_read_is_get_or_head_under_v2_only() {
        use axum::http::Method;
        for p in [
            "/v2",
            "/v2/",
            "/v2/repo/app/manifests/v1",
            "/v2/repo/app/blobs/sha256:ab",
        ] {
            assert!(is_oci_read(&Method::GET, p), "{p}");
            assert!(is_oci_read(&Method::HEAD, p), "{p}");
        }
        for m in [Method::PUT, Method::POST, Method::PATCH, Method::DELETE] {
            assert!(!is_oci_read(&m, "/v2/repo/app/manifests/v1"), "{m}");
        }
        for p in [
            "/api/v1/repositories",
            "/v2x",
            "/npm/repo/pkg",
            "/api/v1/auth/me",
        ] {
            assert!(!is_oci_read(&Method::GET, p), "{p}");
        }
    }

    // -- is_allowlisted --

    #[test]
    fn allowlist_health_and_readiness() {
        for p in ["/health", "/healthz", "/ready", "/readyz", "/livez"] {
            assert!(is_allowlisted(p), "{} should be allowlisted", p);
        }
    }

    #[test]
    fn allowlist_terraform_host_discovery_exact_only() {
        // Registry clients fetch host-level discovery before they can send
        // credentials; the document only names the registry mount point.
        assert!(is_allowlisted("/.well-known/terraform.json"));
        assert!(!is_allowlisted("/.well-known/terraform.json/"));
        assert!(!is_allowlisted("/.well-known/terraform.jsonx"));
        assert!(!is_allowlisted("/.well-known/other.json"));
        assert!(!is_allowlisted(
            "/terraform/repo/.well-known/terraform.json"
        ));
    }

    #[test]
    fn allowlist_auth_namespace() {
        assert!(is_allowlisted("/api/v1/auth"));
        assert!(is_allowlisted("/api/v1/auth/login"));
        assert!(is_allowlisted("/api/v1/auth/refresh"));
        assert!(is_allowlisted("/api/v1/auth/sso/callback"));
        assert!(is_allowlisted("/api/v1/auth/totp/verify"));
    }

    #[test]
    fn allowlist_setup_namespace() {
        assert!(is_allowlisted("/api/v1/setup"));
        assert!(is_allowlisted("/api/v1/setup/status"));
    }

    #[test]
    fn allowlist_public_banners_exactly() {
        // #2155: the login page shows maintenance banners before anyone has
        // authenticated. Only the public list is exempt -- the admin CRUD
        // surface and anything that merely starts with the bytes stay gated.
        assert!(is_allowlisted("/api/v1/banners"));
        for p in [
            "/api/v1/banners/",
            "/api/v1/banners/x",
            "/api/v1/bannersX",
            "/api/v1/admin/banners",
        ] {
            assert!(!is_allowlisted(p), "{p} must not be allowlisted");
        }
    }

    #[test]
    fn allowlist_system_config_only() {
        assert!(is_allowlisted("/api/v1/system/config"));
        // A different system endpoint must not be allowlisted by accident.
        assert!(!is_allowlisted("/api/v1/system/config-extra"));
        assert!(!is_allowlisted("/api/v1/system/internal"));
    }

    #[test]
    fn allowlist_exempts_no_oci_content_path() {
        // #3854: the OCI surface used to be allowlisted wholesale, so the
        // guest-access policy was never asked on it and an anonymous
        // `docker pull` of a `public` repository succeeded on an instance with
        // the flag off. No CONTENT path under /v2 is exempt now — the version
        // check and every manifest, blob, tag and referrer path included.
        // Clients still learn where to authenticate: the refusal carries the
        // token-endpoint challenge (see `oci_unauthorized_response`).
        for p in [
            "/v2",
            "/v2/",
            "/v2/library/nginx/manifests/latest",
            "/v2/library/nginx/blobs/sha256:abc",
            "/v2/library/nginx/tags/list",
            "/v2/library/nginx/referrers/sha256:abc",
        ] {
            assert!(!is_allowlisted(p), "{p} must not be allowlisted");
        }
    }

    #[test]
    fn allowlist_carries_the_device_page_exactly() {
        // The RFC 8628 verification page must load with guest access off
        // (the user signs in on it); its assets are exact entries, not a
        // `/device` prefix that would open anything mounted beneath it.
        for p in ["/device", "/device/app.js", "/device/app.css"] {
            assert!(is_allowlisted(p), "{p} should be allowlisted");
        }
        for p in [
            "/device/",
            "/device/other",
            "/devices",
            "/device/app.js/x",
            "/deviceX",
        ] {
            assert!(!is_allowlisted(p), "{p} must stay gated");
        }
    }

    #[test]
    fn allowlist_carries_the_token_endpoint_as_its_only_oci_entry() {
        // The token endpoint is where credentials are obtained, so the guard
        // lets it through and `token()` refuses the anonymous mint instead —
        // the guard cannot see the OAuth2 refresh grant's form-body credential.
        assert!(is_allowlisted("/v2/token"));
    }

    #[test]
    fn allowlist_token_entry_is_exact_not_a_prefix() {
        // A prefix match here would re-open the whole subtree to anything that
        // starts with the right bytes. Exact equality only, failing closed.
        for p in [
            "/v2/tokenX",
            "/v2/token/",
            "/v2/token/anything",
            "/v2/token/../library/nginx/manifests/latest",
            "/v2/tokens",
            "/proxy/v2/token",
        ] {
            assert!(
                !is_allowlisted(p),
                "{p} must not ride the /v2/token entry into the allowlist"
            );
        }
    }

    // -- #4933: the guard defers directory credentials to package routes --

    #[test]
    fn package_surfaces_defer_while_management_and_oci_do_not() {
        // Format routes own the LDAP Basic-auth passthrough.
        for path in [
            "/npm/private/pkg",
            "/maven/private/com/acme/app/1.0/app.jar",
            "/pypi/private/simple/pkg/",
            "/composer/private/packages.json",
            "/api/cargo/private/config.json",
            "/api/helm/private/charts",
            "/ext/plugin/resource",
        ] {
            assert!(defers_to_package_route(path), "{path} must defer");
        }

        // The generic repository download route is the one management-API
        // path layered with the passthrough middleware (#4654).
        assert!(defers_to_package_route(
            "/api/v1/repositories/private/download/com/acme/app.jar"
        ));

        // The management API and OCI authenticate locally / through the token
        // exchange; the guard must answer them itself and never bind.
        for path in [
            "/api/v1/repositories",
            "/api/v1/users/me",
            "/api/v1/repositories/private",
            "/v2/",
            "/v2/library/nginx/manifests/latest",
            // Non-package surfaces are not passthrough routes. A broad
            // "anything not /api/v1 or /v2" check would defer these.
            "/auth/login",
            "/metrics",
            "/swagger",
            "/.well-known/terraform.json",
            "/terraform.json",
            "/health",
        ] {
            assert!(!defers_to_package_route(path), "{path} must not defer");
        }
        // Prefix matching is segment-anchored, not textual.
        assert!(!defers_to_package_route("/npmfoo/pkg"));
        assert!(!defers_to_package_route("/tanother/pkg"));
    }

    #[test]
    fn repository_download_path_is_anchored_to_the_route_shape() {
        assert!(is_repository_download_path(
            "/api/v1/repositories/key/download/a/b.bin"
        ));
        assert!(!is_repository_download_path("/api/v1/repositories"));
        assert!(!is_repository_download_path("/api/v1/repositories/key"));
        assert!(!is_repository_download_path(
            "/api/v1/repositories/key/download"
        ));
        assert!(!is_repository_download_path(
            "/api/v1/repositories/a/b/download/x"
        ));
    }

    #[test]
    fn allowlist_webhook_jwks_is_exact() {
        assert!(is_allowlisted("/api/v1/webhooks/jwks"));
        assert!(!is_allowlisted("/api/v1/webhooks"));
        assert!(!is_allowlisted("/api/v1/webhooks/"));
        assert!(!is_allowlisted("/api/v1/webhooks/jwks/extra"));
        assert!(!is_allowlisted(
            "/api/v1/webhooks/00000000-0000-0000-0000-000000000000"
        ));
    }

    #[test]
    fn allowlist_rejects_unrelated_paths() {
        assert!(!is_allowlisted("/api/v1/repositories"));
        assert!(!is_allowlisted("/api/v1/artifacts"));
        assert!(!is_allowlisted("/api/v1/users"));
        assert!(!is_allowlisted("/api/v1/admin/metrics"));
        assert!(!is_allowlisted("/npm/some-pkg"));
        assert!(!is_allowlisted("/maven/group/artifact"));
        assert!(!is_allowlisted("/"));
    }

    #[test]
    fn allowlist_does_not_match_substring_attacks() {
        // Make sure naive `contains` style checks aren't used: paths that
        // merely include an allowlisted prefix as a substring must not pass.
        assert!(!is_allowlisted("/foo/api/v1/auth"));
        assert!(!is_allowlisted("/proxy/v2/library"));
        assert!(!is_allowlisted("/api/v1/authentication"));
    }

    // -- guard_short_circuit (Overloaded must be 503, never 401) --

    #[test]
    fn short_circuit_overloaded_is_503_not_401() {
        // Regression: a transient bcrypt-capacity shed must surface as a
        // retryable 503 through the guard. Collapsing it into the
        // GUEST_ACCESS_DISABLED 401 is what broke preemptive-auth clients
        // (twine, uv/pip token-in-url, CI X-API-Key) under concurrent load.
        let resp = guard_short_circuit(&AuthOutcome::Overloaded, false, None)
            .expect("Overloaded must short-circuit");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers().contains_key(axum::http::header::RETRY_AFTER),
            "503 shed should carry a Retry-After hint"
        );
    }

    #[test]
    fn short_circuit_no_credential_is_401() {
        let resp = guard_short_circuit(&AuthOutcome::NoCredential, false, None)
            .expect("NoCredential must short-circuit");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn short_circuit_invalid_credential_is_401() {
        let resp = guard_short_circuit(&AuthOutcome::InvalidCredential, false, None)
            .expect("InvalidCredential must short-circuit");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // -- unauthorized_response --

    #[test]
    fn unauthorized_response_status_and_body() {
        let resp = unauthorized_response(false);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap_or("").to_string())
            .unwrap_or_default();
        assert!(ct.starts_with("application/json"));
    }

    #[test]
    fn unauthorized_response_includes_www_authenticate_basic() {
        let resp = unauthorized_response(false);
        let challenges: Vec<&str> = resp
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            challenges.contains(&"Basic realm=\"artifact-keeper\""),
            "expected Basic challenge, got: {:?}",
            challenges
        );
    }

    #[test]
    fn unauthorized_response_includes_www_authenticate_bearer() {
        let resp = unauthorized_response(false);
        let challenges: Vec<&str> = resp
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            challenges.contains(&"Bearer realm=\"artifact-keeper\", charset=\"UTF-8\""),
            "expected Bearer challenge, got: {:?}",
            challenges
        );
    }

    #[test]
    fn unauthorized_response_includes_www_authenticate_cargo() {
        let resp = unauthorized_response(false);
        let challenges: Vec<&str> = resp
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            challenges.contains(&"Cargo"),
            "expected Cargo challenge, got: {:?}",
            challenges
        );
    }

    // -- browser variant of the 401 (#2936 / #3082) --

    #[test]
    fn unauthorized_response_browser_omits_basic_and_cargo_keeps_bearer() {
        // A browser must not receive the Basic challenge (it raises the
        // native credential popup over the web UI's login screen), nor the
        // cargo-only challenge; Bearer stays for RFC 7235 compliance.
        let resp = unauthorized_response(true);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenges: Vec<&str> = resp
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            !challenges.iter().any(|v| v.starts_with("Basic")),
            "browser 401 must not carry a Basic challenge, got: {:?}",
            challenges
        );
        assert!(
            !challenges.contains(&"Cargo"),
            "browser 401 must not carry a Cargo challenge, got: {:?}",
            challenges
        );
        assert!(
            challenges.contains(&"Bearer realm=\"artifact-keeper\", charset=\"UTF-8\""),
            "browser 401 must keep the Bearer challenge, got: {:?}",
            challenges
        );
    }

    #[test]
    fn unauthorized_response_browser_keeps_json_body_marker() {
        // The web UI keys off the GUEST_ACCESS_DISABLED error to route to its
        // login/OIDC flow; the browser variant must keep the same JSON shape.
        let resp = unauthorized_response(true);
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap_or("").to_string())
            .unwrap_or_default();
        assert!(ct.starts_with("application/json"));
    }

    #[test]
    fn short_circuit_browser_flag_selects_popup_free_401() {
        let resp = guard_short_circuit(&AuthOutcome::NoCredential, true, None)
            .expect("NoCredential must short-circuit");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !resp
                .headers()
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.starts_with("Basic")),
            "browser short-circuit must not carry a Basic challenge"
        );
    }

    // -- end-to-end behaviour via Axum router (ServiceExt::oneshot) --

    use crate::api::middleware::auth::AuthExtension;
    use crate::config::Config;
    use crate::services::auth_service::AuthService;
    use axum::body::Body;
    use axum::http::header::AUTHORIZATION;
    use axum::http::Request;
    use axum::middleware::from_fn_with_state;
    use axum::routing::get;
    use axum::Router;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    /// Construct a test pool that points at a non-existent database. The
    /// guard tests below never reach the DB because token validation only
    /// hits Postgres for API tokens, and we exercise the JWT path. Connecting
    /// lazily means construction does not fail when there is no DB available.
    fn lazy_pool() -> sqlx::PgPool {
        PgPoolOptions::new()
            .max_connections(1)
            // This pool can only ever fail (the DB does not exist); a short
            // acquire deadline makes that failure prompt. sqlx's default 30s
            // otherwise stalls every guard test that touches the API-token
            // path for the full timeout under parallel coverage runs.
            .acquire_timeout(std::time::Duration::from_secs(1))
            .connect_lazy("postgresql://localhost/__guest_access_unit_test__")
            .expect("lazy connect should succeed without contacting the DB")
    }

    fn make_state(guest_access_enabled: bool) -> GuestAccessState {
        let mut config = Config::test_config();
        config.guest_access_enabled = guest_access_enabled;
        let auth_service = Arc::new(AuthService::new(lazy_pool(), Arc::new(config)));
        GuestAccessState {
            policy: Arc::new(GuestAccessPolicy::fixed(guest_access_enabled)),
            auth_service,
        }
    }

    fn make_app(state: GuestAccessState) -> Router {
        Router::new()
            .route("/", get(|| async { "root" }))
            .route("/api/v1/repositories", get(|| async { "repos" }))
            .route("/api/v1/auth/login", get(|| async { "login" }))
            .route("/api/v1/setup/status", get(|| async { "setup" }))
            .route("/api/v1/system/config", get(|| async { "config" }))
            .route("/health", get(|| async { "ok" }))
            .route("/v2/", get(|| async { "oci" }))
            .route("/v2/library/nginx/manifests/latest", get(|| async { "m" }))
            .layer(from_fn_with_state(state, guest_access_guard))
    }

    #[tokio::test]
    async fn guard_is_noop_when_guest_access_enabled() {
        let app = make_app(make_state(true));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/repositories")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn guard_blocks_unauth_when_disabled() {
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/repositories")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn guard_blocks_browser_without_basic_challenge_when_disabled() {
        // Browser fetch()/navigation (identified by Fetch Metadata) must get
        // a 401 WITHOUT a Basic challenge so no native popup appears and the
        // web UI can route to its login/OIDC screen (#2936 / #3082).
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/repositories")
                    .header("sec-fetch-mode", "cors")
                    .header("sec-fetch-site", "same-origin")
                    .header("accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !resp
                .headers()
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.starts_with("Basic")),
            "browser request must not receive a Basic challenge"
        );
    }

    #[tokio::test]
    async fn guard_blocks_package_client_with_basic_challenge_when_disabled() {
        // Package-manager clients (no Fetch Metadata, no text/html Accept)
        // must keep the native Basic/Bearer/Cargo challenges so they can
        // retry with credentials.
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/repositories")
                    .header("accept", "*/*")
                    .header("user-agent", "pip/24.0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenges: Vec<String> = resp
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(String::from)
            .collect();
        assert!(
            challenges.iter().any(|v| v.starts_with("Basic")),
            "package client must keep the Basic challenge, got: {:?}",
            challenges
        );
        assert!(
            challenges.iter().any(|v| v == "Cargo"),
            "package client must keep the Cargo challenge, got: {:?}",
            challenges
        );
    }

    #[tokio::test]
    async fn guard_allows_login_path_when_disabled() {
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn guard_allows_setup_path_when_disabled() {
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/setup/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn guard_allows_system_config_when_disabled() {
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/system/config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn guard_allows_health_when_disabled() {
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Collect the `WWW-Authenticate` challenges on a response.
    fn challenges_of(resp: &Response) -> Vec<String> {
        resp.headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(String::from)
            .collect()
    }

    /// Run an anonymous request through the guard (guest access disabled) and
    /// return the response, so each OCI refusal test stays a one-liner.
    async fn anonymous_response(uri: &str, host: Option<(&str, &str)>) -> Response {
        let mut builder = Request::builder().uri(uri);
        if let Some((name, value)) = host {
            builder = builder.header(name, value);
        }
        make_app(make_state(false))
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    /// Assert `resp` is the distribution-spec 401 naming `realm` as the token
    /// endpoint, with no browser-prompting challenge alongside it.
    #[allow(clippy::disallowed_methods)] // streaming-invariant: test-only read of a tiny middleware error body
    async fn assert_oci_refusal(resp: Response, realm: &str) {
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            challenges_of(&resp),
            vec![format!(
                "Bearer realm=\"{realm}\",service=\"artifact-keeper\""
            )],
            "the OCI refusal carries exactly the token-endpoint bearer challenge"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            json["errors"][0]["code"], "UNAUTHORIZED",
            "body must be the distribution-spec envelope, not the REST one"
        );
    }

    // -- #3854: the OCI surface is gated, and its refusal is spec-shaped --

    #[tokio::test]
    async fn guard_refuses_anonymous_oci_manifest_when_disabled() {
        // Replaces `guard_allows_oci_v2_subpath_when_disabled`, which pinned
        // the defect: a manifest read used to sail through the allowlist and
        // be decided by the repository's own visibility instead of the policy.
        let resp = anonymous_response(
            "/v2/library/nginx/manifests/latest",
            Some(("host", "registry.example.com")),
        )
        .await;
        assert_oci_refusal(resp, "http://registry.example.com/v2/token").await;
    }

    #[tokio::test]
    async fn guard_refuses_anonymous_oci_version_check_when_disabled() {
        // Spec — "OCI version check is not exempt". `/v2/` is a content-surface
        // path and the guard decides it.
        let resp = anonymous_response("/v2/", Some(("host", "registry.example.com"))).await;
        assert_oci_refusal(resp, "http://registry.example.com/v2/token").await;
    }

    #[tokio::test]
    async fn guard_does_not_decide_the_token_endpoint() {
        // Task 3.5: `/v2/token` passes the guard whether or not a credential is
        // present, because the guard cannot see every credential shape that
        // reaches it — the OAuth2 refresh grant carries one in the form body.
        // "Token request without credentials is refused" is satisfied inside
        // `token()`, which refuses the anonymous mint while the flag is off.
        // Here the fallback stands in for that handler, so `OK` means only
        // "the policy did not short-circuit this route".
        let request = Request::builder()
            .uri("/v2/token")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            guard_status(make_state(false), request).await,
            StatusCode::OK,
            "the guard must pass /v2/token through, anonymous or not"
        );
    }

    #[tokio::test]
    async fn guard_refuses_fabricated_anonymous_bearer_when_disabled() {
        // The anonymous sentinel is the literal string `anonymous`, compared by
        // string equality, so a client can present it without ever calling the
        // token endpoint. It resolves to no principal, so the guard refuses it
        // exactly as it refuses no credential at all (spec — "Fabricated
        // anonymous credential is refused").
        //
        // Needs the Tier 1 database, on the same terms as the sibling case in
        // `security_regression_tests::guest_access_oci_3854`: a bearer that is
        // neither a JWT nor a known API token is only classified as
        // `InvalidCredential` (401) once the API-token lookup has actually
        // reached Postgres and come back empty. Against an unreachable pool the
        // lookup errors and the guard correctly sheds a retryable 503 instead,
        // which is a different contract — so this skips rather than assert on
        // a database-outage code path.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let app = make_app(disabled_state(pool));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v2/library/nginx/manifests/latest")
                    .header("host", "registry.example.com")
                    .header(AUTHORIZATION, "Bearer anonymous")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn oci_refusal_realm_honours_forwarded_headers() {
        // Task 2.2 / Decision 3: the realm is derived through
        // `request_base_url_from_request`, the same resolution order the OCI
        // handlers use — `X-Forwarded-Host`/`-Proto` ahead of a bare `Host` —
        // so a reverse-proxied instance points clients at the external host
        // rather than at its internal one.
        let app = make_app(make_state(false));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v2/library/nginx/manifests/latest")
                    .header("host", "internal.svc.cluster.local:8080")
                    .header("x-forwarded-host", "registry.example.com")
                    .header("x-forwarded-proto", "https")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_oci_refusal(resp, "https://registry.example.com/v2/token").await;
    }

    #[tokio::test]
    async fn oci_refusal_realm_falls_back_to_host_header() {
        // The bare-`Host` half of task 2.2.
        let resp = anonymous_response("/v2/", Some(("host", "registry.example.com:8080"))).await;
        assert_oci_refusal(resp, "http://registry.example.com:8080/v2/token").await;
    }

    #[test]
    fn short_circuit_overloaded_on_oci_path_is_still_503() {
        // Decision 6 / task 2.3: the capacity shed keeps its retryable
        // plain-text 503 and `Retry-After` on `/v2`; it is NOT rewritten into
        // the new 401, which would fail valid credentials under load.
        let resp = guard_short_circuit(
            &AuthOutcome::Overloaded,
            false,
            Some("https://registry.example.com"),
        )
        .expect("Overloaded must short-circuit");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers().contains_key(axum::http::header::RETRY_AFTER),
            "503 shed on an OCI path should keep its Retry-After hint"
        );
        assert!(
            challenges_of(&resp).is_empty(),
            "a capacity shed is not an authentication challenge"
        );
    }

    #[test]
    fn short_circuit_off_the_oci_surface_keeps_the_rest_body() {
        // The REST refusal is unchanged for every other surface.
        let resp = guard_short_circuit(&AuthOutcome::NoCredential, false, None)
            .expect("NoCredential must short-circuit");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(
            challenges_of(&resp).iter().any(|v| v.starts_with("Basic")),
            "non-OCI package clients keep the Basic challenge"
        );
    }

    #[tokio::test]
    async fn guard_allows_request_with_valid_jwt_when_disabled() {
        // Build a config / auth service pair that we can use to mint a real
        // JWT; the guard then accepts the request because the token resolves.
        //
        // After PR #1190 (the replica-safe rewiring for #1173), JWT validation
        // on the request path goes through `validate_access_token_async`,
        // which consults the DB credential-change watermark. That means this
        // test needs a real DB connection (the previous lazy pool would error
        // on the first DB query and the token would fall through to the
        // API-token path and 401). When `DATABASE_URL` is unset we skip the
        // assertion so local `cargo test --lib` keeps passing without docker;
        // CI runs the test against the real postgres service.
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let mut config = Config::test_config();
        config.guest_access_enabled = false;
        let cfg = Arc::new(config);
        let auth_service = Arc::new(AuthService::new(pool.clone(), cfg.clone()));

        // Insert a real user so the DB watermark check has a row to consult;
        // `insert_backdated_user` backdates the credential-bearing columns so the
        // freshly-minted token's `iat` clears the credential-change watermark.
        let username = format!("guest_jwt_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let user_id = insert_backdated_user(&pool, &username).await;

        let now = chrono::Utc::now();
        let user = crate::models::user::User {
            id: user_id,
            username,
            email: "alice@example.com".to_string(),
            password_hash: None,
            auth_provider: crate::models::user::AuthProvider::Local,
            external_id: None,
            display_name: None,
            is_active: true,
            is_admin: false,
            is_service_account: false,
            must_change_password: false,
            totp_secret: None,
            totp_enabled: false,
            totp_backup_codes: None,
            totp_verified_at: None,
            failed_login_attempts: 0,
            locked_until: None,
            last_failed_login_at: None,
            password_changed_at: now,
            last_login_at: None,
            created_at: now,
            updated_at: now,
        };
        let pair = auth_service
            .generate_tokens(&user)
            .expect("should mint a JWT pair");

        // Suppress unused-variable warning on AuthExtension import in
        // case this test module is compiled without the type being touched
        // elsewhere.
        let _phantom: Option<AuthExtension> = None;

        let state = GuestAccessState {
            policy: Arc::new(GuestAccessPolicy::fixed(false)),
            auth_service,
        };
        let app = make_app(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/repositories")
                    .header(AUTHORIZATION, format!("Bearer {}", pair.access_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn guard_rejects_request_with_invalid_bearer_when_disabled() {
        // An unknown bearer falls through JWT validation to the API-token
        // lookup, which hits Postgres. With the guard now surfacing
        // `AuthOutcome::Overloaded` as 503, an *unreachable* pool is
        // (correctly) classified as a transient pool-timeout shed rather
        // than an invalid credential — so this test needs a real DB to
        // deterministically observe the 401. Skip when `DATABASE_URL` is
        // unset, mirroring `guard_allows_request_with_valid_jwt_when_disabled`;
        // CI runs it against the real postgres service. The DB-free mapping
        // (`InvalidCredential` -> 401, `Overloaded` -> 503) is pinned by the
        // `guard_short_circuit` unit tests above.
        //
        // Reuse the shared `test_db_helpers::try_pool()` scaffold (same skip
        // semantics) instead of open-coding the DATABASE_URL/connect dance —
        // that copy keeps the guard/DB setup a single source of truth and
        // avoids a jscpd clone of the sibling test's connect block.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let mut config = Config::test_config();
        config.guest_access_enabled = false;
        let auth_service = Arc::new(AuthService::new(pool, Arc::new(config)));
        let state = GuestAccessState {
            policy: Arc::new(GuestAccessPolicy::fixed(false)),
            auth_service,
        };

        let app = make_app(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/repositories")
                    .header(AUTHORIZATION, "Bearer not-a-real-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // -- issue #2655: guard must honour format-specific credential channels --
    //
    // When `GUEST_ACCESS_ENABLED=false` the guard previously resolved auth via
    // the header-only `extract_token`, so credentials carried on format-specific
    // channels were invisible to it: the conda URL-embedded token
    // (`/conda/t/<TOKEN>/...`, added by #2631) and the NuGet `X-NuGet-ApiKey`
    // push header (added by #2644). A legitimately-authenticated conda/nuget
    // client was therefore treated as a guest and 401'd, rendering those two
    // shipped fixes inert. The guard now resolves via `extract_visibility_token`
    // — the same channel-aware extractor the repo-visibility middleware and the
    // handlers use — so it honours every credential channel the handlers accept.
    //
    // Both channels resolve as `ExtractedToken::ApiKey`, so a single real API
    // token exercises both. Tests (a)/(b) FAIL on the pre-fix code (channel
    // credential unseen -> 401) and PASS after; (c)/(d) confirm the guard is not
    // weakened for genuinely anonymous or invalid-credential requests.

    use axum::http::Method;

    // --- shared arrange/act helpers (keep each test a one-liner so jscpd sees
    //     no duplicated ~10-line setup/act blocks) ---

    /// Build a guard state with guest access disabled, backed by `pool`.
    fn disabled_state(pool: sqlx::PgPool) -> GuestAccessState {
        let mut config = Config::test_config();
        config.guest_access_enabled = false;
        GuestAccessState {
            policy: Arc::new(GuestAccessPolicy::fixed(false)),
            auth_service: Arc::new(AuthService::new(pool, Arc::new(config))),
        }
    }

    /// Insert a test user with every credential-bearing timestamp backdated 60s
    /// so a token minted immediately afterwards is strictly newer than the
    /// credential-change watermark and the async validator accepts it. Must
    /// include `privileges_changed_at` (migration 131, DEFAULT NOW()): it is
    /// folded into the watermark `GREATEST(...)`, so omitting it pins the
    /// watermark to insert time and a token minted microseconds later
    /// intermittently 401s under parallel test load. Runtime `sqlx::query` (not
    /// `query!`) keeps `SQLX_OFFLINE` builds working without regenerated `.sqlx`
    /// metadata for a test-only insert. Returns the new user id.
    async fn insert_backdated_user(pool: &sqlx::PgPool, username: &str) -> uuid::Uuid {
        insert_backdated_user_with_hash(pool, username, "unused").await
    }

    /// As [`insert_backdated_user`], but stores `password_hash` so the user can
    /// be authenticated with real Basic credentials (`docker login`).
    async fn insert_backdated_user_with_hash(
        pool: &sqlx::PgPool,
        username: &str,
        password_hash: &str,
    ) -> uuid::Uuid {
        let user_id = uuid::Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
                                is_active, is_admin, password_changed_at, \
                                privileges_changed_at, failed_login_attempts, \
                                created_at, updated_at) \
             VALUES ($1, $2, $3, $4, 'local', true, false, \
                     NOW() - INTERVAL '60 seconds', \
                     NOW() - INTERVAL '60 seconds', 0, \
                     NOW() - INTERVAL '60 seconds', \
                     NOW() - INTERVAL '60 seconds')",
        )
        .bind(user_id)
        .bind(username)
        .bind(format!("{username}@test.com"))
        .bind(password_hash)
        .execute(pool)
        .await
        .expect("insert test user");
        user_id
    }

    /// Insert a fresh user and mint a real API token it owns. Returns the guard
    /// state (guest access disabled), the raw token, and the user id for cleanup.
    async fn setup_api_token(pool: &sqlx::PgPool) -> (GuestAccessState, String, uuid::Uuid) {
        let state = disabled_state(pool.clone());
        let username = format!("guest_chan_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let user_id = insert_backdated_user(pool, &username).await;

        let (token, _token_id) = state
            .auth_service
            .generate_api_token(
                user_id,
                "chan-test-2655",
                vec!["read:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint api token");

        (state, token, user_id)
    }

    async fn cleanup_user(pool: &sqlx::PgPool, user_id: uuid::Uuid) {
        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    /// A conda token-channel read request carrying `token` in the URL path.
    fn conda_token_request(token: &str) -> Request<Body> {
        Request::builder()
            .uri(format!("/conda/t/{token}/my-repo/noarch/repodata.json"))
            .body(Body::empty())
            .unwrap()
    }

    /// A NuGet package-push request, optionally carrying `X-NuGet-ApiKey`.
    fn nuget_push_request(api_key: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method(Method::PUT)
            .uri("/nuget/my-repo/api/v2/package");
        if let Some(key) = api_key {
            builder = builder.header("X-NuGet-ApiKey", key);
        }
        builder.body(Body::empty()).unwrap()
    }

    /// Run `request` through the guard (guest access disabled) and return the
    /// resulting status. The fallback router returns 200 for anything the guard
    /// lets through, so `OK` == "guard accepted" and `401` == "guard denied".
    /// (The conda / nuget paths are not otherwise registered here; the fallback
    /// stands in for the real format handlers, which enforce their own authz.)
    async fn guard_status(state: GuestAccessState, request: Request<Body>) -> StatusCode {
        Router::new()
            .fallback(|| async { "ok" })
            .layer(from_fn_with_state(state, guest_access_guard))
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    // (a) valid conda URL-embedded token is recognised by the guard.
    #[tokio::test]
    async fn guard_allows_valid_conda_url_token_when_disabled() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, token, user_id) = setup_api_token(&pool).await;
        let status = guard_status(state, conda_token_request(&token)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a valid conda URL-token must pass the guest-access guard (#2655)"
        );
        cleanup_user(&pool, user_id).await;
    }

    // (b) valid NuGet `X-NuGet-ApiKey` push credential is recognised.
    #[tokio::test]
    async fn guard_allows_valid_nuget_api_key_when_disabled() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (state, token, user_id) = setup_api_token(&pool).await;
        let status = guard_status(state, nuget_push_request(Some(&token))).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a valid X-NuGet-ApiKey push credential must pass the guard (#2655)"
        );
        cleanup_user(&pool, user_id).await;
    }

    // (c) a genuinely anonymous request on a conda path is still denied.
    // No credential on any channel resolves before any DB call, so the DB-free
    // `make_state(false)` (lazy pool) suffices.
    #[tokio::test]
    async fn guard_denies_anonymous_conda_path_when_disabled() {
        // Not a token-channel URL (no `/t/<TOKEN>`), and no headers.
        let req = Request::builder()
            .uri("/conda/my-repo/noarch/repodata.json")
            .body(Body::empty())
            .unwrap();
        let status = guard_status(make_state(false), req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // (c') an anonymous NuGet push (no `X-NuGet-ApiKey`, no auth) is still denied.
    #[tokio::test]
    async fn guard_denies_anonymous_nuget_push_when_disabled() {
        let status = guard_status(make_state(false), nuget_push_request(None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // (d) an INVALID conda URL-token is still denied. Validating an unknown API
    // token requires a DB lookup to distinguish `InvalidCredential` (401) from a
    // pool-timeout `Overloaded` (503), so this needs a live database.
    #[tokio::test]
    async fn guard_denies_invalid_conda_url_token_when_disabled() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let status = guard_status(
            disabled_state(pool),
            conda_token_request("not-a-real-token"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // -- #3854: credentials still pass on the OCI surface with the flag off --

    /// `Authorization: Basic <base64(user:pass)>`, the header `docker login`
    /// sends once the user has logged in.
    fn basic_header(username: &str, password: &str) -> String {
        use base64::Engine;
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        format!("Basic {encoded}")
    }

    /// The OCI content paths a container client touches on a pull — the version
    /// check and a manifest. `/v2/token` is deliberately absent: the guard does
    /// not decide that route (see `guard_does_not_decide_the_token_endpoint`).
    const OCI_CONTENT_PATHS: [&str; 2] = ["/v2/", "/v2/library/nginx/manifests/latest"];

    // Registry login survives the allowlist removal (spec — "Registry login
    // succeeds while guest access is disabled" and "Pulls after a registry
    // login are permitted"). A client holding a real username and password —
    // or the access token a login yielded — resolves a principal at the guard
    // and reaches the handlers on every OCI content path.
    //
    // Verifying bcrypt needs the user row, so this needs a live database; it
    // skips without `DATABASE_URL` like the sibling JWT test. CI runs it.
    #[tokio::test]
    async fn guard_allows_basic_login_on_oci_content_paths_when_disabled() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let password = "correct horse battery staple";
        let hash = AuthService::hash_password(password)
            .await
            .expect("hash test password");
        let username = format!("guest_oci_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let user_id = insert_backdated_user_with_hash(&pool, &username, &hash).await;

        for uri in OCI_CONTENT_PATHS {
            let request = Request::builder()
                .uri(uri)
                .header(AUTHORIZATION, basic_header(&username, password))
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                guard_status(disabled_state(pool.clone()), request).await,
                StatusCode::OK,
                "{uri} must pass the guard for a client that logged in"
            );
        }

        cleanup_user(&pool, user_id).await;
    }

    // The other half of task 3.5: the same content paths are refused without a
    // credential. DB-free — no credential resolves before any DB call.
    #[tokio::test]
    async fn guard_refuses_anonymous_on_every_oci_content_path_when_disabled() {
        for uri in OCI_CONTENT_PATHS {
            let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
            assert_eq!(
                guard_status(make_state(false), request).await,
                StatusCode::UNAUTHORIZED,
                "{uri} must be refused anonymously while guest access is disabled"
            );
        }
    }

    // (d') an INVALID `X-NuGet-ApiKey` push credential is still denied.
    #[tokio::test]
    async fn guard_denies_invalid_nuget_api_key_when_disabled() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let status = guard_status(
            disabled_state(pool),
            nuget_push_request(Some("not-a-real-token")),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // -- startup notice (#3489) --------------------------------------------------

    #[test]
    fn startup_notice_is_silent_when_guest_access_is_off() {
        assert_eq!(startup_notice(false, 0), None);
        assert_eq!(startup_notice(false, 12), None);
    }

    #[test]
    fn startup_notice_is_silent_when_nothing_is_public() {
        assert_eq!(startup_notice(true, 0), None);
        assert_eq!(startup_notice(true, -1), None);
    }

    #[test]
    fn startup_notice_names_the_count_and_the_switch() {
        let one = startup_notice(true, 1).expect("one public repository warns");
        assert!(one.contains("1 repository is public"), "{one}");
        let many = startup_notice(true, 7).expect("public repositories warn");
        assert!(many.contains("7 repositories are public"), "{many}");
        for m in [&one, &many] {
            assert!(m.contains("PATCH /api/v1/admin/settings/system"), "{m}");
            assert!(m.contains("AK_GUEST_ACCESS_ENABLED=false"), "{m}");
        }
    }

    #[tokio::test]
    async fn public_repository_count_reads_the_table() {
        let Some(pool) = crate::testing::try_pool_with(2).await else {
            return;
        };
        let n = public_repository_count(&pool).await.expect("count");
        assert!(n >= 0);
    }

    /// #4933: deferring a rejected Basic credential to a package route must
    /// not let a `?ticket=` through the guard. With guest access off a ticket
    /// alone is refused here; adding an unresolvable Basic header must not
    /// change that, while the same header without a ticket is still handed to
    /// the route (which owns the directory passthrough).
    #[tokio::test]
    async fn guard_answers_rejected_basic_with_ticket_itself_4933() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let app = Router::new()
            .route("/pypi/private/simple/pkg/", get(|| async { "package" }))
            .layer(from_fn_with_state(disabled_state(pool), guest_access_guard));
        let username = format!("guard-ticket-{}", uuid::Uuid::new_v4().simple());
        let send = |uri: &'static str, with_basic: bool| {
            let app = app.clone();
            let mut req = Request::builder().uri(uri);
            if with_basic {
                req = req.header(AUTHORIZATION, basic_header(&username, "not-a-password"));
            }
            async move { app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap() }
        };

        let ticket_only = send("/pypi/private/simple/pkg/?ticket=abc123", false).await;
        let deferred = send("/pypi/private/simple/pkg/", true).await;
        let basic_and_ticket = send("/pypi/private/simple/pkg/?ticket=abc123", true).await;

        assert_eq!(ticket_only.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            deferred.status(),
            StatusCode::OK,
            "a rejected Basic credential on a package route is the route's to answer"
        );
        assert_eq!(
            basic_and_ticket.status(),
            StatusCode::UNAUTHORIZED,
            "a rejected Basic credential must not carry a ticket past the guard"
        );
    }
}
