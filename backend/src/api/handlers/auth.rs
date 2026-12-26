//! Authentication handlers.

use std::sync::Arc;

use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use axum::{
    extract::{Extension, State},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Router,
};
// Custom Json extractor: maps malformed/missing-field request bodies to
// 400 VALIDATION_ERROR (structured envelope) instead of Axum's stock 422
// + plain-text body. Drop-in for both request extraction and responses
// (#1783 LOW: POST /auth/login returned 422 for missing `username`).
use crate::api::extractors::{request_scheme_is_https, Json};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::{ticket_minter, AuthExtension};
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::audit_service::{
    api_token_mint_audit_entry, audit_fire_and_forget, AuditAction, AuditEntry, AuditService,
    ResourceType,
};
use crate::services::auth_config_service::AuthConfigService;
use crate::services::auth_service::{local_login_gate, AuthService, LocalLoginGate, TimingPad};
use crate::services::totp_policy;

/// Fire-and-forget auth audit log. Failures are silently ignored so audit
/// issues never break the auth flow.
async fn audit_auth<T: serde::Serialize>(
    state: &SharedState,
    action: AuditAction,
    user_id: Option<Uuid>,
    actor_name: Option<&str>,
    details: T,
) {
    let mut entry = AuditEntry::new(action, ResourceType::User)
        .details_typed(details)
        .with_request_client_ip();
    if let Some(id) = user_id {
        entry = entry.user(id).resource(id);
    }
    if let Some(name) = actor_name {
        entry = entry.actor_name(name);
    }
    let _ = AuditService::new(state.db.clone()).log(entry).await;
}

/// Build a login/refresh response with auth cookies set.
///
/// `client_is_https` carries the per-request HTTPS signal (see
/// [`request_scheme_is_https`]) so the cookie `Secure` flag auto-follows a
/// TLS-terminating reverse proxy. `new_sign_in` is true for a login and false
/// for a refresh, which keeps the sign-in's OIDC logout hint (#6505).
fn login_response(
    tokens: &crate::services::auth_service::TokenPair,
    must_change_password: bool,
    client_is_https: bool,
    new_sign_in: bool,
) -> Response {
    let body = LoginResponse {
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token.clone(),
        expires_in: tokens.expires_in,
        token_type: "Bearer".to_string(),
        must_change_password,
        totp_required: None,
        totp_enrollment_required: None,
        totp_token: None,
    };
    let mut response = Json(body).into_response();
    let set_cookies = if new_sign_in {
        set_signed_in_cookies
    } else {
        set_auth_cookies
    };
    set_cookies(
        response.headers_mut(),
        &tokens.access_token,
        &tokens.refresh_token,
        tokens.expires_in,
        client_is_https,
    );
    response
}

/// Create the login route (no auth required).
///
/// Split out from [`public_router`] so the login path can carry the
/// per-`(username, IP)` `login_rate_limit_middleware` while `/logout` and
/// `/refresh` — which carry no `username` field — keep the unchanged IP-keyed
/// `rate_limit_middleware`.
pub fn login_router() -> Router<SharedState> {
    Router::new().route("/login", post(login))
}

/// Create public auth routes (no auth required).
///
/// `/login` is intentionally NOT included here; it is wired separately via
/// [`login_router`] so only it gets the username-peeking login limiter.
/// `/logout` is likewise separate ([`logout_router`]) so its nest can layer
/// `optional_auth_middleware`.
pub fn public_router() -> Router<SharedState> {
    Router::new().route("/refresh", post(refresh_token))
}

/// Create the logout route (no auth required, but auth-aware).
///
/// Split out from [`public_router`] so the nest can layer
/// `optional_auth_middleware` (GHSA-965p-gcgh-67vf): logout must stay
/// reachable with an expired or absent access token, but when a Bearer token
/// IS presented the handler needs the `AuthExtension` to revoke the session's
/// refresh-token family and write the `AuditAction::Logout` entry (#1807).
/// Mounted without the middleware, that branch was dead code and refresh
/// tokens survived logout.
pub fn logout_router() -> Router<SharedState> {
    Router::new().route("/logout", post(logout))
}

/// Setup status endpoint (public, no auth required)
pub fn setup_router() -> Router<SharedState> {
    Router::new().route("/status", get(setup_status))
}

/// Response body for the setup status endpoint.
#[derive(Debug, Serialize, ToSchema)]
pub struct SetupStatusResponse {
    /// Whether the initial admin password change is still required.
    pub setup_required: bool,
    /// Optional deployment-aware instruction for retrieving the generated
    /// initial admin password, sourced from the `SETUP_PASSWORD_HINT` env var.
    /// Present only when an operator has configured it; when absent, the web UI
    /// falls back to its built-in Docker Compose instruction (#2802).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_password_hint: Option<String>,
}

/// Returns whether initial setup (password change) is required.
#[utoipa::path(
    get,
    path = "/status",
    context_path = "/api/v1/setup",
    tag = "auth",
    responses(
        (status = 200, description = "Setup status retrieved", body = SetupStatusResponse),
    )
)]
pub async fn setup_status(State(state): State<SharedState>) -> Json<serde_json::Value> {
    // Re-check the DB when the local flag still says setup is pending: the
    // password change may have completed on another replica, and this
    // endpoint is what the web UI uses to decide whether to show the
    // first-time-setup flow (#2492). `setup_still_required` latches the
    // process-local flag to false once the DB confirms completion.
    let mut body = serde_json::json!({
        "setup_required": state.setup_still_required().await
    });
    // Surface the operator-configured retrieval hint only when set, so the
    // absent case leaves the web UI on its built-in default text (#2802).
    if let Some(hint) = &state.config.setup_password_hint {
        body["setup_password_hint"] = serde_json::Value::String(hint.clone());
    }
    Json(body)
}

/// Create protected auth routes (auth required)
pub fn protected_router() -> Router<SharedState> {
    Router::new()
        .route("/me", get(get_current_user))
        .route("/ticket", post(create_download_ticket))
        .route("/tokens", post(create_api_token))
        .route("/tokens/:token_id", delete(revoke_api_token))
        .route(
            "/tokens/repo-selector/preview",
            post(preview_token_repo_selector),
        )
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    // #3673: `username` is bound into `WHERE username = $1` before anything
    // else runs, so a `\0` in it was an anonymous 500 from the driver rather
    // than the 401 the same request gets without it. Refused at the field so
    // the 400 comes out of the `Json` extractor, before the query. `password`
    // needs no hook — it is bcrypt-compared, never bound.
    #[serde(deserialize_with = "crate::api::extractors::deserialize_nul_free_string")]
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    pub access_token: String,
    pub refresh_token: String,
    /// Seconds until `access_token` expires (`JWT_ACCESS_TOKEN_EXPIRY_MINUTES`,
    /// 30 minutes by default). Login sessions are short-lived: renew with the
    /// refresh token, or have automation mint an API token
    /// (`POST /api/v1/auth/tokens`) instead of logging in (#4648).
    pub expires_in: u64,
    /// Always `Bearer`.
    pub token_type: String,
    pub must_change_password: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_required: Option<bool>,
    /// Set when the 2FA enforcement policy (#2805) requires this user to enrol
    /// in TOTP before a session can be issued. `totp_token` then carries an
    /// *enrollment ticket* rather than a verification ticket: redeem it at
    /// `POST /auth/totp/enroll/setup` followed by
    /// `POST /auth/totp/enroll/complete`, which returns the real session.
    ///
    /// A client that does not understand this field sees no `access_token` and
    /// must not treat the response as a successful login. It is never set at the
    /// same time as `totp_required`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_enrollment_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_token: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RefreshTokenRequest {
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub display_name: Option<String>,
    pub is_admin: bool,
    pub totp_enabled: bool,
}

/// DB-backed enforcement of the local-login SSO policy for an already-verified
/// user. Returns whether any SSO provider is enabled (so the caller can emit the
/// admin break-glass warning), or an `Authentication` error when the user must
/// use SSO. Split out of the `login` handler so the policy decision — the SSO
/// lookup plus [`local_login_gate`] plus the reject-side audit — is unit-testable
/// against a seeded database without standing up the full login path.
async fn enforce_local_login_sso_policy(
    state: &SharedState,
    user_id: Uuid,
    username: &str,
    user_is_admin: bool,
) -> Result<bool> {
    let sso_enabled = !AuthConfigService::list_enabled_providers(&state.db)
        .await?
        .is_empty();
    match local_login_gate(
        sso_enabled,
        user_is_admin,
        state.config.allow_local_admin_login,
        state.config.sso_disable_admin_break_glass,
    ) {
        LocalLoginGate::Allow => Ok(sso_enabled),
        LocalLoginGate::RejectSso => {
            audit_auth(
                state,
                AuditAction::LoginFailed,
                Some(user_id),
                Some(username),
                crate::services::audit_export::details::AuthDetails::failed_login(
                    Some(username),
                    Some("local_login_disabled_sso"),
                ),
            )
            .await;
            Err(AppError::Authentication(
                "Local login is disabled when SSO is configured. Use your organization's SSO provider to sign in.".to_string(),
            ))
        }
    }
}

/// Login with credentials
#[utoipa::path(
    post,
    path = "/login",
    context_path = "/api/v1/auth",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Login successful", body = LoginResponse),
        (status = 401, description = "Invalid credentials", body = super::super::openapi::ErrorResponse),
    )
)]
pub async fn login(
    State(state): State<SharedState>,
    headers: HeaderMap,
    pad_budget: Option<Extension<crate::api::middleware::rate_limit::LoginPadBudget>>,
    Json(payload): Json<LoginRequest>,
) -> Result<Response> {
    let client_is_https = request_scheme_is_https(&headers);
    // The bcrypt-bound auth-concurrency cap (#991, #1088) is enforced
    // inside `AuthService::verify_password` itself, so every entry point
    // that runs bcrypt (local login, API-token verify, basic-auth
    // fallback, SSO post-auth) shares the same shed boundary. Acquiring
    // a permit here as well would double-count slots and cause spurious
    // 503s under moderate load.
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));

    // `authenticate_for_login`, not `authenticate`: this is the one
    // unauthenticated credential surface, so it pays the bcrypt timing pad
    // that the Basic-auth package-manager paths must not, and it hands back
    // the server-side reason behind the deliberately uniform error (#3504).
    //
    // The pad runs while this source IP is within its failed-login budget,
    // which the login rate-limit middleware tracks. An absent extension means
    // the handler was mounted without that middleware (unit tests, or a
    // hand-rolled router), so it pads — the safe default.
    let pad = match pad_budget {
        Some(Extension(budget)) if !budget.within_budget => TimingPad::Off,
        _ => TimingPad::On,
    };
    let (user, tokens) = match auth_service
        .authenticate_for_login(&payload.username, &payload.password, pad)
        .await
    {
        Ok(result) => result,
        Err(failure) => {
            if let Some(reason) = failure.metric_reason() {
                crate::services::metrics_service::record_auth_failure(
                    crate::services::metrics_service::AuthFailureSurface::Api,
                    reason,
                );
            }
            // The response no longer says which arm rejected the login, so the
            // audit event carries it instead: a SIEM can still separate a
            // username sweep (`unknown_or_inactive_user`) from a locked-out
            // user (`account_locked`) without any of it reaching the client.
            audit_auth(
                &state,
                AuditAction::LoginFailed,
                None,
                None,
                crate::services::audit_export::details::AuthDetails::failed_login(
                    Some(&payload.username),
                    failure.reason,
                ),
            )
            .await;
            return Err(failure.error);
        }
    };

    // Local-login policy when SSO providers are configured (issue #213).
    // Evaluated AFTER authentication so the decision is based on the
    // *verified* `is_admin` flag: admins keep a break-glass recovery path
    // for a misconfigured SSO provider (issue #443), while non-admin local
    // login stays disabled. The DB-backed decision lives in
    // `enforce_local_login_sso_policy` so it can be unit-tested directly.
    let sso_enabled =
        enforce_local_login_sso_policy(&state, user.id, &user.username, user.is_admin).await?;
    if sso_enabled {
        tracing::warn!(
            username = %user.username,
            "Local admin break-glass login while SSO is enabled"
        );
    }

    // 2FA gate. Either the user has already enrolled (challenge them, the
    // historical behaviour) or the system-wide enforcement policy (#2805)
    // requires them to enrol before a session exists at all.
    //
    // Evaluated here, after the password is verified, so the response cannot be
    // used to probe which accounts are admins or which have 2FA. The policy read
    // is a single primary-key lookup on `system_settings`.
    let (policy, _) = totp_policy::effective_policy(&state.db, state.config.totp_policy).await;
    match totp_policy::totp_login_requirement(
        policy,
        totp_policy::TotpSubject {
            auth_provider: user.auth_provider,
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            totp_enabled: user.totp_enabled,
        },
    ) {
        // If TOTP is enabled, return a pending token instead of real tokens
        totp_policy::TotpLoginRequirement::ChallengeExisting => {
            let totp_token = auth_service.generate_totp_pending_token(&user)?;
            let body = LoginResponse {
                access_token: String::new(),
                refresh_token: String::new(),
                expires_in: tokens.expires_in,
                token_type: "Bearer".to_string(),
                must_change_password: user.must_change_password,
                totp_required: Some(true),
                totp_enrollment_required: None,
                totp_token: Some(totp_token),
            };
            return Ok(Json(body).into_response());
        }
        // Policy applies and this user has not enrolled. Hand back an
        // enrollment ticket rather than a session — and rather than a 403.
        // Refusing outright is what would let an operator lock every admin out;
        // the whole grace here is "finish enrolling inside this login".
        totp_policy::TotpLoginRequirement::EnrollmentRequired => {
            let totp_token = auth_service.generate_totp_enrollment_token(&user)?;
            audit_auth(
                &state,
                AuditAction::TotpEnrollmentRequired,
                Some(user.id),
                Some(&user.username),
                serde_json::json!({
                    "username": user.username,
                    "policy": policy.as_str(),
                }),
            )
            .await;
            let body = LoginResponse {
                access_token: String::new(),
                refresh_token: String::new(),
                expires_in: tokens.expires_in,
                token_type: "Bearer".to_string(),
                must_change_password: user.must_change_password,
                totp_required: None,
                totp_enrollment_required: Some(true),
                totp_token: Some(totp_token),
            };
            return Ok(Json(body).into_response());
        }
        totp_policy::TotpLoginRequirement::NotRequired => {}
    }

    let mut login_details = serde_json::json!({ "username": user.username });
    if sso_enabled {
        // Only verified admins reach this point with SSO enabled; mark the
        // break-glass login so it is visible in the audit trail.
        login_details["sso_break_glass"] = serde_json::json!(true);
    }
    audit_auth(
        &state,
        AuditAction::Login,
        Some(user.id),
        Some(&user.username),
        login_details,
    )
    .await;

    Ok(login_response(
        &tokens,
        user.must_change_password,
        client_is_https,
        true,
    ))
}

/// The refresh-token family of the login session whose access token
/// authenticated this request (#4831): the JWT in `Authorization: Bearer`, or
/// the web UI's `ak_access_token` cookie. Access tokens minted with a refresh
/// token carry its `family_id`; API keys, Basic credentials, access-only
/// mints and tokens minted before #4831 carry none. A JWT a credential
/// exchange minted has a family of its own, so presenting one ends that JWT
/// alone, not the session or API token it was exchanged from (its
/// `root_family_id`, GHSA-r977-7gg9-r3gc). The token was already
/// validated by the auth middleware; it is decoded again only to read the
/// claim, and must belong to the authenticated user.
fn presenting_session_family(
    auth_service: &AuthService,
    headers: &HeaderMap,
    auth: &AuthExtension,
) -> Option<Uuid> {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        });
    let token = bearer.or_else(|| extract_cookie(headers, "ak_access_token"))?;
    let claims = auth_service.validate_access_token(token.trim()).ok()?;
    if claims.sub != auth.user_id {
        return None;
    }
    claims.family_id
}

/// Response body of `POST /api/v1/auth/logout`.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct LogoutResponse {
    /// Where to send the browser to end the identity provider's session too
    /// (OIDC RP-initiated logout, #6505). Present only when this browser
    /// signed in through an OIDC provider whose `attribute_mapping` sets
    /// `rp_initiated_logout: true` (it then holds that login's id_token in an
    /// HttpOnly cookie) and the provider's discovery document advertises an
    /// `end_session_endpoint`. It carries `client_id`, the login's
    /// `id_token_hint`, and the provider's `post_logout_redirect_uri` when
    /// that URI is on an allowed origin. Also answered when the access token
    /// has already expired. The local session is ended either way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_session_url: Option<String>,
}

/// Logout current session
#[utoipa::path(
    post,
    path = "/logout",
    context_path = "/api/v1/auth",
    tag = "auth",
    responses(
        (status = 200, description = "Logout successful, auth cookies cleared. `end_session_url` is set when the browser should also be sent to the OIDC provider to end its session (#6505).", body = LogoutResponse),
    )
)]
pub async fn logout(
    State(state): State<SharedState>,
    headers: HeaderMap,
    base_url: super::sso::OidcBaseUrl,
    Extension(auth): Extension<Option<AuthExtension>>,
    body: Option<Json<RefreshTokenRequest>>,
) -> Result<Response> {
    let mut signed_in = None;
    if let Some(auth) = auth {
        // Revoke the refresh-token family for THIS session so the presented
        // refresh token (and its rotation lineage) stop working after logout
        // (#1807). Scoped to the session's family_id rather than a user-wide
        // watermark, so other concurrent sessions stay alive. Browser clients
        // carry the refresh token in the ak_refresh_token cookie; CLI/mobile
        // clients pass it in the request body (like /auth/refresh). The
        // presenting access token carries the same family_id, so the session
        // is revoked even when no refresh token is in the request: a bearer
        // logout with an empty body, or a browser, which only sends the
        // refresh cookie to /auth/refresh (#4831). A missing or malformed
        // refresh token is ignored: logout still clears cookies and succeeds.
        let refresh = body
            .and_then(|Json(b)| b.refresh_token)
            .or_else(|| extract_cookie(&headers, "ak_refresh_token").map(String::from));
        let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
        if let Some(refresh) = refresh {
            if let Err(err) = auth_service.revoke_refresh_token_family_for(&refresh).await {
                tracing::warn!(
                    user_id = %auth.user_id,
                    error = %err,
                    "logout: failed to revoke refresh-token family",
                );
            }
        }
        if let Some(family_id) = presenting_session_family(&auth_service, &headers, &auth) {
            if let Err(err) = auth_service.revoke_refresh_token_family(family_id).await {
                tracing::warn!(
                    user_id = %auth.user_id,
                    error = %err,
                    "logout: failed to revoke the session's refresh-token family",
                );
            }
        }

        audit_auth(
            &state,
            AuditAction::Logout,
            Some(auth.user_id),
            Some(&auth.username),
            serde_json::json!({}),
        )
        .await;

        signed_in = Some(auth.user_id);
    }

    // #6505: end the IdP session too, when the provider opts in. Driven by the
    // hint cookie, so a session whose access token already expired (no
    // `auth`) still signs out of the IdP.
    let end_session_url = super::sso::oidc_end_session_url(
        &state.db,
        signed_in,
        extract_cookie(&headers, OIDC_LOGOUT_HINT_COOKIE),
        base_url.as_str(),
    )
    .await;

    let client_is_https = request_scheme_is_https(&headers);
    let mut response = Json(LogoutResponse { end_session_url }).into_response();
    clear_auth_cookies(response.headers_mut(), client_is_https);
    response
        .headers_mut()
        .append(SET_COOKIE, clear_oidc_logout_hint_cookie(client_is_https));
    Ok(response)
}

/// Refresh access token
#[utoipa::path(
    post,
    path = "/refresh",
    context_path = "/api/v1/auth",
    tag = "auth",
    request_body = RefreshTokenRequest,
    responses(
        (status = 200, description = "Token refreshed successfully", body = LoginResponse),
        (status = 401, description = "Invalid or expired refresh token", body = super::super::openapi::ErrorResponse),
    )
)]
pub async fn refresh_token(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<RefreshTokenRequest>,
) -> Result<Response> {
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));

    // Try body first, then fall back to cookie
    let refresh_token_str = payload
        .refresh_token
        .or_else(|| extract_cookie(&headers, "ak_refresh_token").map(String::from))
        .ok_or_else(|| AppError::Authentication("Missing refresh token".into()))?;

    let (user, tokens) = auth_service.refresh_tokens(&refresh_token_str).await?;

    audit_auth(
        &state,
        AuditAction::Login,
        Some(user.id),
        Some(&user.username),
        serde_json::json!({ "method": "token_refresh" }),
    )
    .await;

    Ok(login_response(
        &tokens,
        user.must_change_password,
        request_scheme_is_https(&headers),
        false,
    ))
}

/// Get current user info
#[utoipa::path(
    get,
    path = "/me",
    context_path = "/api/v1/auth",
    tag = "auth",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Current user info", body = UserResponse),
        (status = 401, description = "Not authenticated", body = super::super::openapi::ErrorResponse),
        (status = 404, description = "User not found", body = super::super::openapi::ErrorResponse),
    )
)]
pub async fn get_current_user(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<UserResponse>> {
    let user = sqlx::query!(
        r#"
        SELECT id, username, email, display_name, is_admin, totp_enabled
        FROM users
        WHERE id = $1 AND is_active = true
        "#,
        auth.user_id
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

    Ok(Json(UserResponse {
        id: user.id,
        username: user.username,
        email: user.email,
        display_name: user.display_name,
        is_admin: user.is_admin,
        totp_enabled: user.totp_enabled,
    }))
}

/// Create API token request
///
/// Unknown fields are refused (400) rather than dropped (#4219): this is a
/// credential mint, and a field the server silently ignores is a restriction
/// the caller believes the token carries and it does not.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateApiTokenRequest {
    // #3713: `name` is bound into the `INSERT INTO api_tokens`, so a `\0` in
    // it was a 500 from the driver for any logged-in user. Refused at the
    // field, as `LoginRequest::username` is (#3673). `scopes` are checked
    // against a fixed vocabulary before they are bound, so they need no hook.
    #[serde(deserialize_with = "crate::api::extractors::deserialize_nul_free_string")]
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_in_days: Option<i64>,
    /// Restrict the token to the repositories this selector matches (#4219).
    /// Same shape and storage as a service-account token's `repo_selector`:
    /// it is resolved at authentication time and only narrows the owner's own
    /// repository permissions, never widens them. A repository created later
    /// that matches is picked up once the token's cached authentication
    /// expires, up to 5 minutes after the repository was created (#5643).
    /// Omit it for a token with the owner's full access; a selector with no
    /// criteria is refused.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub repo_selector: Option<serde_json::Value>,
}

/// Create API token response
#[derive(Debug, Serialize, ToSchema)]
pub struct CreateApiTokenResponse {
    pub id: Uuid,
    pub token: String,
    pub name: String,
    /// When the token expires (`None` = never). Authoritative from the mint,
    /// including any expiration the instance policy applied (#3460).
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// True when the instance token expiration policy shaped this mint
    /// (applied a default or enforced the permitted range).
    pub policy_applied: bool,
}

/// Create a new API token for the current user
#[utoipa::path(
    post,
    path = "/tokens",
    context_path = "/api/v1/auth",
    tag = "auth",
    security(("bearer_auth" = [])),
    request_body = CreateApiTokenRequest,
    responses(
        (status = 200, description = "API token created", body = CreateApiTokenResponse),
        (status = 400, description = "Unknown field, invalid scope, or a repo_selector that does not restrict", body = super::super::openapi::ErrorResponse),
        (status = 401, description = "Not authenticated", body = super::super::openapi::ErrorResponse),
        (status = 403, description = "A scope or repo_selector exceeds what the presenting credential may delegate", body = super::super::openapi::ErrorResponse),
    )
)]
pub async fn create_api_token(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    headers: HeaderMap,
    Json(payload): Json<CreateApiTokenRequest>,
) -> Result<Json<CreateApiTokenResponse>> {
    // Refuse admin-class scopes from non-admin callers. The legacy check
    // only blocked the literal "admin" scope, leaving non-admins able to
    // mint `*`, `delete:artifacts`, `delete:repositories`, and
    // `write:users` via this endpoint. See
    // `token_service::ADMIN_ONLY_SCOPES` for the policy list and rationale.
    crate::services::token_service::enforce_admin_only_scopes(&payload.scopes, auth.is_admin)
        .map_err(AppError::Authorization)?;

    // Delegation ceiling (#2996): a scoped credential may not mint a token
    // that exceeds its own scopes. Interactive sessions (`scopes: None`)
    // are unaffected.
    auth.enforce_mint_ceiling(&payload.scopes)?;

    // A CI OIDC exchanged credential must not outlive its CI token by minting
    // an API token for its service account.
    crate::services::token_service::refuse_ci_account_mint(&state.db, auth.user_id).await?;

    if let Some(selector) = &payload.repo_selector {
        crate::services::repo_selector_service::validate_token_repo_selector(selector)?;
    }

    // Repository ceiling (#4225): a repository-restricted credential passes
    // its restriction on to the token it mints, and may not name a different
    // one. Interactive sessions and unrestricted tokens get `None` and keep
    // the request's selector (if any) as is.
    let selector = match auth.mint_repo_ceiling(payload.repo_selector.is_some())? {
        Some(ids) => Some(crate::services::repo_selector_service::inherited_token_selector(&ids)),
        None => payload.repo_selector.clone(),
    };

    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
    // The new token expires no later than the credential minting it, and is
    // revoked with it (GHSA-756c-4f93-5cmr).
    let presenter =
        crate::api::middleware::auth::mint_presenter(&auth_service, &headers, &auth).await?;

    let minted = auth_service
        .generate_api_token_with_policy(
            auth.user_id,
            &payload.name,
            payload.scopes,
            payload.expires_in_days,
            presenter,
        )
        .await?;

    // Stored exactly as a service-account token's selector is, so the one
    // `validate_api_token` path enforces both (#4219). If this write fails the
    // plaintext is never returned, so the unrestricted row is unusable.
    if let Some(selector) = &selector {
        crate::services::repo_selector_service::store_token_selector(
            &state.db, minted.id, selector,
        )
        .await?;
    }

    audit_fire_and_forget(
        state.db.clone(),
        api_token_mint_audit_entry(
            auth.user_id,
            minted.id,
            Some(&payload.name),
            "user_self",
            minted.expires_at,
            minted.policy_applied,
        ),
    )
    .await;

    Ok(Json(CreateApiTokenResponse {
        id: minted.id,
        token: minted.token,
        name: payload.name,
        expires_at: minted.expires_at,
        policy_applied: minted.policy_applied,
    }))
}

/// Extract a cookie value by name from request headers.
pub(crate) fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(COOKIE)
        .and_then(|h| h.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .map(|c| c.trim())
                .find_map(|c| c.strip_prefix(&format!("{}=", name)))
        })
}

/// Returns the `Secure;` cookie flag for the auth cookies, or `""` when the
/// cookie must be sent over plain HTTP.
///
/// The `Secure` attribute is emitted when the request is NOT in `development`
/// mode AND either:
/// * `AK_ENFORCE_HTTPS` is truthy ("true"/"1") — the static override for
///   proxies that terminate TLS but do NOT set `X-Forwarded-Proto`; or
/// * `client_is_https` is true — the request reached the trusted edge over
///   HTTPS, as signalled per-request by `X-Forwarded-Proto: https` (see
///   [`request_scheme_is_https`]).
///
/// This auto-detects HTTPS behind a TLS-terminating reverse proxy (#2233
/// follow-up): the app receives requests over internal HTTP but honours the
/// SAME `X-Forwarded-Proto` signal that base-URL construction already trusts,
/// so `Secure` cookies work without remembering to set a static flag. A plain
/// HTTP request (no header, no flag) still yields non-`Secure` cookies so a
/// default deployment works out of the box; `#2233` made this impossible over
/// HTTP when any non-`development` ENVIRONMENT unconditionally emitted `Secure`
/// (login 200 → /auth/me 401). Development mode remains non-`Secure`
/// regardless (backwards compat: dev works on localhost HTTP).
///
/// SECURITY: trusting `X-Forwarded-Proto` is the SAME trust posture the
/// base-URL logic already has — it assumes a trusted proxy that OVERWRITES
/// (not appends) client-supplied `X-Forwarded-Proto`. A client spoofing
/// `X-Forwarded-Proto: https` over a real HTTP connection only makes their OWN
/// cookie `Secure` (which the browser then won't resend over that HTTP
/// connection) — self-defeating, not a privilege escalation. Operators
/// terminating TLS at a proxy MUST have the proxy overwrite `X-Forwarded-Proto`.
pub(crate) fn secure_flag(client_is_https: bool) -> &'static str {
    let is_development = std::env::var("ENVIRONMENT").unwrap_or_default() == "development";
    let enforce_https = matches!(
        std::env::var("AK_ENFORCE_HTTPS")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "true" | "1"
    );
    if !is_development && (enforce_https || client_is_https) {
        " Secure;"
    } else {
        ""
    }
}

/// Set httpOnly auth cookies on a response.
///
/// `client_is_https` is the per-request HTTPS signal (see
/// [`request_scheme_is_https`]); it feeds [`secure_flag`] so the `Secure`
/// attribute auto-follows a TLS-terminating reverse proxy. `HttpOnly` and
/// `SameSite=Strict` are always set.
pub(crate) fn set_auth_cookies(
    headers: &mut HeaderMap,
    access_token: &str,
    refresh_token: &str,
    expires_in: u64,
    client_is_https: bool,
) {
    let flag = secure_flag(client_is_https);
    let access_cookie = format!(
        "ak_access_token={}; HttpOnly;{} SameSite=Strict; Path=/; Max-Age={}",
        access_token, flag, expires_in
    );
    let refresh_cookie =
        format!(
        "ak_refresh_token={}; HttpOnly;{} SameSite=Strict; Path=/api/v1/auth/refresh; Max-Age={}",
        refresh_token, flag, 7 * 24 * 3600
    );
    headers.append(SET_COOKIE, access_cookie.parse().unwrap());
    headers.append(SET_COOKIE, refresh_cookie.parse().unwrap());
}

/// Set the cookies of a browser sign-in that has just completed: the auth
/// cookies, and the removal of any OIDC logout hint an earlier sign-in in this
/// browser left behind (#6505), so a later logout never sends another user's
/// id_token to an IdP.
///
/// Every browser session issuance goes through here: password and LDAP login,
/// the OIDC callback, the SAML completion, TOTP verify and TOTP enrollment.
/// The OIDC callback of a provider with RP-initiated logout then replaces the
/// removal with its own login's hint ([`replace_oidc_logout_hint`]). A TOTP
/// challenge sets no cookie at all (#5484). A token refresh, and
/// `/sso/exchange` (which re-sets the cookies of a sign-in the callback
/// already completed), use [`set_auth_cookies`] alone and keep the hint.
pub(crate) fn set_signed_in_cookies(
    headers: &mut HeaderMap,
    access_token: &str,
    refresh_token: &str,
    expires_in: u64,
    client_is_https: bool,
) {
    set_auth_cookies(
        headers,
        access_token,
        refresh_token,
        expires_in,
        client_is_https,
    );
    headers.append(SET_COOKIE, clear_oidc_logout_hint_cookie(client_is_https));
}

/// Replace the OIDC logout hint `Set-Cookie` that [`set_signed_in_cookies`]
/// put on `headers` with `cookie` (#6505). Returns false, and changes
/// nothing, when `headers` set no hint, i.e. when they issued no session.
pub(crate) fn replace_oidc_logout_hint(headers: &mut HeaderMap, cookie: HeaderValue) -> bool {
    let prefix = format!("{OIDC_LOGOUT_HINT_COOKIE}=");
    let is_hint = |c: &HeaderValue| c.as_bytes().starts_with(prefix.as_bytes());
    if !headers.get_all(SET_COOKIE).iter().any(is_hint) {
        return false;
    }
    let kept: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|c| !is_hint(c))
        .cloned()
        .collect();
    headers.remove(SET_COOKIE);
    for c in kept {
        headers.append(SET_COOKIE, c);
    }
    headers.append(SET_COOKIE, cookie);
    true
}

/// Cookie holding the id_token of this browser's OIDC login, sent back to the
/// provider as `id_token_hint` on RP-initiated logout (#6505). HttpOnly and
/// scoped to the logout endpoint, so script cannot read the cookie and no
/// other request carries it; set only for providers that enable RP-initiated
/// logout. The token does reach the web client once, inside the logout's
/// `end_session_url`: front-channel logout sends it through the browser to
/// the IdP by design. Every other browser login clears it, so a later user of
/// the browser never inherits it.
pub(crate) const OIDC_LOGOUT_HINT_COOKIE: &str = "ak_oidc_logout_hint";

/// Browsers drop a cookie over about 4 KiB. A larger id_token is not stored,
/// and that session's logout does not reach the IdP.
const MAX_OIDC_LOGOUT_HINT_BYTES: usize = 3800;

fn oidc_logout_hint_cookie_value(
    id_token: &str,
    max_age: u64,
    client_is_https: bool,
) -> HeaderValue {
    format!(
        "{OIDC_LOGOUT_HINT_COOKIE}={id_token}; HttpOnly;{} SameSite=Strict; Path=/api/v1/auth/logout; Max-Age={max_age}",
        secure_flag(client_is_https)
    )
    .parse()
    .expect("a compact JWS is a valid cookie value")
}

/// The `Set-Cookie` value that removes the logout hint: every browser login
/// that does not store a new one sends it.
fn clear_oidc_logout_hint_cookie(client_is_https: bool) -> HeaderValue {
    oidc_logout_hint_cookie_value("", 0, client_is_https)
}

/// The `Set-Cookie` value storing `id_token` as the logout hint, or `None`
/// when it is too large for a cookie or is not a compact JWS.
pub(crate) fn oidc_logout_hint_cookie(
    id_token: &str,
    client_is_https: bool,
) -> Option<HeaderValue> {
    let compact_jws = !id_token.is_empty()
        && id_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    (compact_jws && id_token.len() <= MAX_OIDC_LOGOUT_HINT_BYTES)
        .then(|| oidc_logout_hint_cookie_value(id_token, 7 * 24 * 3600, client_is_https))
}

/// Clear auth cookies by setting Max-Age=0.
///
/// The cleared cookies carry the same attributes as the ones they replace, so
/// `client_is_https` gates their `Secure` flag identically to
/// [`set_auth_cookies`].
fn clear_auth_cookies(headers: &mut HeaderMap, client_is_https: bool) {
    let flag = secure_flag(client_is_https);
    let clear_access = format!(
        "ak_access_token=; HttpOnly;{} SameSite=Strict; Path=/; Max-Age=0",
        flag
    );
    let clear_refresh = format!(
        "ak_refresh_token=; HttpOnly;{} SameSite=Strict; Path=/api/v1/auth/refresh; Max-Age=0",
        flag
    );
    headers.append(SET_COOKIE, clear_access.parse().unwrap());
    headers.append(SET_COOKIE, clear_refresh.parse().unwrap());
}

/// Revoke an API token
#[utoipa::path(
    delete,
    path = "/tokens/{token_id}",
    context_path = "/api/v1/auth",
    tag = "auth",
    security(("bearer_auth" = [])),
    params(
        ("token_id" = Uuid, Path, description = "ID of the API token to revoke"),
    ),
    responses(
        (status = 200, description = "API token revoked"),
        (status = 401, description = "Not authenticated", body = super::super::openapi::ErrorResponse),
        (status = 403, description = "The presenting token may revoke only itself", body = super::super::openapi::ErrorResponse),
        (status = 404, description = "Token not found", body = super::super::openapi::ErrorResponse),
    )
)]
pub async fn revoke_api_token(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    axum::extract::Path(token_id): axum::extract::Path<Uuid>,
) -> Result<()> {
    auth.require_token_revocation(token_id)?;
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));

    // The root's API_TOKEN_REVOKED row is written by the call that revokes
    // it, before the cascade, so a cascade error and the retry it invites
    // cannot lose it; a repeat DELETE only finishes the cascade
    // (GHSA-756c-4f93-5cmr).
    auth_service
        .revoke_api_token_as(token_id, auth.user_id, auth.user_id, Some("user_self"))
        .await?;

    Ok(())
}

/// Preview a personal token's repository selector request
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewTokenRepoSelectorRequest {
    /// The `repo_selector` of a `POST /api/v1/auth/tokens` request
    #[schema(value_type = Object)]
    pub repo_selector: serde_json::Value,
}

/// Preview a personal token's repository selector response
#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewTokenRepoSelectorResponse {
    /// Repositories the selector matches that the caller can read
    pub matched_repositories: Vec<super::service_accounts::MatchedRepoResponse>,
    /// Number of `matched_repositories`
    pub total: usize,
}

/// Preview which repositories a personal token's selector would reach
///
/// The self-service counterpart of the service-account preview (#1333 in
/// artifact-keeper-web). A selector only narrows the owner's own access, so
/// the answer is the match filtered to what the caller can read, by the rule
/// `require_visible` applies. A repository the caller cannot read is left out
#[utoipa::path(
    post,
    path = "/tokens/repo-selector/preview",
    context_path = "/api/v1/auth",
    tag = "auth",
    security(("bearer_auth" = [])),
    request_body = PreviewTokenRepoSelectorRequest,
    responses(
        (status = 200, description = "Matched repositories the caller can read", body = PreviewTokenRepoSelectorResponse),
        (status = 400, description = "Unknown field, or a repo_selector that does not restrict", body = super::super::openapi::ErrorResponse),
        (status = 401, description = "Not authenticated", body = super::super::openapi::ErrorResponse),
        (status = 413, description = "Request body too large", body = super::super::openapi::ErrorResponse),
        (status = 500, description = "Database error", body = super::super::openapi::ErrorResponse),
    )
)]
pub async fn preview_token_repo_selector(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<PreviewTokenRepoSelectorRequest>,
) -> Result<Json<PreviewTokenRepoSelectorResponse>> {
    use crate::models::repository::RepositoryVisibility;
    use crate::services::repo_selector_service::{
        parse_token_selector_strict, validate_token_repo_selector, RepoSelectorService,
    };
    use crate::services::repository_service::{RepoAccess, RepositoryService};

    // The same 400s the mint answers for this selector
    validate_token_repo_selector(&payload.repo_selector)?;
    let selector = parse_token_selector_strict(&payload.repo_selector)
        .map_err(|e| AppError::Validation(format!("Invalid repo_selector: {e}")))?;

    let matched = RepoSelectorService::new(state.db.clone())
        .resolve(&selector)
        .await?;
    let ids: Vec<Uuid> = matched.iter().map(|r| r.id).collect();
    let visibilities: Vec<(Uuid, RepositoryVisibility)> =
        sqlx::query_as("SELECT id, visibility FROM repositories WHERE id = ANY($1)")
            .bind(&ids)
            .fetch_all(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    let mut readable =
        super::last_promotion::readable_repo_ids(&state.db, visibilities.clone(), Some(&auth))
            .await;
    // A grant without the read action lists a private repository but does not
    // read it, `require_visible` checks the action too (#3331)
    let private: Vec<Uuid> = visibilities
        .iter()
        .filter(|(id, v)| *v == RepositoryVisibility::Private && readable.contains(id))
        .map(|(id, _)| *id)
        .collect();
    if !auth.is_admin && !private.is_empty() {
        let can_read: std::collections::HashSet<Uuid> = RepositoryService::new(state.db.clone())
            .repo_ids_user_can_access(&private, auth.user_id, RepoAccess::READ)
            .await?
            .into_iter()
            .collect();
        readable.retain(|id| !private.contains(id) || can_read.contains(id));
    }

    let items: Vec<super::service_accounts::MatchedRepoResponse> = matched
        .into_iter()
        .filter(|r| readable.contains(&r.id))
        .map(|r| super::service_accounts::MatchedRepoResponse {
            id: r.id,
            key: r.key,
            format: r.format,
        })
        .collect();

    Ok(Json(PreviewTokenRepoSelectorResponse {
        total: items.len(),
        matched_repositories: items,
    }))
}

// ---------------------------------------------------------------------------
// Download tickets
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateTicketRequest {
    // #3713: `purpose` is bound into the `INSERT INTO download_tickets`, so a
    // `\0` in it was a 500 from the driver for any logged-in user; its
    // sibling `resource_path` already refuses every byte below 0x20 in
    // `validate_and_normalize_resource_path`. Refused at the field, as
    // `LoginRequest::username` is (#3673).
    #[serde(deserialize_with = "crate::api::extractors::deserialize_nul_free_string")]
    pub purpose: String,
    pub resource_path: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TicketResponse {
    pub ticket: String,
    pub expires_in: u64,
}

/// Validate and normalize a ticket-bound `resource_path` at mint time.
///
/// The consumer middleware compares `bound_path == request.uri().path()` by
/// byte equality, which means the minter is responsible for picking the exact
/// form the consumer will see. Format handlers normalize incoming paths
/// (PyPI/NuGet/Go lowercase the package-name segment, see
/// `backend/src/formats/pypi.rs` and `backend/src/formats/nuget.rs`), so a
/// minter who passes `/pypi/foo/simple/Django/` would produce a ticket that
/// no real client request can match — and the first attempt would silently
/// burn the ticket.
///
/// Policy enforced here:
///   1. Path must be absolute (starts with `/`).
///   2. No `..` segments (no path traversal).
///   3. No percent-encoded slashes or backslashes (`%2F`, `%2f`, `%5C`, `%5c`)
///      and no `%25` (double-encoding) — these would change semantics after
///      URL-decode and are common bypass vectors.
///   4. No control characters (`\0`..`\x1f`, `\x7f`) or whitespace.
///   5. Collapse repeated `/` to a single `/`.
///   6. Strip a trailing `/` (except for root `/`).
///   7. Lowercase the package-name segment for paths whose first component is
///      a known case-folding format (`/pypi/...`, `/nuget/...`, `/go/...`).
///      The package name lives at the third segment for these formats
///      (`/{format}/{repo_key}/{name}/...`).
///
/// What is NOT enforced here (deliberate):
///   - Authz reach: this function does not verify that the minting user can
///     actually access the requested path. The consumer middleware re-runs
///     `repo_visibility_middleware` / `can_access_repo` at consume time, so a
///     ticket bound to a path the minter cannot reach is harmless. A defense-
///     in-depth check is tracked for v1.2.0 hardening.
fn validate_and_normalize_resource_path(input: &str) -> std::result::Result<String, AppError> {
    if input.is_empty() {
        return Err(AppError::Validation(
            "resource_path must not be empty".into(),
        ));
    }
    if !input.starts_with('/') {
        return Err(AppError::Validation(
            "resource_path must start with '/'".into(),
        ));
    }

    // Reject control chars, whitespace, embedded NUL.
    for b in input.as_bytes() {
        if *b < 0x20 || *b == 0x7f || *b == b' ' {
            return Err(AppError::Validation(
                "resource_path must not contain whitespace or control characters".into(),
            ));
        }
    }

    // Reject percent-encoded slashes / backslashes / percent itself. These
    // forms decode to characters that change path semantics after axum/hyper
    // serve them as raw paths, so allowing them would let a minter bind to
    // `/foo%2F..%2Fbar` and rely on a future decoder normalizing it.
    let lower = input.to_ascii_lowercase();
    for needle in ["%2f", "%5c", "%25", "%00"] {
        if lower.contains(needle) {
            return Err(AppError::Validation(format!(
                "resource_path must not contain encoded sequence '{}'",
                needle
            )));
        }
    }

    // Split, reject `..` and `.` segments, collapse repeated `/`.
    let mut segments: Vec<&str> = Vec::new();
    for seg in input.split('/') {
        if seg.is_empty() {
            // collapses `//` into single `/` and skips leading/trailing empty segs
            continue;
        }
        if seg == ".." {
            return Err(AppError::Validation(
                "resource_path must not contain '..' segments".into(),
            ));
        }
        if seg == "." {
            return Err(AppError::Validation(
                "resource_path must not contain '.' segments".into(),
            ));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        // input was just `/` or `///` — bind to the root literal `/`.
        return Ok("/".to_string());
    }

    // For known case-folding format prefixes, lowercase the package-name
    // segment so the bound path matches what the format handler will see
    // after its own normalization. We deliberately do NOT lowercase the
    // repository key (segment 1) — repo keys are validated as lowercase
    // already at creation time.
    //
    // Layout: segments[0] = format, segments[1] = repo_key,
    // segments[2..] = format-specific (package name, version, file).
    const CASE_FOLDED_FORMATS: &[&str] = &["pypi", "nuget", "go"];
    if segments.len() >= 3 {
        let format = segments[0].to_ascii_lowercase();
        if CASE_FOLDED_FORMATS.contains(&format.as_str()) {
            // Build owned strings for the segments we need to mutate.
            let mut owned: Vec<String> = segments.iter().map(|s| s.to_string()).collect();
            owned[0] = format;
            // PyPI's PEP-503 normalize is more aggressive than just lowercase
            // (it collapses non-alphanumeric runs to '-'), but applying that
            // here would mask legitimate user intent; the simpler and safer
            // choice is to lowercase only. A client that depends on PEP-503
            // normalization can pre-normalize before minting.
            owned[2] = owned[2].to_ascii_lowercase();
            let normalized = format!("/{}", owned.join("/"));
            return Ok(normalized);
        }
    }

    Ok(format!("/{}", segments.join("/")))
}

/// Create a short-lived, single-use download/stream ticket for the current user.
/// The ticket can be passed as a `?ticket=` query parameter on endpoints that
/// cannot use `Authorization` headers (e.g. `<a>` downloads, `EventSource` SSE).
///
/// Security note: the resulting ticket value will appear in webserver access
/// logs, browser history, and `Referer` headers if it is embedded in a URL.
/// The mitigation is single-use consumption plus a 30-second TTL plus 256-bit
/// entropy. Clients should consume the ticket immediately and never share or
/// log the URL that contains it.
#[utoipa::path(
    post,
    path = "/ticket",
    context_path = "/api/v1/auth",
    tag = "auth",
    security(("bearer_auth" = [])),
    request_body = CreateTicketRequest,
    responses(
        (status = 200, description = "Download ticket created", body = TicketResponse),
        (status = 400, description = "Invalid resource_path", body = super::super::openapi::ErrorResponse),
        (status = 401, description = "Not authenticated", body = super::super::openapi::ErrorResponse),
        (status = 403, description = "The token lacks read:artifacts", body = super::super::openapi::ErrorResponse),
    )
)]
pub async fn create_download_ticket(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<CreateTicketRequest>,
) -> Result<Json<TicketResponse>> {
    // A ticket is a read credential, so minting one needs the read scope
    // (sessions, `scopes: None`, pass). GHSA-2mfv-xg68-gq4p.
    auth.require_scope("read:artifacts")?;

    // Validate and canonicalize the bound path before storage. See
    // `validate_and_normalize_resource_path` for the full policy.
    let normalized_path = match payload.resource_path.as_deref() {
        Some(p) => Some(validate_and_normalize_resource_path(p)?),
        None => None,
    };

    // The ticket carries the minting credential's repository restriction,
    // and redemption restores it (GHSA-2mfv-xg68-gq4p).
    // It also ends with that credential (GHSA-232w-gqv5-g79g).
    let ticket = AuthConfigService::create_download_ticket(
        &state.db,
        auth.user_id,
        &auth.allowed_repo_ids,
        &ticket_minter(&auth)?,
        &payload.purpose,
        normalized_path.as_deref(),
    )
    .await?;

    Ok(Json(TicketResponse {
        ticket,
        expires_in: 30,
    }))
}

// ---------------------------------------------------------------------------
// OpenAPI documentation
// ---------------------------------------------------------------------------

#[derive(OpenApi)]
#[openapi(
    paths(
        setup_status,
        login,
        logout,
        refresh_token,
        get_current_user,
        create_api_token,
        revoke_api_token,
        preview_token_repo_selector,
        create_download_ticket,
    ),
    components(schemas(
        SetupStatusResponse,
        LoginRequest,
        LoginResponse,
        LogoutResponse,
        RefreshTokenRequest,
        UserResponse,
        CreateApiTokenRequest,
        CreateApiTokenResponse,
        PreviewTokenRepoSelectorRequest,
        PreviewTokenRepoSelectorResponse,
        CreateTicketRequest,
        TicketResponse,
    ))
)]
pub struct AuthApiDoc;

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{COOKIE, SET_COOKIE};
    use axum::http::{HeaderMap, StatusCode};

    // -----------------------------------------------------------------------
    // LoginRequest — NUL in `username` (#3673)
    // -----------------------------------------------------------------------

    /// `username` is bound into `WHERE username = $1`, and Postgres rejects a
    /// `\0` at the wire protocol, so the field refuses one at deserialization
    /// — before the handler, before the pool checkout. The failure is a serde
    /// error, which the crate's `Json` extractor renders as the ordinary
    /// 400 VALIDATION_ERROR envelope.
    #[test]
    fn login_request_rejects_a_nul_in_username() {
        let err =
            serde_json::from_str::<LoginRequest>("{\"username\":\"a\\u0000b\",\"password\":\"x\"}")
                .expect_err("a NUL in username must not deserialize");
        assert!(
            err.to_string().contains("NUL"),
            "the error must name the offending byte, got: {err}"
        );
    }

    /// The same body without the NUL still parses, and a NUL in `password` is
    /// not this field's business: it is bcrypt-compared, never bound, so
    /// rejecting it would change behaviour for a request that works today.
    #[test]
    fn login_request_without_a_nul_is_unchanged() {
        let req: LoginRequest =
            serde_json::from_str("{\"username\":\"a%00b\",\"password\":\"x\"}").unwrap();
        assert_eq!(req.username, "a%00b");

        let req: LoginRequest =
            serde_json::from_str("{\"username\":\"ab\",\"password\":\"p\\u0000w\"}").unwrap();
        assert_eq!(req.username, "ab");
        assert!(req.password.contains('\0'));
    }

    // -----------------------------------------------------------------------
    // Database outage during login (#4756)
    // -----------------------------------------------------------------------

    /// #4756: with the database gone, `POST /api/v1/auth/login` cannot check
    /// the credentials at all, so it must answer a retryable 503 with
    /// Retry-After, for a correct and a wrong password alike, never a 401
    /// and never a 500. Before the fix the user lookup's error mapped to
    /// `500 DATABASE_ERROR`. The pool is closed, the shape of a database
    /// that went away (the same fixture #4750 uses for the middleware).
    #[tokio::test]
    async fn test_login_db_unavailable_returns_503_not_500_4756() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::to_bytes;

        let pool = tdh::lazy_pool();
        pool.close().await;
        let state = tdh::build_state(pool, std::env::temp_dir().to_string_lossy().as_ref());

        for password in ["Correct!Horse9Battery", "wrong-password"] {
            let req = LoginRequest {
                username: "admin".to_string(),
                password: password.to_string(),
            };
            let err = login(State(state.clone()), HeaderMap::new(), None, Json(req))
                .await
                .expect_err("login cannot succeed with the database closed");
            let response = err.into_response();
            assert_eq!(
                response.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "login during a DB outage must be a retryable 503"
            );
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .expect("503 must carry Retry-After"),
                "1"
            );
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], "DATABASE_UNAVAILABLE");
        }
    }

    // -----------------------------------------------------------------------
    // CreateApiTokenRequest / CreateTicketRequest — NUL in a bound field (#3713)
    // -----------------------------------------------------------------------

    /// Build the protected auth router as a logged-in user, returning the
    /// app, the pool and the user id (the caller deletes the user, which
    /// cascades to its tokens; tickets do not cascade and are deleted first).
    async fn protected_app_as_user(
        pool: sqlx::PgPool,
        tag: &str,
    ) -> (axum::Router, sqlx::PgPool, Uuid) {
        use crate::api::handlers::test_db_helpers as tdh;
        let dir = std::env::temp_dir().join(format!("ph-{tag}-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let (user_id, username) = tdh::create_user(&pool).await;
        let app = tdh::router_with_auth_ext(
            protected_router(),
            state,
            tdh::make_auth(user_id, &username),
        );
        (app, pool, user_id)
    }

    fn post_json(uri: &str, body: String) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap()
    }

    /// `name` is bound into the `INSERT INTO api_tokens`, and Postgres rejects
    /// a `\0` at the wire protocol, so a NUL in it was a 500 for any logged-in
    /// user. The field refuses one at deserialization — the `Json` extractor's
    /// ordinary 400 VALIDATION_ERROR envelope, before the handler and before
    /// the pool checkout. Router-level and DB-backed (no-op without
    /// `DATABASE_URL`) because the counterfactual *is* the query: with the
    /// hook removed this answers 500.
    #[tokio::test]
    async fn create_api_token_rejects_a_nul_in_name_before_the_query() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (app, pool, user_id) = protected_app_as_user(pool, "3713-token").await;

        let (status, body) = tdh::send(
            app.clone(),
            post_json(
                "/tokens",
                "{\"name\":\"a\\u0000b\",\"scopes\":[\"read:artifacts\"]}".into(),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a NUL in `name` must be refused before the query (#3713), got {status} {}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            String::from_utf8_lossy(&body).contains("VALIDATION_ERROR"),
            "the refusal must be the ordinary validation envelope, got {}",
            String::from_utf8_lossy(&body)
        );
        let lower = String::from_utf8_lossy(&body).to_lowercase();
        assert!(
            !lower.contains("database") && !lower.contains("utf8"),
            "the 400 must not leak driver/database detail, got: {lower}"
        );

        // Control: the same body without the NUL still mints the token.
        let (status, body) = tdh::send(
            app,
            post_json(
                "/tokens",
                "{\"name\":\"ph-3713-token\",\"scopes\":[\"read:artifacts\"]}".into(),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the control body must still mint a token, got {status} {}",
            String::from_utf8_lossy(&body)
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    /// `purpose` is bound into the `INSERT INTO download_tickets`, and
    /// Postgres rejects a `\0` at the wire protocol, so a NUL in it was a 500
    /// for any logged-in user — while its sibling `resource_path` already
    /// refused every byte below 0x20 with a 400. The field refuses one at
    /// deserialization — the `Json` extractor's ordinary 400 VALIDATION_ERROR
    /// envelope, before the handler and before the pool checkout.
    /// Router-level and DB-backed (no-op without `DATABASE_URL`) because the
    /// counterfactual *is* the query: with the hook removed this answers 500.
    #[tokio::test]
    async fn create_download_ticket_rejects_a_nul_in_purpose_before_the_query() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (app, pool, user_id) = protected_app_as_user(pool, "3713-ticket").await;

        let (status, body) = tdh::send(
            app.clone(),
            post_json("/ticket", "{\"purpose\":\"a\\u0000b\"}".into()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a NUL in `purpose` must be refused before the query (#3713), got {status} {}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            String::from_utf8_lossy(&body).contains("VALIDATION_ERROR"),
            "the refusal must be the ordinary validation envelope, got {}",
            String::from_utf8_lossy(&body)
        );
        let lower = String::from_utf8_lossy(&body).to_lowercase();
        assert!(
            !lower.contains("database") && !lower.contains("utf8"),
            "the 400 must not leak driver/database detail, got: {lower}"
        );

        // Control: the same body without the NUL still mints the ticket.
        let (status, body) = tdh::send(
            app,
            post_json("/ticket", "{\"purpose\":\"ph-3713-ticket\"}".into()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the control body must still mint a ticket, got {status} {}",
            String::from_utf8_lossy(&body)
        );

        let _ = sqlx::query("DELETE FROM download_tickets WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // GHSA-965p-gcgh-67vf — logout must revoke the refresh-token family
    // -----------------------------------------------------------------------

    /// Mounted without `optional_auth_middleware`, `/auth/logout` never saw an
    /// `AuthExtension`, so the handler's revocation + `AuditAction::Logout`
    /// branch was dead code and a captured refresh token stayed usable for its
    /// full 7-day TTL after logout. Drive the logout route the way routes.rs
    /// now mounts it (optional auth layer, real Bearer token) and assert the
    /// session's refresh-token family is revoked. DB-backed; no-ops without
    /// `DATABASE_URL`.
    #[tokio::test]
    async fn logout_with_bearer_revokes_refresh_token_family() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-logout-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let (user_id, _username) = tdh::create_user(&pool).await;

        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(state.config.clone()),
        ));
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .expect("fetch user");
        let tokens = auth_service.generate_tokens(&user).expect("mint tokens");
        auth_service
            .persist_refresh_jti_from_pair(&tokens, user_id)
            .await
            .expect("persist refresh jti");

        let app =
            logout_router()
                .with_state(state.clone())
                .layer(axum::middleware::from_fn_with_state(
                    auth_service,
                    crate::api::middleware::auth::optional_auth_middleware,
                ));
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/logout")
            .header("authorization", format!("Bearer {}", tokens.access_token))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "refresh_token": tokens.refresh_token.clone() }).to_string(),
            ))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "logout must succeed, got {status} {}",
            String::from_utf8_lossy(&body)
        );

        let unrevoked: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM refresh_token_jti WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("count unrevoked jti");
        assert_eq!(
            unrevoked, 0,
            "logout must revoke the session's refresh-token family (GHSA-965p-gcgh-67vf)"
        );

        // The presented refresh token must no longer mint a new pair.
        let check_service = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        assert!(
            check_service
                .refresh_tokens(&tokens.refresh_token)
                .await
                .is_err(),
            "a refresh token presented after logout must be rejected"
        );

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mint and persist one login session (token pair) for `user_id`.
    async fn mint_persisted_session(
        pool: &sqlx::PgPool,
        state: &crate::api::SharedState,
        user_id: Uuid,
    ) -> crate::services::auth_service::TokenPair {
        let auth_service = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(pool)
                .await
                .expect("fetch user");
        let tokens = auth_service.generate_tokens(&user).expect("mint tokens");
        auth_service
            .persist_refresh_jti_from_pair(&tokens, user_id)
            .await
            .expect("persist refresh jti");
        tokens
    }

    /// POST `/logout` through the optional-auth layer, as routes.rs mounts it.
    async fn send_logout(
        pool: &sqlx::PgPool,
        state: &crate::api::SharedState,
        req: axum::http::Request<axum::body::Body>,
    ) {
        use crate::api::handlers::test_db_helpers as tdh;
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(state.config.clone()),
        ));
        let app =
            logout_router()
                .with_state(state.clone())
                .layer(axum::middleware::from_fn_with_state(
                    auth_service,
                    crate::api::middleware::auth::optional_auth_middleware,
                ));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "logout must succeed, got {status} {}",
            String::from_utf8_lossy(&body)
        );
    }

    async fn unrevoked_refresh_jti(pool: &sqlx::PgPool, user_id: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM refresh_token_jti WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count unrevoked jti")
    }

    /// A bearer logout with an empty body (the API/CLI shape) carries no
    /// refresh token, so it revoked nothing and the session's refresh token
    /// kept minting access tokens after a 200 logout (#4831). The access
    /// token carries the session's family, so logout revokes it.
    #[tokio::test]
    async fn logout_with_bearer_and_empty_body_revokes_refresh_token_family() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-logout-empty-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let (user_id, _username) = tdh::create_user(&pool).await;
        let tokens = mint_persisted_session(&pool, &state, user_id).await;

        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/logout")
            .header("authorization", format!("Bearer {}", tokens.access_token))
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        send_logout(&pool, &state, req).await;

        assert_eq!(
            unrevoked_refresh_jti(&pool, user_id).await,
            0,
            "a bearer logout without a refresh token must revoke the session's family"
        );
        let check = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        assert!(
            check.refresh_tokens(&tokens.refresh_token).await.is_err(),
            "the session's refresh token must be rejected after logout"
        );

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The browser shape: only the session cookie is sent (the refresh cookie
    /// is scoped to /auth/refresh) and there is no body (#4831). The web UI
    /// sends `X-Requested-With` on every API call, which the CSRF contract
    /// requires of a cookie-authenticated POST (GHSA-w5vm-m86f-xwmj).
    #[tokio::test]
    async fn logout_with_session_cookies_only_revokes_refresh_token_family() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-logout-cookie-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let (user_id, _username) = tdh::create_user(&pool).await;
        let tokens = mint_persisted_session(&pool, &state, user_id).await;

        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/logout")
            .header("cookie", format!("ak_access_token={}", tokens.access_token))
            .header("x-requested-with", "XMLHttpRequest")
            .body(axum::body::Body::empty())
            .unwrap();
        send_logout(&pool, &state, req).await;

        assert_eq!(
            unrevoked_refresh_jti(&pool, user_id).await,
            0,
            "a cookie-only logout must revoke the session's family"
        );
        let check = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        assert!(
            check.refresh_tokens(&tokens.refresh_token).await.is_err(),
            "the session's refresh token must be rejected after logout"
        );

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Logout ends the presenting session only: another concurrent session of
    /// the same user keeps refreshing (#1807 scoping, kept by #4831).
    #[tokio::test]
    async fn logout_revokes_only_the_presenting_session() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-logout-scope-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let (user_id, _username) = tdh::create_user(&pool).await;
        let first = mint_persisted_session(&pool, &state, user_id).await;
        let second = mint_persisted_session(&pool, &state, user_id).await;

        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/logout")
            .header("authorization", format!("Bearer {}", first.access_token))
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        send_logout(&pool, &state, req).await;

        let check = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        assert!(
            check.refresh_tokens(&first.refresh_token).await.is_err(),
            "the logged-out session's refresh token must be rejected"
        );
        assert!(
            check.refresh_tokens(&second.refresh_token).await.is_ok(),
            "another session of the same user must keep refreshing"
        );

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Anonymous logout (no Bearer token, no cookie) must stay a 200
    /// cookie-clearing no-op: the optional-auth layer must not turn logout
    /// into an authenticated endpoint.
    #[tokio::test]
    async fn logout_without_credentials_still_succeeds() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-logout-anon-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(state.config.clone()),
        ));
        let app = logout_router()
            .with_state(state)
            .layer(axum::middleware::from_fn_with_state(
                auth_service,
                crate::api::middleware::auth::optional_auth_middleware,
            ));
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/logout")
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body, headers) = tdh::send_with_headers(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "anonymous logout must succeed, got {status} {}",
            String::from_utf8_lossy(&body)
        );
        let set_cookies: Vec<_> = headers.get_all(SET_COOKIE).iter().collect();
        assert!(
            set_cookies
                .iter()
                .any(|v| v.to_str().unwrap_or("").contains("ak_refresh_token=")),
            "anonymous logout must still clear the refresh cookie"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // local_login_gate — SSO local-login policy (issues #213 / #443)
    //
    // Full decision matrix: with no SSO providers everyone may log in
    // locally; with SSO enabled only a *verified* admin passes (break-glass
    // recovery for a misconfigured provider), and the legacy
    // ALLOW_LOCAL_ADMIN_LOGIN flag never broadens access for non-admins.
    // -----------------------------------------------------------------------

    #[test]
    fn test_local_login_gate_no_sso_allows_everyone() {
        // With no SSO, local login is allowed regardless of either flag,
        // including the opt-in strict break-glass toggle (#2018).
        for legacy in [false, true] {
            for strict in [false, true] {
                assert_eq!(
                    local_login_gate(false, true, legacy, strict),
                    LocalLoginGate::Allow
                );
                assert_eq!(
                    local_login_gate(false, false, legacy, strict),
                    LocalLoginGate::Allow
                );
            }
        }
    }

    #[test]
    fn test_local_login_gate_sso_admin_break_glass_allowed() {
        // Default (break-glass on): verified admin retains a recovery path,
        // with or without the legacy flag.
        assert_eq!(
            local_login_gate(true, true, false, false),
            LocalLoginGate::Allow
        );
        assert_eq!(
            local_login_gate(true, true, true, false),
            LocalLoginGate::Allow
        );
    }

    #[test]
    fn test_local_login_gate_sso_non_admin_rejected() {
        assert_eq!(
            local_login_gate(true, false, false, false),
            LocalLoginGate::RejectSso
        );
    }

    #[test]
    fn test_local_login_gate_legacy_flag_never_broadens_non_admins() {
        // Neither the legacy allow-local-admin flag nor the strict toggle
        // ever grants a non-admin a local login under SSO.
        for strict in [false, true] {
            assert_eq!(
                local_login_gate(true, false, true, strict),
                LocalLoginGate::RejectSso
            );
        }
    }

    #[test]
    fn test_local_login_gate_strict_disables_admin_break_glass() {
        // #2018 opt-in hardening: with SSO_DISABLE_ADMIN_BREAK_GLASS set, even
        // a verified admin is rejected while SSO is enabled. The strict toggle
        // takes precedence over the legacy allow-local-admin flag.
        assert_eq!(
            local_login_gate(true, true, false, true),
            LocalLoginGate::RejectSso
        );
        assert_eq!(
            local_login_gate(true, true, true, true),
            LocalLoginGate::RejectSso
        );
    }

    /// DB-backed: exercises the full SSO policy enforcement that the `login`
    /// handler delegates to — the enabled-provider lookup, the gate decision,
    /// and the reject-side audit — without standing up the bcrypt/authenticate
    /// path. Skips cleanly when no DATABASE_URL is configured (try_pool).
    #[tokio::test]
    async fn test_enforce_local_login_sso_policy_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // Serialize against other tests that seed enabled SSO providers
        // (e.g. the system-config local-login matrix, #2621) — the
        // enabled-provider lookup is a whole-database question.
        let _guard = tdh::sso_provider_serial_lock().await;
        let dir = std::env::temp_dir().join(format!("ph-sso-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let uid = Uuid::new_v4();
        let provider = format!("ph-test-ldap-{uid}");

        // No SSO providers enabled: local login is allowed for everyone and the
        // returned sso_enabled flag is false (no break-glass warning).
        let none = enforce_local_login_sso_policy(&state, uid, "alice", false).await;
        assert!(!none.expect("no-SSO non-admin must be allowed"));

        // Enable one LDAP provider. list_enabled_providers only reads id+name,
        // so the remaining columns can take their schema defaults.
        sqlx::query(
            "INSERT INTO ldap_configs (name, server_url, user_base_dn, is_enabled) \
             VALUES ($1, 'ldap://test.invalid', 'dc=test', true)",
        )
        .bind(&provider)
        .execute(&pool)
        .await
        .expect("seed enabled LDAP provider");

        // SSO enabled + non-admin -> rejected with the SSO message (and audited).
        let denied = enforce_local_login_sso_policy(&state, uid, "alice", false).await;
        assert!(
            matches!(denied, Err(AppError::Authentication(_))),
            "non-admin local login must be rejected when SSO is enabled: {denied:?}"
        );

        // SSO enabled + verified admin -> break-glass allowed; sso_enabled=true.
        let allowed = enforce_local_login_sso_policy(&state, uid, "admin", true).await;
        assert!(
            allowed.expect("admin break-glass must be allowed"),
            "admin must keep local login and observe sso_enabled=true"
        );

        let _ = sqlx::query("DELETE FROM ldap_configs WHERE name = $1")
            .bind(&provider)
            .execute(&pool)
            .await;
    }

    /// #2805, DB-backed: the whole point of the policy is what `POST /login`
    /// does with it. A covered user who has not enrolled must get an enrollment
    /// ticket instead of a session — and must NOT get a hard rejection, which
    /// is the shape that would lock an operator out. The same account under
    /// `disabled` gets an ordinary session, proving the default path is
    /// untouched.
    ///
    /// Uses `required_for_all` and a NON-admin account deliberately: the
    /// handler wiring under test is identical for both policies, the
    /// admin-vs-everyone split is exhaustively covered without a database by
    /// `services::totp_policy`, and seeding an extra active admin here would
    /// make `admin_security`'s global accessible-user count race.
    #[tokio::test]
    async fn test_login_diverts_unenrolled_user_into_enrollment_under_policy() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::to_bytes;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::sso_provider_serial_lock().await;

        let user_id = Uuid::new_v4();
        let username = format!("ph-2805-{user_id}");
        let password = "Correct!Horse9Battery";
        let hash = AuthService::hash_password(password).await.unwrap();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, is_active, \
             is_admin) VALUES ($1, $2, $3, $4, 'local', true, false)",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@example.test"))
        .bind(&hash)
        .execute(&pool)
        .await
        .expect("seed user");

        let dir = std::env::temp_dir().join(format!("ph-2805-{user_id}"));
        // The policy is pinned through config so this test does not contend
        // for the shared `system_settings` row.
        let enforcing =
            tdh::build_state_with(pool.clone(), dir.to_string_lossy().as_ref(), |cfg| {
                cfg.totp_policy = Some(totp_policy::TotpPolicy::RequiredForAll)
            });
        let permissive = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        // Same signing key the handler used, so the ticket below actually
        // validates -- `Config::test_config()` would mint a different secret.
        let enforcing_config = enforcing.config.clone();

        let req = || LoginRequest {
            username: username.clone(),
            password: password.to_string(),
        };

        // `None` pad budget: no login limiter in front of a direct call, so
        // the handler pads (the safe default, #3504).
        let gated = login(State(enforcing), HeaderMap::new(), None, Json(req())).await;
        let ungated = login(State(permissive), HeaderMap::new(), None, Json(req())).await;

        tdh::cleanup_user(&pool, user_id).await;

        // Enforcing: 200 with an enrollment ticket and no session material.
        let gated = gated.expect("a correct password must never be rejected by the policy");
        assert_eq!(gated.status(), StatusCode::OK);
        let body = to_bytes(gated.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["totp_enrollment_required"], true);
        assert!(body.get("totp_required").is_none());
        assert_eq!(body["access_token"], "");
        let ticket = body["totp_token"].as_str().expect("enrollment ticket");
        assert!(!ticket.is_empty());

        // And it really is an enrollment ticket, not a verification one.
        let svc = AuthService::new(pool.clone(), Arc::new(enforcing_config));
        assert!(svc.validate_totp_enrollment_token(ticket).is_ok());
        assert!(svc.validate_totp_pending_token(ticket).is_err());

        // Disabled (the default): an ordinary session, unchanged.
        let ungated = ungated.expect("login must succeed with the policy disabled");
        let body = to_bytes(ungated.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(body.get("totp_enrollment_required").is_none());
        assert!(
            !body["access_token"].as_str().unwrap_or("").is_empty(),
            "a session must be issued when the policy is disabled"
        );
    }

    // -----------------------------------------------------------------------
    // LoginRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_login_request_deserialize() {
        let json = r#"{"username": "admin", "password": "secret123"}"#;
        let req: LoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.username, "admin");
        assert_eq!(req.password, "secret123");
    }

    #[test]
    fn test_login_request_missing_field() {
        let json = r#"{"username": "admin"}"#;
        let result = serde_json::from_str::<LoginRequest>(json);
        assert!(result.is_err());
    }

    /// Regression (#1783 LOW): POST /auth/login with a missing required field
    /// must surface as HTTP 400 + `{"code":"VALIDATION_ERROR"}`, not Axum's
    /// stock 422 + plain-text body. The login handler now extracts via the
    /// custom `crate::api::extractors::Json`; this exercises that exact path
    /// for the `LoginRequest` shape (missing `username`).
    #[tokio::test]
    async fn test_login_missing_username_returns_400_validation_error() {
        use axum::body::Body;
        use axum::extract::FromRequest;
        use axum::http::{header, Request, StatusCode};
        use axum::response::IntoResponse;

        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            // Value is irrelevant — this test only checks that a MISSING
            // `username` is rejected. Kept low-entropy so secret scanners
            // (GitGuardian) don't flag it as a credential.
            .body(Body::from(r#"{"password": "placeholder"}"#))
            .unwrap();

        // `Json` here is the custom extractor (imported at module top).
        let result = Json::<LoginRequest>::from_request(req, &()).await;
        let err = result.expect_err("missing username must be rejected");
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body_bytes = axum::body::to_bytes(response.into_body(), 65_536)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body["code"], "VALIDATION_ERROR");
        assert!(body["message"].is_string());
    }

    #[test]
    fn test_login_request_empty_strings() {
        let json = r#"{"username": "", "password": ""}"#;
        let req: LoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.username, "");
        assert_eq!(req.password, "");
    }

    // -----------------------------------------------------------------------
    // LoginResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_login_response_serialize_without_totp() {
        let resp = LoginResponse {
            access_token: "access123".to_string(),
            refresh_token: "refresh456".to_string(),
            expires_in: 3600,
            token_type: "Bearer".to_string(),
            must_change_password: false,
            totp_required: None,
            totp_enrollment_required: None,
            totp_token: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["access_token"], "access123");
        assert_eq!(json["refresh_token"], "refresh456");
        assert_eq!(json["expires_in"], 3600);
        assert_eq!(json["token_type"], "Bearer");
        assert_eq!(json["must_change_password"], false);
        // totp_required and totp_token should be absent (skip_serializing_if)
        assert!(json.get("totp_required").is_none());
        assert!(json.get("totp_token").is_none());
    }

    #[test]
    fn test_login_response_serialize_with_totp() {
        let resp = LoginResponse {
            access_token: "".to_string(),
            refresh_token: "".to_string(),
            expires_in: 3600,
            token_type: "Bearer".to_string(),
            must_change_password: false,
            totp_required: Some(true),
            totp_enrollment_required: None,
            totp_token: Some("pending-token-123".to_string()),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["totp_required"], true);
        assert_eq!(json["totp_token"], "pending-token-123");
    }

    #[test]
    fn test_login_response_serialize_totp_not_required() {
        let resp = LoginResponse {
            access_token: "tok".to_string(),
            refresh_token: "ref".to_string(),
            expires_in: 1800,
            token_type: "Bearer".to_string(),
            must_change_password: true,
            totp_required: Some(false),
            totp_enrollment_required: None,
            totp_token: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["must_change_password"], true);
        assert_eq!(json["totp_required"], false);
        assert!(json.get("totp_token").is_none());
        // #2805: absent unless the enforcement policy diverted this login.
        assert!(json.get("totp_enrollment_required").is_none());
    }

    /// #2805: an enrollment-required login must be unambiguous — no session
    /// material, `totp_enrollment_required` set, and `totp_required` absent so a
    /// client cannot mistake it for the ordinary 2FA challenge.
    #[test]
    fn test_login_response_serialize_enrollment_required() {
        let resp = LoginResponse {
            access_token: String::new(),
            refresh_token: String::new(),
            expires_in: 1800,
            token_type: "Bearer".to_string(),
            must_change_password: false,
            totp_required: None,
            totp_enrollment_required: Some(true),
            totp_token: Some("enroll-ticket".to_string()),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["totp_enrollment_required"], true);
        assert!(json.get("totp_required").is_none());
        assert_eq!(json["totp_token"], "enroll-ticket");
        assert_eq!(json["access_token"], "");
        assert_eq!(json["refresh_token"], "");
    }

    // -----------------------------------------------------------------------
    // RefreshTokenRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_refresh_token_request_with_token() {
        let json = r#"{"refresh_token": "some_token"}"#;
        let req: RefreshTokenRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.refresh_token, Some("some_token".to_string()));
    }

    #[test]
    fn test_refresh_token_request_without_token() {
        let json = r#"{}"#;
        let req: RefreshTokenRequest = serde_json::from_str(json).unwrap();
        assert!(req.refresh_token.is_none());
    }

    #[test]
    fn test_refresh_token_request_null_token() {
        let json = r#"{"refresh_token": null}"#;
        let req: RefreshTokenRequest = serde_json::from_str(json).unwrap();
        assert!(req.refresh_token.is_none());
    }

    // -----------------------------------------------------------------------
    // UserResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_user_response_serialize() {
        let id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let resp = UserResponse {
            id,
            username: "testuser".to_string(),
            email: "test@example.com".to_string(),
            display_name: Some("Test User".to_string()),
            is_admin: true,
            totp_enabled: false,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["id"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(json["username"], "testuser");
        assert_eq!(json["email"], "test@example.com");
        assert_eq!(json["display_name"], "Test User");
        assert_eq!(json["is_admin"], true);
        assert_eq!(json["totp_enabled"], false);
    }

    #[test]
    fn test_user_response_serialize_no_display_name() {
        let id = Uuid::new_v4();
        let resp = UserResponse {
            id,
            username: "user".to_string(),
            email: "user@test.com".to_string(),
            display_name: None,
            is_admin: false,
            totp_enabled: true,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json["display_name"].is_null());
        assert_eq!(json["totp_enabled"], true);
    }

    // -----------------------------------------------------------------------
    // CreateApiTokenRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_api_token_request() {
        let json = r#"{"name": "deploy-key", "scopes": ["read", "write"], "expires_in_days": 30}"#;
        let req: CreateApiTokenRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, "deploy-key");
        assert_eq!(req.scopes, vec!["read", "write"]);
        assert_eq!(req.expires_in_days, Some(30));
    }

    #[test]
    fn test_create_api_token_request_no_expiry() {
        let json = r#"{"name": "permanent", "scopes": []}"#;
        let req: CreateApiTokenRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, "permanent");
        assert!(req.scopes.is_empty());
        assert!(req.expires_in_days.is_none());
    }

    // -----------------------------------------------------------------------
    // CreateApiTokenResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_api_token_response_serialize() {
        let id = Uuid::new_v4();
        let resp = CreateApiTokenResponse {
            id,
            token: "ak_token_abc123".to_string(),
            name: "ci-key".to_string(),
            expires_at: None,
            policy_applied: false,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["token"], "ak_token_abc123");
        assert_eq!(json["name"], "ci-key");
        assert!(json.get("id").is_some());
    }

    // -----------------------------------------------------------------------
    // SetupStatusResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_setup_status_response_serialize() {
        let resp = SetupStatusResponse {
            setup_required: true,
            setup_password_hint: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["setup_required"], true);
        // When no hint is configured the field is omitted entirely, so the web
        // UI falls back to its built-in default instruction (#2802).
        assert!(json.get("setup_password_hint").is_none());
    }

    #[test]
    fn test_setup_status_response_serialize_not_required() {
        let resp = SetupStatusResponse {
            setup_required: false,
            setup_password_hint: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["setup_required"], false);
    }

    #[test]
    fn test_setup_status_response_serialize_with_hint() {
        // Issue #2802: an operator-configured hint is serialized verbatim so
        // the setup screen can render a deployment-appropriate instruction.
        let resp = SetupStatusResponse {
            setup_required: true,
            setup_password_hint: Some(
                "kubectl exec deploy/artifact-keeper -- cat /data/storage/admin.password".into(),
            ),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["setup_required"], true);
        assert_eq!(
            json["setup_password_hint"],
            "kubectl exec deploy/artifact-keeper -- cat /data/storage/admin.password"
        );
    }

    // -----------------------------------------------------------------------
    // extract_cookie
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_cookie_found() {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            "ak_access_token=abc123; ak_refresh_token=xyz"
                .parse()
                .unwrap(),
        );
        let result = extract_cookie(&headers, "ak_access_token");
        assert_eq!(result, Some("abc123"));
    }

    #[test]
    fn test_extract_cookie_second_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            "ak_access_token=abc; ak_refresh_token=xyz789"
                .parse()
                .unwrap(),
        );
        let result = extract_cookie(&headers, "ak_refresh_token");
        assert_eq!(result, Some("xyz789"));
    }

    #[test]
    fn test_extract_cookie_not_found() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "other_cookie=value".parse().unwrap());
        let result = extract_cookie(&headers, "ak_access_token");
        assert!(result.is_none());
    }

    /// #6505: a completed sign-in sets the auth cookies and removes an
    /// earlier OIDC logout hint; only such a response can take a new hint.
    #[test]
    fn signed_in_cookies_remove_the_logout_hint_and_only_they_take_a_new_one_6505() {
        let lines = |headers: &HeaderMap| -> Vec<String> {
            headers
                .get_all(SET_COOKIE)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        };
        let mut headers = HeaderMap::new();
        set_signed_in_cookies(&mut headers, "acc", "ref", 1800, true);
        let cookies = lines(&headers);
        assert_eq!(cookies.len(), 3, "{cookies:?}");
        assert!(cookies[0].starts_with("ak_access_token=acc;"));
        assert!(cookies[1].starts_with("ak_refresh_token=ref;"));
        assert_eq!(
            cookies[2],
            "ak_oidc_logout_hint=; HttpOnly; Secure; SameSite=Strict; \
             Path=/api/v1/auth/logout; Max-Age=0"
        );

        let hint = oidc_logout_hint_cookie("aGVhZA.cGF5bG9hZA.c2ln", true).expect("hint");
        assert!(replace_oidc_logout_hint(&mut headers, hint.clone()));
        let cookies = lines(&headers);
        assert_eq!(cookies.len(), 3, "{cookies:?}");
        assert_eq!(
            cookies
                .iter()
                .filter(|c| c.starts_with("ak_oidc_logout_hint="))
                .count(),
            1,
            "{cookies:?}"
        );
        assert_eq!(cookies[2], hint.to_str().unwrap());

        // No session issued (a TOTP challenge): no hint is added.
        let mut challenge = HeaderMap::new();
        assert!(!replace_oidc_logout_hint(&mut challenge, hint));
        assert_eq!(challenge.get_all(SET_COOKIE).iter().count(), 0);

        // A refresh keeps the hint: it sets the auth cookies only.
        let mut refresh = HeaderMap::new();
        set_auth_cookies(&mut refresh, "acc", "ref", 1800, true);
        assert!(lines(&refresh)
            .iter()
            .all(|c| !c.starts_with("ak_oidc_logout_hint=")));
    }

    #[test]
    fn test_extract_cookie_no_cookie_header() {
        let headers = HeaderMap::new();
        let result = extract_cookie(&headers, "ak_access_token");
        assert!(result.is_none());
    }

    #[test]
    fn test_extract_cookie_empty_value() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "ak_access_token=".parse().unwrap());
        let result = extract_cookie(&headers, "ak_access_token");
        assert_eq!(result, Some(""));
    }

    #[test]
    fn test_extract_cookie_with_spaces() {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            "  ak_access_token=spaced ; other=val ".parse().unwrap(),
        );
        let result = extract_cookie(&headers, "ak_access_token");
        assert_eq!(result, Some("spaced"));
    }

    // -----------------------------------------------------------------------
    // set_auth_cookies
    // -----------------------------------------------------------------------

    #[test]
    fn test_set_auth_cookies_adds_two_cookies() {
        let mut headers = HeaderMap::new();
        set_auth_cookies(&mut headers, "access_tok", "refresh_tok", 3600, false);
        let cookies: Vec<_> = headers.get_all(SET_COOKIE).iter().collect();
        assert_eq!(cookies.len(), 2);
    }

    #[test]
    fn test_set_auth_cookies_access_token_format() {
        let mut headers = HeaderMap::new();
        set_auth_cookies(&mut headers, "myaccess", "myrefresh", 3600, false);
        let cookies: Vec<_> = headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        let access_cookie = cookies
            .iter()
            .find(|c| c.contains("ak_access_token="))
            .unwrap();
        assert!(access_cookie.contains("ak_access_token=myaccess"));
        assert!(access_cookie.contains("HttpOnly"));
        assert!(access_cookie.contains("SameSite=Strict"));
        assert!(access_cookie.contains("Path=/"));
        assert!(access_cookie.contains("Max-Age=3600"));
    }

    #[test]
    fn test_set_auth_cookies_refresh_token_path() {
        let mut headers = HeaderMap::new();
        set_auth_cookies(&mut headers, "acc", "ref", 1800, false);
        let cookies: Vec<_> = headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        let refresh_cookie = cookies
            .iter()
            .find(|c| c.contains("ak_refresh_token="))
            .unwrap();
        assert!(refresh_cookie.contains("ak_refresh_token=ref"));
        assert!(refresh_cookie.contains("Path=/api/v1/auth/refresh"));
        // 7 days in seconds
        assert!(refresh_cookie.contains("Max-Age=604800"));
    }

    // -----------------------------------------------------------------------
    // secure_flag / cookie Secure gating (#2233 + X-Forwarded-Proto follow-up)
    //
    // The `Secure` attribute is emitted when NOT in `development` AND either
    // `AK_ENFORCE_HTTPS` is truthy (static override) OR the per-request
    // `client_is_https` signal (from `X-Forwarded-Proto: https`) is set. This
    // keeps a default plain-HTTP deployment logged in while auto-hardening
    // cookies behind a TLS-terminating proxy. Env is process-global, so the
    // env-dependent tests serialize on a local mutex and set-and-restore
    // ENVIRONMENT + AK_ENFORCE_HTTPS around each case.
    // -----------------------------------------------------------------------

    /// Serializes env-dependent secure_flag tests (env is process-global).
    static SECURE_FLAG_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Set-and-restore helper: applies the given ENVIRONMENT / AK_ENFORCE_HTTPS
    /// values (None = unset), runs `f`, then restores the prior values.
    fn with_secure_env(environment: Option<&str>, enforce_https: Option<&str>, f: impl FnOnce()) {
        let _guard = SECURE_FLAG_ENV_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_env = std::env::var("ENVIRONMENT").ok();
        let prev_https = std::env::var("AK_ENFORCE_HTTPS").ok();
        let apply = |key: &str, val: Option<&str>| match val {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        };
        apply("ENVIRONMENT", environment);
        apply("AK_ENFORCE_HTTPS", enforce_https);

        f();

        apply("ENVIRONMENT", prev_env.as_deref());
        apply("AK_ENFORCE_HTTPS", prev_https.as_deref());
    }

    #[test]
    fn test_secure_flag_default_no_env_is_not_secure() {
        // Default HTTP-safe deployment: neither flag set (and a realistic
        // non-development ENVIRONMENT) must NOT emit Secure, so the browser
        // resends the cookie over plain HTTP.
        with_secure_env(None, None, || {
            assert_eq!(secure_flag(false), "");
        });
        with_secure_env(Some("production"), None, || {
            assert_eq!(secure_flag(false), "");
        });
    }

    #[test]
    fn test_secure_flag_enforce_https_enables_secure() {
        for truthy in ["true", "TRUE", "1"] {
            with_secure_env(Some("production"), Some(truthy), || {
                assert_eq!(
                    secure_flag(false),
                    " Secure;",
                    "AK_ENFORCE_HTTPS={truthy} must enable Secure"
                );
            });
        }
    }

    #[test]
    fn test_secure_flag_development_never_secure() {
        // Development stays non-Secure even if HTTPS enforcement is requested
        // (localhost HTTP), preserving backwards-compatible dev behavior.
        with_secure_env(Some("development"), None, || {
            assert_eq!(secure_flag(false), "");
        });
        with_secure_env(Some("development"), Some("true"), || {
            assert_eq!(secure_flag(false), "");
        });
    }

    #[test]
    fn test_secure_flag_falsey_values_not_secure() {
        for falsey in ["false", "0", "", "no"] {
            with_secure_env(Some("production"), Some(falsey), || {
                assert_eq!(
                    secure_flag(false),
                    "",
                    "AK_ENFORCE_HTTPS={falsey} must not enable Secure"
                );
            });
        }
    }

    /// Source-level drift guard for the SameSite half of the CSRF contract
    /// (#3065).
    ///
    /// `SameSite=Strict` on the session cookies is the *primary* CSRF
    /// mitigation — the `X-Requested-With` requirement in
    /// `middleware::auth::violates_csrf_contract` is only the second layer.
    /// The behavioural tests above cover `set_auth_cookies` /
    /// `clear_auth_cookies`, but they cannot see a *new* call site that builds
    /// its own `Set-Cookie` string (an SSO or session handler, say). So every
    /// `.rs` file in the backend is scanned instead of a hardcoded list, the
    /// way `config.rs` scans every compose file rather than the one that
    /// happened to break.
    ///
    /// A cookie-shaped literal is one that names a session cookie and sets a
    /// `Path`; each must pin SameSite to `Strict` or `Lax`, and none may use
    /// `SameSite=None` (which would send the cookie cross-site and reopen the
    /// hole outright).
    #[test]
    fn every_session_cookie_literal_pins_samesite() {
        let backend_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut checked = 0usize;

        for path in rust_sources(&backend_src) {
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            for line in source.lines() {
                let is_cookie_literal = (line.contains("ak_access_token=")
                    || line.contains("ak_refresh_token="))
                    && line.contains("Path=");
                if !is_cookie_literal {
                    continue;
                }
                checked += 1;
                assert!(
                    !line.contains("SameSite=None"),
                    "{}: a session cookie must never be SameSite=None: {}",
                    path.display(),
                    line.trim()
                );
                assert!(
                    line.contains("SameSite=Strict") || line.contains("SameSite=Lax"),
                    "{}: session cookie literal is missing a SameSite attribute: {}",
                    path.display(),
                    line.trim()
                );
                assert!(
                    line.contains("HttpOnly"),
                    "{}: session cookie literal is missing HttpOnly: {}",
                    path.display(),
                    line.trim()
                );
            }
        }

        assert!(
            checked >= 4,
            "expected to find the set/clear literals for both cookies, found {checked} \
             — the scan stopped matching and would silently pass"
        );
    }

    /// Every `.rs` file under `dir`, recursively. Test-only.
    fn rust_sources(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            let entries = std::fs::read_dir(&current)
                .unwrap_or_else(|e| panic!("read {}: {e}", current.display()));
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        out
    }

    #[test]
    fn test_set_auth_cookies_secure_gated_by_enforce_https() {
        // End-to-end through set_auth_cookies: HttpOnly + SameSite=Strict are
        // always present; Secure follows the AK_ENFORCE_HTTPS toggle.
        with_secure_env(Some("production"), None, || {
            let mut headers = HeaderMap::new();
            set_auth_cookies(&mut headers, "a", "r", 3600, false);
            for v in headers.get_all(SET_COOKIE).iter() {
                let c = v.to_str().unwrap();
                assert!(c.contains("HttpOnly"), "HttpOnly must be present: {c}");
                assert!(
                    c.contains("SameSite=Strict"),
                    "SameSite=Strict must be present: {c}"
                );
                assert!(
                    !c.contains("Secure"),
                    "default deploy must be non-Secure: {c}"
                );
            }
        });
        with_secure_env(Some("production"), Some("true"), || {
            let mut headers = HeaderMap::new();
            set_auth_cookies(&mut headers, "a", "r", 3600, false);
            for v in headers.get_all(SET_COOKIE).iter() {
                let c = v.to_str().unwrap();
                assert!(c.contains("HttpOnly"), "HttpOnly must be present: {c}");
                assert!(
                    c.contains("SameSite=Strict"),
                    "SameSite=Strict must be present: {c}"
                );
                assert!(
                    c.contains("Secure"),
                    "AK_ENFORCE_HTTPS=true must be Secure: {c}"
                );
            }
        });
    }

    // -----------------------------------------------------------------------
    // X-Forwarded-Proto auto-detection (follow-up to #2233)
    // -----------------------------------------------------------------------

    #[test]
    fn test_secure_flag_forwarded_https_enables_secure_without_flag() {
        // Behind a TLS-terminating proxy (X-Forwarded-Proto: https) the cookie
        // is Secure even when AK_ENFORCE_HTTPS is unset.
        with_secure_env(Some("production"), None, || {
            assert_eq!(
                secure_flag(true),
                " Secure;",
                "X-Forwarded-Proto: https must enable Secure without the flag"
            );
        });
    }

    #[test]
    fn test_secure_flag_no_forwarded_no_flag_is_not_secure() {
        // Plain HTTP: no X-Forwarded-Proto and no flag stays non-Secure so the
        // browser resends the cookie over HTTP.
        with_secure_env(Some("production"), None, || {
            assert_eq!(secure_flag(false), "");
        });
    }

    #[test]
    fn test_secure_flag_enforce_https_overrides_missing_forwarded() {
        // AK_ENFORCE_HTTPS=true forces Secure regardless of the per-request
        // scheme (for proxies that terminate TLS but don't set the header).
        with_secure_env(Some("production"), Some("true"), || {
            assert_eq!(secure_flag(false), " Secure;");
            assert_eq!(secure_flag(true), " Secure;");
        });
    }

    #[test]
    fn test_secure_flag_development_never_secure_even_with_forwarded_https() {
        // Development stays non-Secure even when the client is HTTPS, so local
        // dev over localhost keeps working.
        with_secure_env(Some("development"), None, || {
            assert_eq!(secure_flag(true), "");
        });
        with_secure_env(Some("development"), Some("true"), || {
            assert_eq!(secure_flag(true), "");
        });
    }

    #[test]
    fn test_set_auth_cookies_secure_follows_forwarded_proto() {
        // End-to-end through set_auth_cookies: client_is_https=true yields
        // Secure (no flag needed); false yields non-Secure. HttpOnly +
        // SameSite=Strict are always present in both cases.
        with_secure_env(Some("production"), None, || {
            let mut secure_headers = HeaderMap::new();
            set_auth_cookies(&mut secure_headers, "a", "r", 3600, true);
            for v in secure_headers.get_all(SET_COOKIE).iter() {
                let c = v.to_str().unwrap();
                assert!(c.contains("HttpOnly"), "HttpOnly must be present: {c}");
                assert!(
                    c.contains("SameSite=Strict"),
                    "SameSite=Strict must be present: {c}"
                );
                assert!(
                    c.contains("Secure"),
                    "X-Forwarded-Proto: https must be Secure: {c}"
                );
            }

            let mut plain_headers = HeaderMap::new();
            set_auth_cookies(&mut plain_headers, "a", "r", 3600, false);
            for v in plain_headers.get_all(SET_COOKIE).iter() {
                let c = v.to_str().unwrap();
                assert!(c.contains("HttpOnly"), "HttpOnly must be present: {c}");
                assert!(
                    c.contains("SameSite=Strict"),
                    "SameSite=Strict must be present: {c}"
                );
                assert!(!c.contains("Secure"), "plain HTTP must be non-Secure: {c}");
            }
        });
    }

    // -----------------------------------------------------------------------
    // clear_auth_cookies
    // -----------------------------------------------------------------------

    #[test]
    fn test_clear_auth_cookies_sets_max_age_zero() {
        let mut headers = HeaderMap::new();
        clear_auth_cookies(&mut headers, false);
        let cookies: Vec<_> = headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(cookies.len(), 2);
        for cookie in &cookies {
            assert!(
                cookie.contains("Max-Age=0"),
                "Cookie should have Max-Age=0: {}",
                cookie
            );
        }
    }

    #[test]
    fn test_clear_auth_cookies_empties_values() {
        let mut headers = HeaderMap::new();
        clear_auth_cookies(&mut headers, false);
        let cookies: Vec<_> = headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        let access = cookies
            .iter()
            .find(|c| c.starts_with("ak_access_token="))
            .unwrap();
        assert!(access.starts_with("ak_access_token=;"));
    }

    // -----------------------------------------------------------------------
    // CreateTicketRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_ticket_request_with_resource_path() {
        let json = r#"{"purpose": "download", "resource_path": "/artifacts/mylib/1.0.jar"}"#;
        let req: CreateTicketRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.purpose, "download");
        assert_eq!(
            req.resource_path,
            Some("/artifacts/mylib/1.0.jar".to_string())
        );
    }

    #[test]
    fn test_create_ticket_request_without_resource_path() {
        let json = r#"{"purpose": "stream"}"#;
        let req: CreateTicketRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.purpose, "stream");
        assert!(req.resource_path.is_none());
    }

    // -----------------------------------------------------------------------
    // TicketResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_ticket_response_serialize() {
        let resp = TicketResponse {
            ticket: "ticket_abc123".to_string(),
            expires_in: 30,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["ticket"], "ticket_abc123");
        assert_eq!(json["expires_in"], 30);
    }

    // -----------------------------------------------------------------------
    // validate_and_normalize_resource_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_path_rejects_empty() {
        assert!(validate_and_normalize_resource_path("").is_err());
    }

    #[test]
    fn test_validate_path_rejects_relative() {
        assert!(validate_and_normalize_resource_path("foo/bar").is_err());
        assert!(validate_and_normalize_resource_path("./foo").is_err());
    }

    #[test]
    fn test_validate_path_rejects_traversal() {
        assert!(validate_and_normalize_resource_path("/foo/../bar").is_err());
        assert!(validate_and_normalize_resource_path("/..").is_err());
        assert!(validate_and_normalize_resource_path("/a/b/..").is_err());
    }

    #[test]
    fn test_validate_path_rejects_dot_segments() {
        assert!(validate_and_normalize_resource_path("/a/./b").is_err());
        assert!(validate_and_normalize_resource_path("/.").is_err());
    }

    #[test]
    fn test_validate_path_rejects_encoded_slash() {
        assert!(validate_and_normalize_resource_path("/foo%2Fbar").is_err());
        assert!(validate_and_normalize_resource_path("/foo%2fbar").is_err());
    }

    #[test]
    fn test_validate_path_rejects_encoded_backslash() {
        assert!(validate_and_normalize_resource_path("/foo%5Cbar").is_err());
        assert!(validate_and_normalize_resource_path("/foo%5cbar").is_err());
    }

    #[test]
    fn test_validate_path_rejects_double_encoding() {
        // %25 is encoded `%`, blocking double-encoded sequences like %252F.
        assert!(validate_and_normalize_resource_path("/foo%252Fbar").is_err());
    }

    #[test]
    fn test_validate_path_rejects_null_byte() {
        assert!(validate_and_normalize_resource_path("/foo%00bar").is_err());
        assert!(validate_and_normalize_resource_path("/foo\0bar").is_err());
    }

    #[test]
    fn test_validate_path_rejects_whitespace_and_control() {
        assert!(validate_and_normalize_resource_path("/foo bar").is_err());
        assert!(validate_and_normalize_resource_path("/foo\tbar").is_err());
        assert!(validate_and_normalize_resource_path("/foo\nbar").is_err());
    }

    #[test]
    fn test_validate_path_collapses_repeated_slashes() {
        let got = validate_and_normalize_resource_path("/foo//bar///baz").unwrap();
        assert_eq!(got, "/foo/bar/baz");
    }

    #[test]
    fn test_validate_path_strips_trailing_slash() {
        let got = validate_and_normalize_resource_path("/api/v1/repositories/foo/").unwrap();
        assert_eq!(got, "/api/v1/repositories/foo");
    }

    #[test]
    fn test_validate_path_root_is_preserved() {
        // Bare `/` is unusual but harmless: it normalizes to `/` and the
        // consumer's exact-equality check will require an actual root request.
        let got = validate_and_normalize_resource_path("/").unwrap();
        assert_eq!(got, "/");
    }

    #[test]
    fn test_validate_path_passthrough_simple_case() {
        let got =
            validate_and_normalize_resource_path("/api/v1/repositories/foo/blob.tar.gz").unwrap();
        assert_eq!(got, "/api/v1/repositories/foo/blob.tar.gz");
    }

    #[test]
    fn test_validate_path_lowercases_pypi_package() {
        // PyPI handler lowercases the package name segment, so the bound path
        // must be lowercased at mint time or no client request will match.
        let got = validate_and_normalize_resource_path("/pypi/myrepo/Django/").unwrap();
        assert_eq!(got, "/pypi/myrepo/django");
    }

    #[test]
    fn test_validate_path_lowercases_nuget_package() {
        let got = validate_and_normalize_resource_path("/nuget/myrepo/Newtonsoft.Json/").unwrap();
        assert_eq!(got, "/nuget/myrepo/newtonsoft.json");
    }

    #[test]
    fn test_validate_path_lowercases_go_module() {
        let got =
            validate_and_normalize_resource_path("/go/myrepo/Github.com/Foo/Bar/@v/list").unwrap();
        // segments[2] is lowercased; deeper path retained verbatim.
        assert_eq!(got, "/go/myrepo/github.com/Foo/Bar/@v/list");
    }

    #[test]
    fn test_validate_path_does_not_lowercase_non_case_folding_format() {
        // Maven and npm preserve case (Java packages and scoped npm names).
        let got = validate_and_normalize_resource_path("/maven/myrepo/Com/Acme/Foo").unwrap();
        assert_eq!(got, "/maven/myrepo/Com/Acme/Foo");
    }

    #[test]
    fn test_validate_path_does_not_lowercase_when_too_short() {
        // Without a package-name segment (segments < 3), the lowercase rule
        // does not apply.
        let got = validate_and_normalize_resource_path("/pypi/Mixed-Case-Repo").unwrap();
        // Leaves repo segment alone; pypi-format check needs len >= 3.
        assert_eq!(got, "/pypi/Mixed-Case-Repo");
    }

    // -----------------------------------------------------------------------
    // #3504: the one line joining the login rate limiter's per-IP pad budget
    // to the service's `TimingPad` lives in the `login` handler. Nothing else
    // exercises it — the service tests pass an explicit `TimingPad` and the
    // middleware tests use a stub handler — so hardcoding either value there
    // (i.e. silently deleting the timing fix on the only surface it protects)
    // passed the whole suite. This drives the real `login_router()` behind the
    // real middleware and counts bcrypt verifies.
    // -----------------------------------------------------------------------

    /// Build the real login route behind the real login limiter, with the
    /// #3504 per-IP pad budget set to `failed_per_ip` and every other bucket
    /// left generous.
    #[cfg(test)]
    fn login_app_with_pad_budget(state: SharedState, failed_per_ip: u32) -> Router {
        use crate::api::middleware::rate_limit::{
            login_rate_limit_middleware, LoginRateLimitState, RateLimitExemptions, RateLimitState,
            RateLimiter,
        };
        let limiter_state = LoginRateLimitState {
            inner: RateLimitState {
                limiter: Arc::new(RateLimiter::new(10_000, 60)),
                exemptions: Arc::new(RateLimitExemptions::new(Vec::new(), false)),
                enabled: true,
                trusted_proxies: Arc::new(Vec::new()),
            },
            backstop: Arc::new(RateLimiter::new(10_000, 60)),
            failed_by_ip: Arc::new(RateLimiter::new(failed_per_ip, 60)),
            audit: None,
        };
        login_router()
            .with_state(state)
            .layer(axum::middleware::from_fn_with_state(
                limiter_state,
                login_rate_limit_middleware,
            ))
    }

    /// POST one login for a username that exists in no deployment, and return
    /// `(status, bcrypt verifies it cost)`.
    #[cfg(test)]
    async fn login_unknown_user_counting_bcrypt(app: &Router, username: &str) -> (StatusCode, u64) {
        use crate::services::auth_service::bcrypt_verify_counter;
        use std::sync::atomic::Ordering;
        use tower::ServiceExt;

        let before = bcrypt_verify_counter().load(Ordering::Relaxed);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header("X-Forwarded-For", "203.0.113.9")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(format!(
                        r#"{{"username":"{username}","password":"x"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let after = bcrypt_verify_counter().load(Ordering::Relaxed);
        (status, after - before)
    }

    /// Within budget the login endpoint pads a hashless rejection; once the
    /// budget is spent the identical request must not pad. Hardcoding either
    /// `TimingPad::On` or `TimingPad::Off` in the handler fails one half.
    ///
    /// Relies on `cargo nextest`'s process-per-test isolation (the bcrypt
    /// counter is a process-global), which CI and `CLAUDE.md` both mandate.
    #[tokio::test]
    async fn test_login_handler_maps_the_per_ip_pad_budget_to_the_timing_pad() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-3504-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool, dir.to_string_lossy().as_ref());

        // Budget of 2: the first two rejections are padded, and each 401
        // charges the source IP, so the third finds the budget spent.
        const BUDGET: u32 = 2;
        let app = login_app_with_pad_budget(state, BUDGET);

        for i in 0..BUDGET {
            let (status, verifies) =
                login_unknown_user_counting_bcrypt(&app, &format!("ph-ghost-{}", Uuid::new_v4()))
                    .await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "attempt {i} must be rejected, never shed"
            );
            assert_eq!(
                verifies, 1,
                "attempt {i} is within the pad budget, so an unknown username \
                 must still cost one bcrypt verify (#3504)"
            );
        }

        let (status, verifies) =
            login_unknown_user_counting_bcrypt(&app, &format!("ph-ghost-{}", Uuid::new_v4())).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a spent pad budget must never shed the request"
        );
        assert_eq!(
            verifies, 0,
            "past the pad budget the handler must pass TimingPad::Off, so an \
             unknown username costs no bcrypt (#3504)"
        );
    }

    /// #4676: a rejected login is counted in `ak_auth_failures_total` on the
    /// `api` surface, bucketed by the reason its audit row records.
    #[test]
    fn test_login_rejection_is_counted_by_reason_4676() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::metrics_service::capture_counters_async;
        let (ran, counted) = capture_counters_async(|| async {
            let Some(pool) = tdh::try_pool().await else {
                return false;
            };
            let dir = std::env::temp_dir().join(format!("ph-4676-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool, dir.to_string_lossy().as_ref());
            let app = login_app_with_pad_budget(state, 10_000);
            let (status, _) =
                login_unknown_user_counting_bcrypt(&app, &format!("ph-ghost-{}", Uuid::new_v4()))
                    .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            true
        });
        if !ran {
            return;
        }
        assert_eq!(
            counted.get(
                "ak_auth_failures_total",
                &[("surface", "api"), ("reason", "unknown_user")]
            ),
            1
        );
        assert_eq!(counted.get("ak_auth_failures_total", &[]), 1);
    }

    // -----------------------------------------------------------------------
    // #3888: the LOGIN audit row must carry the client IP, resolved under the
    // trusted-proxy policy (TCP peer authoritative; XFF believed only from a
    // trusted proxy). Drives the real `login_router()` behind the real
    // `client_ip_context_middleware` and reads the row back.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn login_audit_row_carries_the_request_client_ip() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-3888-{}", Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let (user_id, username) = tdh::create_user(&pool).await;
        // No password-shaped literal in source: secret scanners flag any
        // hardcoded credential-looking string, so the fixture password is
        // assembled at runtime.
        let test_password = ["real", "test", "password"].join("-");
        let pwd_hash = bcrypt::hash(&test_password, 4).expect("bcrypt hash");
        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(&pwd_hash)
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("seed password hash");

        let app = login_router()
            .with_state(state)
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(crate::api::middleware::client_ip::ClientIpConfig {
                    trusted_proxies: Vec::new(),
                    xff_trusted_for_authz: false,
                }),
                crate::api::middleware::client_ip::client_ip_context_middleware,
            ));

        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/login")
            .header("content-type", "application/json")
            // A spoofed XFF from an UNTRUSTED peer must be ignored: the row
            // must carry the real TCP peer, never the header.
            .header("X-Forwarded-For", "192.0.2.1")
            .body(axum::body::Body::from(format!(
                r#"{{"username":"{username}","password":"{test_password}"}}"#
            )))
            .unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "203.0.113.77:5555".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "login must succeed");

        // `audit_auth` awaits the INSERT inline, so the row is durable by the
        // time the response is out — no polling needed.
        let ip: Option<String> = sqlx::query_scalar(
            "SELECT ip_address FROM audit_log \
             WHERE user_id = $1 AND action = 'LOGIN' ORDER BY created_at DESC LIMIT 1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("read back the LOGIN audit row");
        assert_eq!(
            ip.as_deref(),
            Some("203.0.113.77"),
            "the LOGIN audit row must carry the trusted-proxy-resolved client IP (#3888)"
        );

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_validate_path_does_not_lowercase_repo_key() {
        // Repo keys are validated as lowercase at creation, but a minter
        // could still pass uppercase. We deliberately do NOT lowercase here:
        // the repo key segment is segment 1 and the format-specific rule
        // touches only segment 2 (the package name).
        let got = validate_and_normalize_resource_path("/pypi/MyRepo/Django").unwrap();
        assert_eq!(got, "/pypi/MyRepo/django");
    }
}

// ---------------------------------------------------------------------------
// Admin-only token-scope enforcement tests (auth::create_api_token)
//
// Sibling of `users::admin_scope_policy_tests` and the repo-tokens
// endpoint tests. The same policy must apply to
// `POST /api/v1/auth/tokens`, otherwise any logged-in user can pivot
// here to mint a token with `*` / `admin` / `delete:artifacts` /
// `delete:repositories` / `write:users` and bypass every scope-only
// authorization gate.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod admin_scope_policy_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::audit_service::api_token_audit_entry;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use axum::Extension as AxumExtension;
    use serde_json::json;

    /// Build the auth router with a bare `Extension<AuthExtension>` layer
    /// (the shape this handler's extractor expects).
    fn build_app(state: SharedState, auth: AuthExtension) -> axum::Router {
        protected_router()
            .with_state(state)
            .layer(AxumExtension::<AuthExtension>(auth))
    }

    async fn setup() -> Option<(sqlx::PgPool, SharedState, Uuid, String)> {
        let pool = tdh::try_pool().await?;
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        Some((pool, state, user_id, username))
    }

    async fn cleanup(pool: &sqlx::PgPool, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    /// Each ADMIN_ONLY_SCOPES entry submitted alone by a non-admin must
    /// be refused at the handler. Iterates so a future addition to the
    /// policy list is automatically covered.
    #[tokio::test]
    async fn non_admin_cannot_mint_admin_only_scopes_on_auth_tokens_endpoint() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        let auth = tdh::make_auth(user_id, &username); // is_admin: false

        for admin_scope in crate::services::token_service::ADMIN_ONLY_SCOPES {
            let app = build_app(state.clone(), auth.clone());
            let body = json!({
                "name": format!("probe-{}", admin_scope),
                "scopes": [admin_scope],
                "expires_in_days": 30_i64,
            })
            .to_string();
            let req = Request::builder()
                .method(Method::POST)
                .uri("/tokens")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let (status, body_bytes) = tdh::send(app, req).await;

            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "non-admin minting auth token with admin-class scope {:?} MUST 403; got {} body: {}",
                admin_scope,
                status,
                String::from_utf8_lossy(&body_bytes),
            );
        }

        cleanup(&pool, user_id).await;
    }

    /// A non-admin must not smuggle an admin-only scope through this
    /// endpoint by burying it in a list of otherwise-safe scopes.
    #[tokio::test]
    async fn non_admin_cannot_smuggle_admin_scope_in_a_mixed_list_auth_endpoint() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        let auth = tdh::make_auth(user_id, &username);
        let app = build_app(state, auth);

        let body = json!({
            "name": "smuggle-attempt",
            "scopes": ["read:artifacts", "write:artifacts", "delete:repositories"],
            "expires_in_days": 30_i64,
        })
        .to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/tokens")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, _) = tdh::send(app, req).await;

        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "non-admin smuggling 'delete:repositories' on /auth/tokens MUST 403"
        );

        cleanup(&pool, user_id).await;
    }

    /// Admin callers retain the ability to grant the entire policy
    /// surface via this endpoint. Pinning this prevents the policy from
    /// accidentally locking out legitimate admin token issuance.
    #[tokio::test]
    async fn admin_can_mint_admin_only_scopes_on_auth_tokens_endpoint() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        let mut auth = tdh::make_auth(user_id, &username);
        auth.is_admin = true;
        let app = build_app(state, auth);

        let body = json!({
            "name": "admin-token",
            "scopes": ["*"],
            "expires_in_days": 30_i64,
        })
        .to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/tokens")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, body_bytes) = tdh::send(app, req).await;

        assert_eq!(
            status,
            StatusCode::OK,
            "admin minting a wildcard auth token MUST succeed; got {} body: {}",
            status,
            String::from_utf8_lossy(&body_bytes),
        );

        cleanup(&pool, user_id).await;
    }

    // ── #1617 Phase 1: token-lifecycle audit coverage ───────────────────

    /// Minting an API token must emit an `API_TOKEN_CREATED` audit event
    /// attributed to the acting user, carrying the token id (never the secret).
    #[tokio::test]
    async fn mint_api_token_emits_audit_created_event() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        let auth = tdh::make_auth(user_id, &username);
        let app = build_app(state, auth);

        let body = json!({
            "name": "audit-mint",
            "scopes": ["read:artifacts"],
            "expires_in_days": 30_i64,
        })
        .to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/tokens")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, body_bytes) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "mint failed: {}",
            String::from_utf8_lossy(&body_bytes)
        );
        let v: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let token_id = Uuid::parse_str(v["id"].as_str().unwrap()).unwrap();

        // #2522: audit write is fire-and-forget (spawned) — poll for the row.
        assert_eq!(
            tdh::audit_count_eventually(&pool, token_id, "API_TOKEN_CREATED", 1).await,
            1,
            "mint MUST write exactly one API_TOKEN_CREATED audit row"
        );

        cleanup(&pool, user_id).await;
    }

    /// Revoking an API token must emit an `API_TOKEN_REVOKED` audit event.
    #[tokio::test]
    async fn revoke_api_token_emits_audit_revoked_event() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        let auth = tdh::make_auth(user_id, &username);

        // Mint first.
        let body = json!({
            "name": "audit-revoke",
            "scopes": ["read:artifacts"],
            "expires_in_days": 30_i64,
        })
        .to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/tokens")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, body_bytes) = tdh::send(build_app(state.clone(), auth.clone()), req).await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        let token_id = Uuid::parse_str(v["id"].as_str().unwrap()).unwrap();

        // Now revoke.
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/tokens/{}", token_id))
            .body(Body::empty())
            .unwrap();
        let (status, _) = tdh::send(build_app(state, auth), req).await;
        assert!(status.is_success(), "revoke should succeed, got {status}");

        assert_eq!(
            tdh::audit_count_eventually(&pool, token_id, "API_TOKEN_REVOKED", 1).await,
            1,
            "revoke MUST write exactly one API_TOKEN_REVOKED audit row"
        );

        cleanup(&pool, user_id).await;
    }

    /// The fire-and-forget invariant: a failed audit write (here forced by an
    /// orphan actor id that violates the audit_log→users FK) must be swallowed,
    /// never panicking or propagating, and must not persist a row.
    #[tokio::test]
    async fn audit_fire_and_forget_swallows_write_failure() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let orphan_actor = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let entry = api_token_audit_entry(
            AuditAction::ApiTokenCreated,
            orphan_actor,
            token_id,
            Some("orphan"),
            "user_self",
        );

        // Must complete without panic even though the INSERT fails.
        audit_fire_and_forget(pool.clone(), entry).await;

        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE user_id = $1")
            .bind(orphan_actor)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0, "FK-violating audit write must not persist a row");
    }
}

// ---------------------------------------------------------------------------
// #2996: mint-path scope validation (vocabulary backstop + delegation ceiling)
//
// End-to-end handler assertions for the two new controls on
// `POST /api/v1/auth/tokens`:
//   * the mint primitive rejects scopes outside `ALLOWED_SCOPES` (400) — bare
//     action parents (`delete`, `write`, `read`) are un-mintable, which
//     matters because `scopes_grant_access` treats a held bare parent as
//     covering every colon-form child (#2989);
//   * a scoped presenting credential cannot mint a token exceeding its own
//     scopes (403), while interactive sessions (`scopes: None`) are
//     unaffected.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod mint_scope_validation_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use axum::Extension as AxumExtension;
    use serde_json::json;

    fn build_app(state: SharedState, auth: AuthExtension) -> axum::Router {
        protected_router()
            .with_state(state)
            .layer(AxumExtension::<AuthExtension>(auth))
    }

    async fn setup() -> Option<(sqlx::PgPool, SharedState, Uuid, String)> {
        let pool = tdh::try_pool().await?;
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        Some((pool, state, user_id, username))
    }

    async fn cleanup(pool: &sqlx::PgPool, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    async fn mint(
        state: SharedState,
        auth: AuthExtension,
        scopes: serde_json::Value,
    ) -> (StatusCode, axum::body::Bytes) {
        mint_presenting(state, auth, scopes, None).await
    }

    /// [`mint`] with the presenting credential in `Authorization`, which a
    /// mint by an API token reads its bound from (GHSA-756c-4f93-5cmr).
    async fn mint_presenting(
        state: SharedState,
        auth: AuthExtension,
        scopes: serde_json::Value,
        bearer: Option<&str>,
    ) -> (StatusCode, axum::body::Bytes) {
        let body = json!({
            "name": format!("t-{}", Uuid::new_v4()),
            "scopes": scopes,
            "expires_in_days": 30_i64,
        })
        .to_string();
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/tokens")
            .header("content-type", "application/json");
        if let Some(bearer) = bearer {
            req = req.header("Authorization", format!("Bearer {bearer}"));
        }
        tdh::send(build_app(state, auth), req.body(Body::from(body)).unwrap()).await
    }

    /// The closed escalation: a non-admin presenting a `read:artifacts` API
    /// token may not mint a `write:artifacts` token (403), while the same
    /// non-admin on an interactive session (scopes = None) still can (200).
    #[tokio::test]
    async fn scoped_token_cannot_mint_beyond_itself_but_interactive_can() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };

        // Presenting credential = read-scoped API token (or a JWT exchanged
        // from one): ceiling binds.
        let mut scoped = tdh::make_auth(user_id, &username);
        scoped.is_api_token = true;
        scoped.scopes = Some(vec!["read:artifacts".to_string()]);
        let (status, body) = mint(state.clone(), scoped, json!(["write:artifacts"])).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "read-scoped token minting write:artifacts MUST 403; body: {}",
            String::from_utf8_lossy(&body),
        );

        // Same non-admin, interactive session: unaffected.
        let interactive = tdh::make_auth(user_id, &username); // scopes: None
        let (status, body) = mint(state, interactive, json!(["write:artifacts"])).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "interactive non-admin minting write:artifacts MUST stay 200; body: {}",
            String::from_utf8_lossy(&body),
        );

        cleanup(&pool, user_id).await;
    }

    /// A scoped token re-minting within its own ceiling is allowed.
    #[tokio::test]
    async fn scoped_token_can_mint_within_its_ceiling() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        let mut scoped = tdh::make_auth(user_id, &username);
        scoped.is_api_token = true;
        scoped.scopes = Some(vec!["read:artifacts".to_string()]);
        let (presented, _) = AuthService::new(pool.clone(), Arc::new(state.config.clone()))
            .generate_api_token(user_id, "presenting", vec!["read:artifacts".into()], None)
            .await
            .expect("presenting token");
        let (status, body) =
            mint_presenting(state, scoped, json!(["read:artifacts"]), Some(&presented)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "read-scoped token re-minting read:artifacts MUST 200; body: {}",
            String::from_utf8_lossy(&body),
        );
        cleanup(&pool, user_id).await;
    }

    /// Bare action parents and arbitrary strings are rejected by the mint
    /// primitive with 400 (invalid vocabulary) for everyone — bare `delete`
    /// would otherwise cover the admin-only `delete:artifacts` under the
    /// #2989 parent rule.
    #[tokio::test]
    async fn bare_parents_and_unknown_scopes_are_unmintable() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        for bad in ["delete", "write", "read", "hack:system"] {
            let auth = tdh::make_auth(user_id, &username);
            let (status, body) = mint(state.clone(), auth, json!([bad])).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "minting scope {bad:?} MUST 400; got {status} body: {}",
                String::from_utf8_lossy(&body),
            );
        }
        // Vocabulary applies to admins too (backstop is caller-independent).
        let mut admin = tdh::make_auth(user_id, &username);
        admin.is_admin = true;
        let (status, _) = mint(state, admin, json!(["hack:system"])).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "admin minting non-vocabulary scope MUST 400"
        );
        cleanup(&pool, user_id).await;
    }

    /// Admin-only scopes stay 403 for non-admins (unchanged by #2996), and
    /// the routine CI scope stays mintable.
    #[tokio::test]
    async fn admin_only_still_403_and_ci_scope_still_mints() {
        let Some((pool, state, user_id, username)) = setup().await else {
            return;
        };
        for admin_scope in ["admin", "*"] {
            let auth = tdh::make_auth(user_id, &username);
            let (status, _) = mint(state.clone(), auth, json!([admin_scope])).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "non-admin minting {admin_scope:?} MUST 403"
            );
        }
        let auth = tdh::make_auth(user_id, &username);
        let (status, body) = mint(state, auth, json!(["write:artifacts"])).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "interactive non-admin minting write:artifacts MUST 200; body: {}",
            String::from_utf8_lossy(&body),
        );
        cleanup(&pool, user_id).await;
    }
}

// ---------------------------------------------------------------------------
// #4219: a personal token's `repo_selector` is stored and enforced
//
// `POST /api/v1/auth/tokens` used to drop `repo_selector` (and any other
// unknown field) during deserialization, so a user who scoped a personal token
// to some repositories was handed an unrestricted one. These tests mint through
// the real handler and then present the token to a real format router behind
// the production `repo_visibility_middleware`, so the assertion is on what the
// token can actually reach, not on what the row says.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod personal_token_repo_selector_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::middleware::auth::{repo_visibility_middleware, RepoVisibilityState};
    use crate::services::permission_service::PermissionService;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use axum::Extension as AxumExtension;
    use serde_json::json;

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        user_id: Uuid,
        username: String,
        repo_a: (Uuid, String),
        repo_b: (Uuid, String),
    }

    /// One non-admin user holding the `developer` role (read + write) on two
    /// PRIVATE repositories, so anything the token is refused on B is the
    /// token's doing, not the user's.
    async fn setup() -> Option<Rig> {
        let pool = tdh::try_pool().await?;
        let (user_id, username) = tdh::create_user(&pool).await;
        let (a, a_key, _) = tdh::create_repo(&pool, "local", "ansible").await;
        let (b, b_key, _) = tdh::create_repo(&pool, "local", "ansible").await;
        tdh::grant_repo_access(&pool, a, user_id).await;
        tdh::grant_repo_access(&pool, b, user_id).await;
        let state = tdh::build_state(pool.clone(), "/tmp");
        Some(Rig {
            pool,
            state,
            user_id,
            username,
            repo_a: (a, a_key),
            repo_b: (b, b_key),
        })
    }

    async fn cleanup(rig: &Rig) {
        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(rig.user_id)
            .execute(&rig.pool)
            .await;
        tdh::cleanup(&rig.pool, rig.repo_b.0, rig.user_id).await;
        tdh::cleanup(&rig.pool, rig.repo_a.0, rig.user_id).await;
    }

    /// `POST /tokens` as the user's interactive session.
    async fn mint(rig: &Rig, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let app = protected_router()
            .with_state(rig.state.clone())
            .layer(AxumExtension::<AuthExtension>(tdh::make_auth(
                rig.user_id,
                &rig.username,
            )));
        let req = Request::builder()
            .method(Method::POST)
            .uri("/tokens")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, bytes) = tdh::send(app, req).await;
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
        (status, json)
    }

    /// The ansible router mounted under the production repo-visibility
    /// middleware, which is where a token's repository scope is enforced for
    /// every format route.
    fn format_app(rig: &Rig) -> axum::Router {
        let vis_state = RepoVisibilityState {
            auth_service: Arc::new(AuthService::new(
                rig.pool.clone(),
                Arc::new(rig.state.config.clone()),
            )),
            db: rig.pool.clone(),
            repo_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(rig.pool.clone())),
        };
        axum::Router::new()
            .nest("/ansible", crate::api::handlers::ansible::router())
            .with_state(rig.state.clone())
            .layer(axum::middleware::from_fn_with_state(
                vis_state,
                repo_visibility_middleware,
            ))
    }

    async fn read(rig: &Rig, token: &str, repo_key: &str) -> StatusCode {
        let req = Request::builder()
            .uri(format!("/ansible/{repo_key}/api"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        tdh::send(format_app(rig), req).await.0
    }

    /// An upload with an empty body: a token the scope admits reaches the
    /// handler (which then rejects the body); one it does not is refused by
    /// the middleware first with 403.
    async fn write(rig: &Rig, token: &str, repo_key: &str) -> StatusCode {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/ansible/{repo_key}/api/v3/artifacts/collections/"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        tdh::send(format_app(rig), req).await.0
    }

    fn reached_handler(status: StatusCode) -> bool {
        !matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        )
    }

    async fn stored_selector(pool: &sqlx::PgPool, id: &str) -> Option<serde_json::Value> {
        sqlx::query_scalar("SELECT repo_selector FROM api_tokens WHERE id = $1::uuid")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("token row")
    }

    #[tokio::test]
    async fn personal_token_with_a_selector_is_confined_to_it_for_read_and_write() {
        let Some(rig) = setup().await else {
            return;
        };
        let (status, minted) = mint(
            &rig,
            json!({
                "name": "only-a",
                "scopes": ["read:artifacts", "write:artifacts"],
                "repo_selector": {"match_repos": [rig.repo_a.0]},
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "mint: {minted}");
        let token = minted["token"].as_str().expect("token").to_string();
        assert_eq!(
            stored_selector(&rig.pool, minted["id"].as_str().unwrap()).await,
            Some(json!({"match_repos": [rig.repo_a.0]})),
            "the selector must be stored, not dropped"
        );

        // Control: the same user, unscoped, reads B. Anything the scoped token
        // is refused on B below is the selector's doing.
        let (status, control) = mint(
            &rig,
            json!({"name": "control", "scopes": ["read:artifacts", "write:artifacts"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "control mint: {control}");
        let control = control["token"].as_str().unwrap().to_string();
        assert_eq!(read(&rig, &control, &rig.repo_b.1).await, StatusCode::OK);

        assert_eq!(
            read(&rig, &token, &rig.repo_a.1).await,
            StatusCode::OK,
            "the scoped token must read the repository its selector names"
        );
        assert!(
            reached_handler(write(&rig, &token, &rig.repo_a.1).await),
            "the scoped token's write to A must pass the scope gate"
        );
        assert_eq!(
            read(&rig, &token, &rig.repo_b.1).await,
            StatusCode::NOT_FOUND,
            "a read of private B outside the selector must be refused (existence-hiding 404)"
        );
        assert_eq!(
            write(&rig, &token, &rig.repo_b.1).await,
            StatusCode::NOT_FOUND,
            "a write to private B outside the selector must be refused with the \
             existence-hiding 404 (#5458)"
        );

        cleanup(&rig).await;
    }

    #[tokio::test]
    async fn personal_token_without_a_selector_keeps_the_owners_full_access() {
        let Some(rig) = setup().await else {
            return;
        };
        let (status, minted) = mint(
            &rig,
            json!({"name": "all", "scopes": ["read:artifacts", "write:artifacts"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "mint: {minted}");
        let token = minted["token"].as_str().unwrap().to_string();
        assert_eq!(
            stored_selector(&rig.pool, minted["id"].as_str().unwrap()).await,
            None
        );
        for (_, key) in [&rig.repo_a, &rig.repo_b] {
            assert_eq!(read(&rig, &token, key).await, StatusCode::OK);
            assert!(reached_handler(write(&rig, &token, key).await));
        }

        cleanup(&rig).await;
    }

    /// Unknown fields, and selectors that would resolve as unrestricted, are
    /// 400s — and nothing is minted for them.
    #[tokio::test]
    async fn unknown_fields_and_non_restricting_selectors_are_refused() {
        let Some(rig) = setup().await else {
            return;
        };
        let refused = [
            // A field this endpoint does not have (service-account tokens do).
            json!({"name": "x", "scopes": ["read:artifacts"], "repository_ids": [rig.repo_a.0]}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selectr": {"match_repos": [rig.repo_a.0]}}),
            // Selectors `validate_api_token` would treat as unrestricted.
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": {}}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": {"match_format": ["ansible"]}}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": {"match_formats": ["ansible"], "match_label": {"env": "prod"}}}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": {"match_formats": "ansible"}}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": [[], [], null, []]}),
        ];
        for body in refused {
            let (status, resp) = mint(&rig, body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {resp}");
        }
        let minted: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = $1")
            .bind(rig.user_id)
            .fetch_one(&rig.pool)
            .await
            .unwrap();
        assert_eq!(minted, 0, "a refused request must not leave a token behind");

        cleanup(&rig).await;
    }

    #[test]
    fn request_rejects_unknown_fields_and_accepts_repo_selector() {
        let err = serde_json::from_str::<CreateApiTokenRequest>(
            r#"{"name":"n","scopes":[],"repo_selectors":{}}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("repo_selectors"), "{err}");

        let req: CreateApiTokenRequest = serde_json::from_str(
            r#"{"name":"n","scopes":[],"repo_selector":{"match_formats":["npm"]}}"#,
        )
        .unwrap();
        assert_eq!(req.repo_selector, Some(json!({"match_formats": ["npm"]})));
        assert!(
            crate::services::repo_selector_service::validate_token_repo_selector(
                req.repo_selector.as_ref().unwrap()
            )
            .is_ok()
        );
    }

    #[test]
    fn repo_selector_is_in_the_openapi_schema() {
        let spec = serde_json::to_value(crate::api::openapi::build_openapi()).unwrap();
        let props = &spec["components"]["schemas"]["CreateApiTokenRequest"]["properties"];
        assert!(props.get("repo_selector").is_some(), "{props}");
    }

    // -----------------------------------------------------------------------
    // #4225: a repository-restricted credential passes its restriction on to
    // every token it mints, on every mint route.
    // #4226: a stored selector that does not parse grants nothing, and every
    // mint refuses a field it does not know with 400.
    // -----------------------------------------------------------------------

    /// Every token-mint route, nested as production nests them.
    fn mint_routes() -> axum::Router<SharedState> {
        use crate::api::handlers::{profile, repo_tokens, service_accounts, users};
        axum::Router::new()
            .nest("/auth", protected_router())
            .nest(
                "/users",
                users::self_or_admin_router().merge(users::self_router()),
            )
            .nest("/profile", profile::router())
            .nest("/service-accounts", service_accounts::router())
            .nest("/repositories", repo_tokens::repo_tokens_router())
    }

    enum Cred<'a> {
        /// An interactive session, injected as the middleware would.
        Session(AuthExtension),
        /// A bearer API token, resolved by the production `auth_middleware`.
        Token(&'a str),
    }

    /// `POST /api/v1{path}` presenting `cred`.
    async fn post(
        rig: &Rig,
        cred: Cred<'_>,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1{path}"))
            .header("content-type", "application/json");
        let app = match cred {
            Cred::Session(auth) => axum::Router::new()
                .nest("/api/v1", mint_routes())
                .with_state(rig.state.clone())
                .layer(AxumExtension::<AuthExtension>(auth.clone()))
                .layer(AxumExtension::<Option<AuthExtension>>(Some(auth))),
            Cred::Token(token) => {
                req = req.header("authorization", format!("Bearer {token}"));
                let auth_service = Arc::new(AuthService::new(
                    rig.pool.clone(),
                    Arc::new(rig.state.config.clone()),
                ));
                axum::Router::new()
                    .nest(
                        "/api/v1",
                        mint_routes().layer(axum::middleware::from_fn_with_state(
                            auth_service,
                            crate::api::middleware::auth::auth_middleware,
                        )),
                    )
                    .with_state(rig.state.clone())
            }
        };
        let (status, bytes) = tdh::send(app, req.body(Body::from(body.to_string())).unwrap()).await;
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
        (status, json)
    }

    fn session(rig: &Rig) -> AuthExtension {
        tdh::make_auth(rig.user_id, &rig.username)
    }

    async fn token_count(pool: &sqlx::PgPool, user_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// A token confined to repository A, minted by the user's session.
    async fn parent_scoped_to_a(rig: &Rig) -> String {
        let (status, minted) = mint(
            rig,
            json!({
                "name": "parent",
                "scopes": ["read:artifacts", "write:artifacts"],
                "repo_selector": {"match_repos": [rig.repo_a.0]},
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "parent mint: {minted}");
        minted["token"].as_str().unwrap().to_string()
    }

    /// `minted` must carry exactly A's restriction and read A but not B.
    async fn assert_confined_to_a(rig: &Rig, route: &str, minted: &serde_json::Value) {
        assert_eq!(
            stored_selector(&rig.pool, minted["id"].as_str().unwrap()).await,
            Some(json!({"match_repos": [rig.repo_a.0]})),
            "{route}: the child must inherit the parent's restriction"
        );
        let token = minted["token"].as_str().unwrap();
        assert_eq!(
            read(rig, token, &rig.repo_a.1).await,
            StatusCode::OK,
            "{route}: the child must still read A"
        );
        assert_eq!(
            read(rig, token, &rig.repo_b.1).await,
            StatusCode::NOT_FOUND,
            "{route}: the child must not read B, outside the parent's scope"
        );
    }

    #[tokio::test]
    async fn a_scoped_token_mints_only_tokens_confined_to_its_repositories() {
        let Some(rig) = setup().await else {
            return;
        };
        let parent = parent_scoped_to_a(&rig).await;
        let uid = rig.user_id;
        for (route, body) in [
            (
                "/auth/tokens".to_string(),
                json!({"name": "c1", "scopes": ["read:artifacts"]}),
            ),
            (
                format!("/users/{uid}/tokens"),
                json!({"name": "c2", "scopes": ["read:artifacts"]}),
            ),
            (
                "/users/me/tokens".to_string(),
                json!({"name": "c3", "scopes": ["read:artifacts"]}),
            ),
            ("/profile/access-tokens".to_string(), json!({"name": "c4"})),
        ] {
            let (status, minted) = post(&rig, Cred::Token(&parent), &route, body).await;
            assert_eq!(status, StatusCode::OK, "{route}: {minted}");
            assert_confined_to_a(&rig, &route, &minted).await;
        }

        // A parent restricted by explicit `api_token_repositories` rows (the
        // service-account `repository_ids` form) passes its restriction on too.
        let (status, legacy) =
            mint(&rig, json!({"name": "rows", "scopes": ["read:artifacts"]})).await;
        assert_eq!(status, StatusCode::OK, "{legacy}");
        sqlx::query("INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1::uuid, $2)")
            .bind(legacy["id"].as_str().unwrap())
            .bind(rig.repo_a.0)
            .execute(&rig.pool)
            .await
            .unwrap();
        let (status, minted) = post(
            &rig,
            Cred::Token(legacy["token"].as_str().unwrap()),
            "/auth/tokens",
            json!({"name": "c5", "scopes": ["read:artifacts"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{minted}");
        assert_confined_to_a(&rig, "repository_ids parent", &minted).await;

        cleanup(&rig).await;
    }

    /// A scoped token may not name its child's restriction: not a wider one,
    /// and (the simple sound rule) not a narrower one either.
    #[tokio::test]
    async fn a_scoped_token_asking_for_its_own_selector_is_refused() {
        let Some(rig) = setup().await else {
            return;
        };
        let parent = parent_scoped_to_a(&rig).await;
        for selector in [
            json!({"match_repos": [rig.repo_b.0]}),
            json!({"match_formats": ["ansible"]}),
            json!({"match_repos": [rig.repo_a.0]}),
        ] {
            let (status, resp) = post(
                &rig,
                Cred::Token(&parent),
                "/auth/tokens",
                json!({"name": "wider", "scopes": ["read:artifacts"], "repo_selector": selector}),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{selector} -> {resp}");
        }
        assert_eq!(
            token_count(&rig.pool, rig.user_id).await,
            1,
            "a refused mint must not leave a token behind"
        );

        cleanup(&rig).await;
    }

    /// Sessions and unrestricted tokens are unaffected: they mint unrestricted
    /// tokens when asked to, and restricted ones when asked to.
    #[tokio::test]
    async fn unrestricted_credentials_mint_what_they_ask_for() {
        let Some(rig) = setup().await else {
            return;
        };
        let uid = rig.user_id;
        for route in [
            format!("/users/{uid}/tokens"),
            "/users/me/tokens".to_string(),
        ] {
            let (status, minted) = post(
                &rig,
                Cred::Session(session(&rig)),
                &route,
                json!({"name": "s", "scopes": ["read:artifacts"]}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{route}: {minted}");
            assert_eq!(
                stored_selector(&rig.pool, minted["id"].as_str().unwrap()).await,
                None
            );
            assert_eq!(
                read(&rig, minted["token"].as_str().unwrap(), &rig.repo_b.1).await,
                StatusCode::OK,
                "{route}"
            );
        }
        let (status, minted) = post(
            &rig,
            Cred::Session(session(&rig)),
            "/profile/access-tokens",
            json!({"name": "p"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{minted}");
        assert_eq!(
            stored_selector(&rig.pool, minted["id"].as_str().unwrap()).await,
            None
        );

        // An unrestricted token mints an unrestricted child, or a restricted
        // one when it asks.
        let (_, parent) = mint(
            &rig,
            json!({"name": "open", "scopes": ["read:artifacts", "write:artifacts"]}),
        )
        .await;
        let parent = parent["token"].as_str().unwrap().to_string();
        let (status, open) = post(
            &rig,
            Cred::Token(&parent),
            "/auth/tokens",
            json!({"name": "open-child", "scopes": ["read:artifacts"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{open}");
        assert_eq!(
            stored_selector(&rig.pool, open["id"].as_str().unwrap()).await,
            None
        );
        assert_eq!(
            read(&rig, open["token"].as_str().unwrap(), &rig.repo_b.1).await,
            StatusCode::OK
        );
        let (status, narrowed) = post(
            &rig,
            Cred::Token(&parent),
            "/auth/tokens",
            json!({
                "name": "narrowed",
                "scopes": ["read:artifacts"],
                "repo_selector": {"match_repos": [rig.repo_a.0]},
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{narrowed}");
        assert_confined_to_a(&rig, "unrestricted parent, narrowed child", &narrowed).await;

        cleanup(&rig).await;
    }

    /// Service-account tokens (admin only): the selector is validated as a
    /// personal token's is (#4226). An admin token that is itself
    /// repository-restricted is not an effective admin (GHSA-8jr5-m466-gr96),
    /// so it cannot mint one at all, narrowed, widened or inherited.
    #[tokio::test]
    async fn service_account_token_mint_validates_and_inherits_restrictions() {
        let Some(rig) = setup().await else {
            return;
        };
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(rig.user_id)
            .execute(&rig.pool)
            .await
            .unwrap();
        let (sa, _) = tdh::create_service_account(&rig.pool).await;
        let admin = tdh::admin_auth(rig.user_id, &rig.username);
        let path = format!("/service-accounts/{sa}/tokens");

        for body in [
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": {}}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": {"match_format": ["ansible"]}}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repo_selector": "ansible"}),
            json!({"name": "x", "scopes": ["read:artifacts"], "repository_ids": []}),
        ] {
            let (status, resp) =
                post(&rig, Cred::Session(admin.clone()), &path, body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {resp}");
        }
        assert_eq!(token_count(&rig.pool, sa).await, 0);

        let (status, ok) = post(
            &rig,
            Cred::Session(admin.clone()),
            &path,
            json!({"name": "ok", "scopes": ["read:artifacts"], "repo_selector": {"match_formats": ["ansible"]}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ok}");
        let (status, open) = post(
            &rig,
            Cred::Session(admin.clone()),
            &path,
            json!({"name": "open", "scopes": ["read:artifacts"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{open}");
        assert_eq!(
            stored_selector(&rig.pool, open["id"].as_str().unwrap()).await,
            None
        );

        // An admin token restricted to A.
        let (status, parent) = post(
            &rig,
            Cred::Session(admin.clone()),
            "/auth/tokens",
            json!({
                "name": "admin-a",
                "scopes": ["admin"],
                "repo_selector": {"match_repos": [rig.repo_a.0]},
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{parent}");
        let parent = parent["token"].as_str().unwrap().to_string();
        for body in [
            json!({"name": "w", "scopes": ["read:artifacts"], "repo_selector": {"match_formats": ["ansible"]}}),
            json!({"name": "w", "scopes": ["read:artifacts"], "repository_ids": [rig.repo_b.0]}),
            json!({"name": "inherited", "scopes": ["read:artifacts"]}),
        ] {
            let (status, resp) = post(&rig, Cred::Token(&parent), &path, body.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body} -> {resp}");
        }
        assert_eq!(token_count(&rig.pool, sa).await, 2);

        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(sa)
            .execute(&rig.pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(sa)
            .execute(&rig.pool)
            .await;
        cleanup(&rig).await;
    }

    /// #4226: a stored selector `validate_api_token` cannot parse used to be
    /// read as empty, i.e. unrestricted. It now grants no repository.
    #[tokio::test]
    async fn an_unparseable_stored_selector_grants_no_repository() {
        let Some(rig) = setup().await else {
            return;
        };
        for stored in [
            json!("ansible"),
            json!([rig.repo_a.0]),
            json!({"match_format": ["ansible"]}),
            json!({"match_repos": "not-a-list"}),
            json!({"match_formats": ["ansible"], "match_label": {"env": "prod"}}),
        ] {
            // A fresh token per case, rewritten before it is ever presented,
            // so no cached validation is in play.
            let (status, minted) =
                mint(&rig, json!({"name": "t", "scopes": ["read:artifacts"]})).await;
            assert_eq!(status, StatusCode::OK, "{minted}");
            sqlx::query("UPDATE api_tokens SET repo_selector = $1 WHERE id = $2::uuid")
                .bind(&stored)
                .bind(minted["id"].as_str().unwrap())
                .execute(&rig.pool)
                .await
                .unwrap();
            let token = minted["token"].as_str().unwrap();
            for (_, key) in [&rig.repo_a, &rig.repo_b] {
                assert_eq!(
                    read(&rig, token, key).await,
                    StatusCode::NOT_FOUND,
                    "stored selector {stored} must grant no repository"
                );
            }
        }

        cleanup(&rig).await;
    }

    /// #4226: every mint refuses a field it does not know with 400, and
    /// mints nothing.
    #[tokio::test]
    async fn every_mint_endpoint_refuses_an_unknown_field() {
        let Some(rig) = setup().await else {
            return;
        };
        let (sa, _) = tdh::create_service_account(&rig.pool).await;
        let uid = rig.user_id;
        let typo = json!({"name": "t", "scopes": ["read:artifacts"], "repo_selectors": {"match_formats": ["ansible"]}});
        let admin = tdh::admin_auth(rig.user_id, &rig.username);
        for (route, cred) in [
            ("/auth/tokens".to_string(), Cred::Session(session(&rig))),
            (format!("/users/{uid}/tokens"), Cred::Session(session(&rig))),
            ("/users/me/tokens".to_string(), Cred::Session(session(&rig))),
            (
                "/profile/access-tokens".to_string(),
                Cred::Session(session(&rig)),
            ),
            (
                format!("/repositories/{}/tokens", rig.repo_a.1),
                Cred::Session(session(&rig)),
            ),
            (
                format!("/service-accounts/{sa}/tokens"),
                Cred::Session(admin.clone()),
            ),
        ] {
            let (status, resp) = post(&rig, cred, &route, typo.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {resp}");
            assert!(
                resp.to_string().contains("repo_selectors"),
                "{route}: {resp}"
            );
        }
        assert_eq!(token_count(&rig.pool, rig.user_id).await, 0);
        assert_eq!(token_count(&rig.pool, sa).await, 0);

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(sa)
            .execute(&rig.pool)
            .await;
        cleanup(&rig).await;
    }

    // -----------------------------------------------------------------------
    // artifact-keeper-web#1333: a personal token's selector preview, for
    // callers that are not instance administrators
    // -----------------------------------------------------------------------

    const PREVIEW: &str = "/auth/tokens/repo-selector/preview";

    /// Repositories next to the rig's granted A and B: a private one the user
    /// holds no grant on, an internal one and a public one
    struct Others {
        hidden: (Uuid, String),
        internal: (Uuid, String),
        public: (Uuid, String),
    }

    async fn others(rig: &Rig) -> Others {
        let mut made = Vec::new();
        for visibility in ["private", "internal", "public"] {
            let (id, key, _) = tdh::create_repo(&rig.pool, "local", "ansible").await;
            sqlx::query(
                "UPDATE repositories SET visibility = $2::repository_visibility WHERE id = $1",
            )
            .bind(id)
            .bind(visibility)
            .execute(&rig.pool)
            .await
            .unwrap();
            made.push((id, key));
        }
        let mut made = made.into_iter();
        Others {
            hidden: made.next().unwrap(),
            internal: made.next().unwrap(),
            public: made.next().unwrap(),
        }
    }

    async fn drop_others(rig: &Rig, o: &Others) {
        for (id, _) in [&o.hidden, &o.internal, &o.public] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&rig.pool)
                .await;
        }
    }

    fn matched_keys(resp: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = resp["matched_repositories"]
            .as_array()
            .unwrap_or_else(|| panic!("no matched_repositories: {resp}"))
            .iter()
            .map(|r| r["key"].as_str().unwrap().to_string())
            .collect();
        keys.sort();
        keys
    }

    fn sorted(keys: &[&String]) -> Vec<String> {
        let mut keys: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        keys.sort();
        keys
    }

    #[tokio::test]
    async fn token_selector_preview_lists_only_what_the_caller_can_read_1333() {
        let Some(rig) = setup().await else {
            return;
        };
        let o = others(&rig).await;
        let every = json!({"repo_selector": {"match_repos": [
            rig.repo_a.0, rig.repo_b.0, o.hidden.0, o.internal.0, o.public.0,
        ]}});
        let readable = sorted(&[&rig.repo_a.1, &rig.repo_b.1, &o.internal.1, &o.public.1]);

        let (status, resp) = post(&rig, Cred::Session(session(&rig)), PREVIEW, every.clone()).await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(matched_keys(&resp), readable, "{resp}");
        assert_eq!(resp["total"], 4, "{resp}");

        // A bearer token through the production auth middleware answers the same
        let (status, minted) =
            mint(&rig, json!({"name": "all", "scopes": ["read:artifacts"]})).await;
        assert_eq!(status, StatusCode::OK, "{minted}");
        let token = minted["token"].as_str().unwrap().to_string();
        let (status, resp) = post(&rig, Cred::Token(&token), PREVIEW, every.clone()).await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(matched_keys(&resp), readable, "{resp}");

        // Every criterion, not only `match_repos`, leaves the hidden one out
        for selector in [
            json!({"match_repos": [o.hidden.0]}),
            json!({"match_pattern": o.hidden.1}),
            json!({"match_formats": ["ansible"], "match_pattern": o.hidden.1}),
        ] {
            let (status, resp) = post(
                &rig,
                Cred::Session(session(&rig)),
                PREVIEW,
                json!({"repo_selector": selector}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{selector} -> {resp}");
            assert_eq!(resp["total"], 0, "{selector} -> {resp}");
            assert!(
                !resp.to_string().contains(&o.hidden.1),
                "{selector} -> {resp}"
            );
        }

        // Control: an administrator is shown the hidden repository, so the
        // filter is the caller's access and not the selector
        let admin = tdh::admin_auth(rig.user_id, &rig.username);
        let (status, resp) = post(&rig, Cred::Session(admin), PREVIEW, every).await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(resp["total"], 5, "{resp}");

        drop_others(&rig, &o).await;
        cleanup(&rig).await;
    }

    /// A repository-restricted token previews within its own restriction,
    /// as `require_visible` reads it: public repositories stay readable
    #[tokio::test]
    async fn token_selector_preview_from_a_scoped_token_stays_in_its_scope_1333() {
        let Some(rig) = setup().await else {
            return;
        };
        let o = others(&rig).await;
        let parent = parent_scoped_to_a(&rig).await;
        let (status, resp) = post(
            &rig,
            Cred::Token(&parent),
            PREVIEW,
            json!({"repo_selector": {"match_repos": [
                rig.repo_a.0, rig.repo_b.0, o.hidden.0, o.internal.0, o.public.0,
            ]}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(
            matched_keys(&resp),
            sorted(&[&rig.repo_a.1, &o.public.1]),
            "{resp}"
        );

        drop_others(&rig, &o).await;
        cleanup(&rig).await;
    }

    #[tokio::test]
    async fn token_selector_preview_refuses_what_the_mint_refuses_1333() {
        let Some(rig) = setup().await else {
            return;
        };
        for body in [
            json!({"repo_selector": {}}),
            json!({"repo_selector": {"match_format": ["ansible"]}}),
            json!({"repo_selector": "ansible"}),
            json!({}),
            // The service-account preview's field: no other account's grants
            // can be asked about here
            json!({"repo_selector": {"match_formats": ["ansible"]}, "service_account_id": rig.user_id}),
        ] {
            let (status, resp) =
                post(&rig, Cred::Session(session(&rig)), PREVIEW, body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {resp}");
        }

        // No credential: the production auth middleware answers 401
        let (status, resp) = post(
            &rig,
            Cred::Token("not-a-token"),
            PREVIEW,
            json!({"repo_selector": {"match_formats": ["ansible"]}}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{resp}");

        cleanup(&rig).await;
    }

    /// A grant without `read` lists a private repository in the repository
    /// list but does not read it, so the preview leaves it out too
    #[tokio::test]
    async fn token_selector_preview_needs_the_read_action_1333() {
        let Some(rig) = setup().await else {
            return;
        };
        let (write_only, write_only_key, _) = tdh::create_repo(&rig.pool, "local", "ansible").await;
        tdh::grant_permission(
            &rig.pool,
            "user",
            rig.user_id,
            "repository",
            write_only,
            &["write"],
        )
        .await;
        let (status, resp) = post(
            &rig,
            Cred::Session(session(&rig)),
            PREVIEW,
            json!({"repo_selector": {"match_repos": [rig.repo_a.0, write_only]}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(matched_keys(&resp), sorted(&[&rig.repo_a.1]), "{resp}");
        assert!(!resp.to_string().contains(&write_only_key), "{resp}");

        let _ = sqlx::query("DELETE FROM permissions WHERE target_id = $1")
            .bind(write_only)
            .execute(&rig.pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(write_only)
            .execute(&rig.pool)
            .await;
        cleanup(&rig).await;
    }

    /// A token without an artifact read scope reads only what anonymous
    /// callers read, so it previews only public repositories
    #[tokio::test]
    async fn token_selector_preview_from_a_token_without_read_lists_public_only_1333() {
        let Some(rig) = setup().await else {
            return;
        };
        let o = others(&rig).await;
        let (status, minted) =
            mint(&rig, json!({"name": "r", "scopes": ["read:repositories"]})).await;
        assert_eq!(status, StatusCode::OK, "{minted}");
        let token = minted["token"].as_str().unwrap().to_string();
        let (status, resp) = post(
            &rig,
            Cred::Token(&token),
            PREVIEW,
            json!({"repo_selector": {"match_repos": [
                rig.repo_a.0, rig.repo_b.0, o.hidden.0, o.internal.0, o.public.0,
            ]}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(matched_keys(&resp), sorted(&[&o.public.1]), "{resp}");

        drop_others(&rig, &o).await;
        cleanup(&rig).await;
    }

    #[test]
    fn token_selector_preview_is_in_the_openapi_spec_1333() {
        let spec = serde_json::to_value(crate::api::openapi::build_openapi()).unwrap();
        let op = &spec["paths"]["/api/v1/auth/tokens/repo-selector/preview"]["post"];
        assert!(
            op.is_object(),
            "{}",
            spec["paths"].as_object().unwrap().len()
        );
        for status in ["200", "400", "401", "413", "500"] {
            assert!(op["responses"].get(status).is_some(), "{status}: {op}");
        }
    }
}

// ===========================================================================
// GHSA-756c-4f93-5cmr: an API token minted by another credential expires no
// later than that credential, and is revoked with it.
// ===========================================================================

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod child_token_bound_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::models::user::User;
    use crate::services::auth_service::AuthService;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use chrono::{DateTime, Duration, Utc};
    use serde_json::{json, Value};
    use sqlx::PgPool;
    use std::sync::Arc;
    use uuid::Uuid;

    /// Slack, in seconds, between "no later than the parent" and the clock.
    const SLACK: i64 = 5;

    /// A user, a public local repository, the router state, and the users
    /// and tokens to clean up. Serialised on the token expiry policy so
    /// another test's policy cannot move the expiries measured here.
    struct Fx {
        pool: PgPool,
        state: crate::api::SharedState,
        auth: AuthService,
        user: User,
        repo_id: Uuid,
        repo_key: String,
        extra_users: Vec<Uuid>,
        _policy: tdh::TokenPolicySerialGuard,
    }

    impl Fx {
        async fn new(pool: &PgPool) -> Self {
            let policy = tdh::token_policy_serial_lock().await;
            let (user_id, _) = tdh::create_user(pool).await;
            let (repo_id, repo_key, dir) = tdh::create_repo(pool, "local", "generic").await;
            tdh::publish_repo(pool, repo_id).await;
            let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
            let auth = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
            let user = load_user(pool, user_id).await;
            Self {
                pool: pool.clone(),
                state,
                auth,
                user,
                repo_id,
                repo_key,
                extra_users: Vec::new(),
                _policy: policy,
            }
        }

        /// An API token of `user` with `scopes`, expiring `secs` from now
        /// (`None`: never).
        async fn token(&self, user: Uuid, scopes: &[&str], secs: Option<i64>) -> (String, Uuid) {
            let (tok, id) = self
                .auth
                .generate_api_token(
                    user,
                    &format!("parent-{}", Uuid::new_v4().simple()),
                    scopes.iter().map(|s| s.to_string()).collect(),
                    None,
                )
                .await
                .expect("mint parent token");
            sqlx::query(
                "UPDATE api_tokens SET expires_at = NOW() + make_interval(secs => $2) \
                 WHERE id = $1",
            )
            .bind(id)
            .bind(secs.map(|s| s as f64))
            .execute(&self.pool)
            .await
            .expect("set parent expiry");
            (tok, id)
        }

        async fn expires_at(&self, id: Uuid) -> Option<DateTime<Utc>> {
            sqlx::query_scalar("SELECT expires_at FROM api_tokens WHERE id = $1")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .expect("read expiry")
        }

        async fn send(
            &self,
            method: Method,
            uri: &str,
            bearer: &str,
            body: Option<Value>,
        ) -> (StatusCode, Value) {
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", format!("Bearer {bearer}"));
            if body.is_some() {
                req = req.header("Content-Type", "application/json");
            }
            let req = req
                .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                .unwrap();
            let (status, bytes) =
                tdh::send(crate::api::routes::create_router(self.state.clone()), req).await;
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            )
        }

        /// Mint a `read:artifacts` token on `route` with `bearer`; the
        /// status, the token and its `expires_at`.
        async fn mint(
            &self,
            route: &str,
            bearer: &str,
            expires_in_days: Option<i64>,
        ) -> (StatusCode, Option<String>, Option<DateTime<Utc>>) {
            let mut body = json!({
                "name": format!("child-{}", Uuid::new_v4().simple()),
                "scopes": ["read:artifacts"],
            });
            if let Some(days) = expires_in_days {
                body["expires_in_days"] = json!(days);
            }
            let (status, v) = self.send(Method::POST, route, bearer, Some(body)).await;
            let token = v["token"].as_str().map(String::from);
            let exp = v["expires_at"]
                .as_str()
                .and_then(|e| DateTime::parse_from_rfc3339(e).ok())
                .map(|e| e.with_timezone(&Utc));
            (status, token, exp)
        }

        async fn me(&self, bearer: &str) -> StatusCode {
            self.send(Method::GET, "/api/v1/auth/me", bearer, None)
                .await
                .0
        }

        fn session(&self, user: &User) -> String {
            self.auth
                .generate_session_tokens(user)
                .expect("session")
                .access_token
        }

        /// The owner revokes `token_id` through `DELETE /api/v1/auth/tokens/{id}`.
        async fn revoke(&self, user: &User, token_id: Uuid) -> StatusCode {
            let session = self.session(user);
            self.send(
                Method::DELETE,
                &format!("/api/v1/auth/tokens/{token_id}"),
                &session,
                None,
            )
            .await
            .0
        }

        /// The four routes a user mints their own token on.
        fn self_routes(&self) -> [String; 4] {
            [
                "/api/v1/auth/tokens".to_string(),
                "/api/v1/profile/access-tokens".to_string(),
                "/api/v1/users/me/tokens".to_string(),
                format!("/api/v1/repositories/{}/tokens", self.repo_key),
            ]
        }

        async fn cleanup(&self) {
            for u in std::iter::once(self.user.id).chain(self.extra_users.iter().copied()) {
                let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                    .bind(u)
                    .execute(&self.pool)
                    .await;
            }
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(self.repo_id)
                .execute(&self.pool)
                .await;
            for u in std::iter::once(self.user.id).chain(self.extra_users.iter().copied()) {
                let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(u)
                    .execute(&self.pool)
                    .await;
            }
        }
    }

    async fn load_user(pool: &PgPool, id: Uuid) -> User {
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("load user")
    }

    fn outlives(exp: Option<DateTime<Utc>>, parent: DateTime<Utc>) -> bool {
        !exp.is_some_and(|e| e <= parent + Duration::seconds(SLACK))
    }

    /// An API token that expires in an hour mints a token on each of the
    /// four self-service routes, with no requested expiry and with one
    /// longer than its own. Every child expires no later than the parent,
    /// and every child is refused once the parent is revoked.
    #[tokio::test]
    async fn minted_token_is_bounded_by_the_presenting_api_token() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (t1, t1_id) = fx
            .token(
                fx.user.id,
                &["read:artifacts", "write:repositories"],
                Some(3600),
            )
            .await;
        let t1_exp = fx.expires_at(t1_id).await.expect("T1 expires");
        let t1_before = fx.me(&t1).await;

        let mut failures = Vec::new();
        let mut children = Vec::new();
        for route in fx.self_routes() {
            for days in [None, Some(30)] {
                let (status, token, exp) = fx.mint(&route, &t1, days).await;
                match token {
                    Some(token) if status.is_success() => {
                        if outlives(exp, t1_exp) {
                            failures.push(format!(
                                "{route} (expires_in_days {days:?}): child expires {exp:?}, \
                                 after T1 ({t1_exp})"
                            ));
                        }
                        children.push((route.clone(), token));
                    }
                    _ => failures.push(format!("{route}: mint -> {status}")),
                }
            }
        }

        for (route, token) in &children {
            let status = fx.me(token).await;
            if status != StatusCode::OK {
                failures.push(format!("{route}: child before T1 is revoked -> {status}"));
            }
        }
        let revoke = fx.revoke(&fx.user, t1_id).await;
        let t1_after = fx.me(&t1).await;
        for (route, token) in &children {
            let status = fx.me(token).await;
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!("{route}: child after T1 is revoked -> {status}"));
            }
        }
        fx.cleanup().await;

        assert_eq!(t1_before, StatusCode::OK, "control: T1 authenticates");
        assert!(revoke.is_success(), "control: revoke T1 -> {revoke}");
        assert_eq!(t1_after, StatusCode::UNAUTHORIZED, "control: T1 revoked");
        assert!(
            failures.is_empty(),
            "a token minted by an expiring API token must not outlive it:\n{}",
            failures.join("\n")
        );
    }

    /// An administrator's expiring API token minting for another user
    /// (`/users/{id}/tokens`) or a service account
    /// (`/service-accounts/{id}/tokens`) is bounded the same way.
    #[tokio::test]
    async fn admin_minted_token_is_bounded_by_the_presenting_api_token() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut fx = Fx::new(&pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(fx.user.id)
            .execute(&pool)
            .await
            .expect("make admin");
        let (other, _) = tdh::create_user(&pool).await;
        let (sa, _) = tdh::create_service_account(&pool).await;
        fx.extra_users.extend([other, sa]);
        let (t1, t1_id) = fx.token(fx.user.id, &["*"], Some(3600)).await;
        let t1_exp = fx.expires_at(t1_id).await.expect("T1 expires");

        let mut failures = Vec::new();
        let mut children = Vec::new();
        for route in [
            format!("/api/v1/users/{other}/tokens"),
            format!("/api/v1/service-accounts/{sa}/tokens"),
        ] {
            let (status, token, exp) = fx.mint(&route, &t1, None).await;
            match token {
                Some(token) if status.is_success() => {
                    if outlives(exp, t1_exp) {
                        failures.push(format!("{route}: child expires {exp:?}, after T1"));
                    }
                    children.push((route, token));
                }
                _ => failures.push(format!("{route}: mint -> {status}")),
            }
        }
        for (route, token) in &children {
            let status = fx.me(token).await;
            if status != StatusCode::OK {
                failures.push(format!("{route}: child before T1 is revoked -> {status}"));
            }
        }
        let revoke = fx.revoke(&fx.user, t1_id).await;
        for (route, token) in &children {
            let status = fx.me(token).await;
            if status != StatusCode::UNAUTHORIZED {
                failures.push(format!("{route}: child after T1 is revoked -> {status}"));
            }
        }
        fx.cleanup().await;

        assert!(revoke.is_success(), "control: revoke T1 -> {revoke}");
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// Revocation reaches every generation: T1 mints C, C mints G; revoking
    /// T1 ends both. A non-expiring parent bounds nothing by expiry but is
    /// still revoked with its children.
    #[tokio::test]
    async fn revoking_a_token_revokes_every_generation_it_minted() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let (t1, t1_id) = fx.token(fx.user.id, &["read:artifacts"], None).await;
        let (s1, c, c_exp) = fx.mint("/api/v1/auth/tokens", &t1, None).await;
        let c = c.unwrap_or_else(|| panic!("T1 mints C: {s1}"));
        let (s2, g, _) = fx.mint("/api/v1/profile/access-tokens", &c, None).await;
        let g = g.unwrap_or_else(|| panic!("C mints G: {s2}"));
        let before = (fx.me(&c).await, fx.me(&g).await);
        let revoke = fx.revoke(&fx.user, t1_id).await;
        let after = (fx.me(&c).await, fx.me(&g).await);
        // A repeat DELETE succeeds and writes no second row for T1.
        let repeat = fx.revoke(&fx.user, t1_id).await;
        // Each cascaded revocation is audited (fire-and-forget, so poll).
        let child_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM api_tokens WHERE parent_token_id IS NOT NULL AND user_id = $1",
        )
        .bind(fx.user.id)
        .fetch_all(&pool)
        .await
        .expect("child ids");
        let mut audited = 0_i64;
        for _ in 0..50 {
            audited = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_log WHERE resource_id = ANY($1) \
                 AND action = 'API_TOKEN_REVOKED' AND details->>'surface' = 'parent_revoked'",
            )
            .bind(&child_ids)
            .fetch_one(&pool)
            .await
            .expect("count audit rows");
            if audited >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let root_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log WHERE resource_id = $1 AND action = 'API_TOKEN_REVOKED'",
        )
        .bind(t1_id)
        .fetch_one(&pool)
        .await
        .expect("count root audit rows");
        let _ =
            sqlx::query("DELETE FROM audit_log WHERE resource_id = ANY($1) OR resource_id = $2")
                .bind(&child_ids)
                .bind(t1_id)
                .execute(&pool)
                .await;
        fx.cleanup().await;

        assert_eq!(c_exp, None, "a non-expiring parent leaves no expiry cap");
        assert_eq!(before, (StatusCode::OK, StatusCode::OK), "control");
        assert!(revoke.is_success(), "control: revoke T1 -> {revoke}");
        assert_eq!(
            after,
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
            "C and G after T1 is revoked"
        );
        assert_eq!(child_ids.len(), 2, "C and G record their parents");
        assert_eq!(audited, 2, "one audit row per cascaded revocation");
        assert!(repeat.is_success(), "a repeat DELETE succeeds: {repeat}");
        assert_eq!(root_rows, 1, "T1's revocation is audited once");
    }

    /// A JWT exchanged from an API token (`scopes: Some`) mints a token that
    /// expires no later than the JWT. An interactive session mints as
    /// before: the requested expiry, or none.
    #[tokio::test]
    async fn exchanged_jwt_bounds_the_mint_and_a_session_does_not() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let jwt_exp = Utc::now() + Duration::seconds(600);
        let exchanged = fx
            .auth
            .generate_tokens_with_scope_capped(
                &fx.user,
                Some(vec!["read:artifacts".to_string()]),
                None,
                Some(jwt_exp),
            )
            .expect("exchanged JWT")
            .access_token;
        let (s1, _, from_jwt) = fx.mint("/api/v1/auth/tokens", &exchanged, None).await;
        let session = fx.session(&fx.user);
        let (s2, _, from_session) = fx.mint("/api/v1/auth/tokens", &session, None).await;
        let (s3, _, from_session_30d) =
            fx.mint("/api/v1/users/me/tokens", &session, Some(30)).await;
        fx.cleanup().await;

        assert!(s1.is_success() && s2.is_success() && s3.is_success());
        assert!(
            !outlives(from_jwt, jwt_exp),
            "a token minted by an exchanged JWT expires {from_jwt:?}, after the JWT ({jwt_exp})"
        );
        assert_eq!(from_session, None, "a session mints a non-expiring token");
        assert!(
            from_session_30d.is_some_and(|e| e > Utc::now() + Duration::days(29)),
            "a session gets the expiry it asks for: {from_session_30d:?}"
        );
    }
    /// A device-grant CLI session is an interactive session: its JWT carries
    /// the granted scopes (`scopes: Some`) but belongs to a refresh session,
    /// so a 90-day mint is not capped at the 30-minute access JWT. The default
    /// `ak auth login` at a terminal uses the device grant when the server
    /// enables it. A scoped JWT with no refresh session (an exchange) is
    /// still capped, and so is the device session once it is signed out.
    #[tokio::test]
    async fn device_grant_session_mints_like_a_session() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let pair = crate::api::handlers::device::mint_device_tokens(
            &fx.auth,
            &fx.user,
            vec!["read:artifacts".to_string()],
        )
        .await
        .expect("device grant");
        let (s1, _, from_device) = fx
            .mint("/api/v1/auth/tokens", &pair.access_token, Some(90))
            .await;
        let (s2, _, from_device_none) = fx
            .mint("/api/v1/auth/tokens", &pair.access_token, None)
            .await;
        // The same kind of scoped JWT, never registered: capped at its exp.
        let unregistered = fx
            .auth
            .generate_tokens_with_scope(&fx.user, Some(vec!["read:artifacts".to_string()]), None)
            .expect("unregistered pair");
        let jwt_exp = DateTime::<Utc>::from_timestamp(
            fx.auth
                .validate_access_token(&unregistered.access_token)
                .expect("claims")
                .exp,
            0,
        )
        .expect("exp");
        let (s3, _, from_unregistered) = fx
            .mint("/api/v1/auth/tokens", &unregistered.access_token, Some(30))
            .await;
        // Sign the device session out (logout revokes its family): the door
        // refuses its JWT, and its presenter is no longer unbounded (the
        // revoked family is refused outright; without a live refresh row it
        // would at most be capped at the JWT's expiry).
        let family = fx
            .auth
            .validate_access_token(&pair.access_token)
            .expect("device claims")
            .family_id
            .expect("device family");
        fx.auth
            .revoke_refresh_token_family(family)
            .await
            .expect("sign out");
        let (s4, signed_out_token, _) = fx
            .mint("/api/v1/auth/tokens", &pair.access_token, Some(90))
            .await;
        let signed_out = fx
            .auth
            .mint_presenter_for_credential(&pair.access_token, fx.user.id)
            .await
            .map(|p| p.expires_at());
        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(fx.user.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM session_family_revocations WHERE family_id = $1")
            .bind(family)
            .execute(&pool)
            .await;
        fx.cleanup().await;

        assert!(
            s1.is_success() && s2.is_success() && s3.is_success(),
            "{s1} {s2} {s3}"
        );
        assert!(
            from_device.is_some_and(|e| e > Utc::now() + Duration::days(89)),
            "a device-grant session gets the expiry it asks for: {from_device:?}"
        );
        assert_eq!(
            from_device_none, None,
            "and no expiry when it asks for none"
        );
        assert!(
            !outlives(from_unregistered, jwt_exp),
            "a scoped JWT with no refresh session stays capped: {from_unregistered:?}"
        );
        assert_eq!(
            (s4, signed_out_token),
            (StatusCode::UNAUTHORIZED, None),
            "a signed-out device session cannot mint"
        );
        assert!(
            match &signed_out {
                Err(_) => true,
                Ok(cap) => cap.is_some_and(|e| e <= Utc::now() + Duration::hours(1)),
            },
            "a signed-out device session's presenter is refused or capped, never unbounded: \
             {signed_out:?}"
        );
    }
}
