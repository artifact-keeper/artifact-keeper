//! Public SSO flow endpoints (no auth middleware required).
//!
//! Handles OIDC login redirects, callbacks, and SAML endpoints.

use std::sync::Arc;

use axum::{
    async_trait,
    extract::{ConnectInfo, FromRequestParts, Path, Query, State},
    http::{request::Parts, HeaderMap},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

// #3713: the crate's `Json` rather than `axum::Json`, so a body this module
// refuses (a NUL in `code` included) is the 400 VALIDATION_ERROR envelope
// every other handler emits, not axum's 422 plain text (#1368).
use crate::api::extractors::{
    forwarded_headers_trusted, request_base_url_from_request, request_base_url_ignoring_forwarded,
    request_scheme_is_https, trusted_external_url, Json,
};
use crate::api::handlers::auth::{
    oidc_logout_hint_cookie, replace_oidc_logout_hint, secure_flag, set_auth_cookies,
    set_signed_in_cookies,
};
use crate::api::handlers::sso_binding;
use crate::api::validation::validate_outbound_sso_url;

use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::user::AuthProvider;
use crate::services::audit_service::{
    audit_fire_and_forget, federated_login_details, AuditAction, AuditEntry, ResourceType,
};
use crate::services::auth_config_service::SamlConfigRow;
use crate::services::auth_config_service::SsoProviderInfo;
use crate::services::auth_config_service::{allowed_signing_algs, AuthConfigService};
use crate::services::auth_service::{AuthService, FederatedCredentials};
use crate::services::http_client::{read_json_capped, MAX_OIDC_RESPONSE_BYTES};
use crate::services::metrics_service::AuthFailureReason;
use crate::services::oidc_service::resolve_federated_email;
use crate::services::saml_service::SamlService;

/// Body limit of the SAML assertion consumer service. The IdP posts its
/// whole signed response, base64 encoded, with every attribute and often its
/// certificate, so it is allowed more than the 64 KiB of the other `/auth`
/// routes (GHSA-4qv6-f2v2-mx56).
pub(crate) const SAML_ACS_BODY_LIMIT_BYTES: usize = 512 * 1024;

/// Create public SSO routes (no auth required).
///
/// The LDAP password login is not here: it is mounted from
/// [`ldap_login_router`] behind the login rate limiter (#5485).
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/providers", get(list_providers))
        .route("/oidc/callback", get(oidc_callback_generic))
        .route("/oidc/:id/login", get(oidc_login))
        .route("/oidc/:id/callback", get(oidc_callback))
        .route("/saml/:id/login", get(saml_login))
        .route(
            "/saml/:id/acs",
            post(saml_acs).layer(axum::extract::DefaultBodyLimit::max(
                SAML_ACS_BODY_LIMIT_BYTES,
            )),
        )
        .route("/exchange", post(exchange_code))
        .route("/complete", get(sso_complete))
}

/// Whether the SSO browser-binding cookie gets `Secure` (#5486): the same
/// decision as the auth cookies it leads to.
fn binding_cookie_secure(client_is_https: bool) -> bool {
    !secure_flag(client_is_https).is_empty()
}

/// Require the binding cookie of the login for `sso_state` (#5486) before the
/// state is consumed, auditing and counting a refusal like any other failed
/// SSO sign-in. Returns the binding value for the exchange code and how to
/// hand that code over: a browser login's session goes on the redirect to
/// `/callback`; a command-line login's code is only shown (see
/// [`sso_binding::callback_binding`]).
async fn require_callback_binding(
    state: &SharedState,
    headers: &HeaderMap,
    sso_state: &str,
    provider: &str,
) -> Result<(String, FederatedHandoff)> {
    match sso_binding::callback_binding(headers, &state.config.jwt_secret, sso_state) {
        Ok((binding, sso_binding::LoginClient::Browser)) => Ok((
            binding,
            FederatedHandoff::Callback {
                client_is_https: request_scheme_is_https(headers),
            },
        )),
        Ok((binding, sso_binding::LoginClient::Cli)) => Ok((binding, FederatedHandoff::Cli)),
        Err(e) => {
            record_sso_auth_failure(&e, AuthFailureReason::InvalidToken);
            audit_federated_login(
                state,
                AuditAction::LoginFailed,
                None,
                provider,
                serde_json::json!({ "reason": "sso_browser_binding" }),
            )
            .await;
            Err(e)
        }
    }
}

/// The LDAP username/password login, `POST /ldap/:id/login` (#5485).
///
/// Split out of [`router`] so `create_router` can put it behind the same
/// `login_rate_limit_middleware` as `POST /api/v1/auth/login`: it is a
/// password-guessing surface too, and it used to have only the API-wide
/// limiter. Its JSON body carries `username`, which the middleware peeks to
/// key the per-`(username, IP)` bucket.
pub fn ldap_login_router() -> Router<SharedState> {
    Router::new().route("/ldap/:id/login", post(ldap_login))
}

/// Fire-and-forget audit for a federated (SSO) login outcome (#1617 Phase 1).
///
/// Mirrors the fidelity of the local-password login audit: a successful
/// federated login emits [`AuditAction::Login`], a rejected attempt emits
/// [`AuditAction::LoginFailed`], both tagged with the originating provider so
/// the enterprise-auth paths (OIDC / SAML / LDAP) leave the same trail
/// compliance auditors already get for password login. A write failure never
/// fails the login (see [`audit_fire_and_forget`]); we never double-log a path
/// that is already audited elsewhere.
async fn audit_federated_login(
    state: &SharedState,
    action: AuditAction,
    user_id: Option<Uuid>,
    provider: &str,
    extra: serde_json::Value,
) {
    let actor_name = extra
        .get("username")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut entry = AuditEntry::new(action, ResourceType::User)
        .details(federated_login_details(provider, extra))
        .with_request_client_ip();
    if let Some(id) = user_id {
        entry = entry.user(id).resource(id);
    }
    if let Some(name) = actor_name {
        entry = entry.actor_name(name);
    }
    audit_fire_and_forget(state.db.clone(), entry).await;
}

/// Count a rejected OIDC, SAML or LDAP sign-in in `ak_auth_failures_total`
/// (#4676): only credential and policy refusals, `expired` when the
/// validator said so, never an IdP outage.
fn record_sso_auth_failure(err: &AppError, fallback: AuthFailureReason) {
    crate::services::metrics_service::record_auth_failure_for_error(
        crate::services::metrics_service::AuthFailureSurface::Sso,
        err,
        fallback,
    );
}

/// Refuse a login through a provider the operator has disabled (#5482).
///
/// The config getters load a provider by id or slug whatever its `is_enabled`
/// flag (the admin API needs that), so every login entry point and every
/// completion (OIDC callbacks, SAML ACS) checks the flag itself. A disabled
/// provider answers like a missing one: `GET /auth/sso/providers` does not
/// list it either.
fn require_enabled_provider(is_enabled: bool, kind: &str) -> Result<()> {
    if is_enabled {
        Ok(())
    } else {
        Err(AppError::NotFound(format!("{kind} provider not found")))
    }
}

/// Re-validate an OIDC endpoint URL against the outbound-URL SSRF guard
/// immediately before the server fetches it as a first hop. The shared
/// HTTP client's redirect policy only guards redirect hops, never the
/// initial request, so each server-side fetch target (discovery, token,
/// JWKS) is checked here.
///
/// Uses the dedicated `SsoDiscovery` context (issue #1891) so a configured,
/// trusted IdP at a private/internal address (e.g. an in-cluster Keycloak)
/// can be reached by setting `AK_SSRF_ALLOW_PRIVATE_CIDRS` to the IdP
/// host/CIDR (preferred) or `SSO_ALLOW_PRIVATE_IPS=true`, without relaxing
/// the upstream-proxy or webhook SSRF guards. Cloud-metadata, loopback and
/// link-local targets remain hard-blocked. When blocked for a private IP,
/// the error names the knobs so the failure is actionable.
fn validate_oidc_fetch_url(url: &str, label: &str) -> Result<()> {
    validate_outbound_sso_url(url, label)
}

// ---------------------------------------------------------------------------
// List enabled providers (public)
// ---------------------------------------------------------------------------

/// List all enabled SSO providers
#[utoipa::path(
    get,
    path = "/providers",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    responses(
        (status = 200, description = "List of enabled SSO providers", body = Vec<SsoProviderInfo>),
    )
)]
pub async fn list_providers(
    State(state): State<SharedState>,
) -> Result<Json<Vec<SsoProviderInfo>>> {
    let result = AuthConfigService::list_enabled_providers(&state.db).await?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// OIDC login redirect
// ---------------------------------------------------------------------------

/// Query parameters accepted by the OIDC login redirect.
#[derive(Debug, Deserialize, IntoParams)]
pub struct OidcLoginQuery {
    /// Optional OIDC `prompt` value forwarded to the IdP's authorization
    /// endpoint. Only `none` is accepted (silent check-sso): the web UI uses
    /// it to probe for an existing IdP session without ever rendering the
    /// IdP's login page. Any other value is rejected so the login redirect
    /// cannot be steered into unexpected IdP behaviours.
    prompt: Option<String>,
    /// `cli` when a command-line client starts the login (#5486): the client
    /// keeps the binding cookie from this response and sends it on
    /// `/exchange`, and the callback shows the exchange code instead of
    /// signing the browser in. Omit it for a browser login.
    client: Option<String>,
}

/// Query of `GET /saml/{id}/login`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SamlLoginQuery {
    /// `cli` when a command-line client starts the login (#5486); see the
    /// OIDC login's `client`.
    client: Option<String>,
}

/// Resolve the `prompt` value the login redirect forwards to the IdP.
///
/// `prompt=none` (OIDC Core 3.1.2.1) asks the IdP to answer WITHOUT any user
/// interaction: a live IdP session completes the code flow invisibly, no
/// session comes back as `login_required` on the callback. That is the whole
/// silent check-sso mechanism, so `none` is the only value forwarded; the
/// interactive values (`login`, `consent`, `select_account`) are not needed
/// by any current flow and are rejected rather than proxied blindly.
pub(crate) fn resolve_login_prompt(prompt: Option<&str>) -> Result<Option<&'static str>> {
    match prompt {
        None => Ok(None),
        Some("none") => Ok(Some("none")),
        Some(_) => Err(AppError::Validation(
            "Unsupported prompt value: only prompt=none is supported".to_string(),
        )),
    }
}

/// Fetch and parse an IdP's OpenID discovery document.
///
/// Shared by the login and callback legs: both need the same document (one
/// for `authorization_endpoint`, one for `token_endpoint`) and both must go
/// through the SSO trust class -- the connect-time SSRF check that honors
/// `SSO_ALLOW_PRIVATE_IPS` / `AK_SSRF_ALLOW_PRIVATE_CIDRS` for the configured
/// IdP (issue #2380) -- and the same response-size cap.
async fn fetch_oidc_discovery(issuer_url: &str) -> Result<serde_json::Value> {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        issuer_url.trim_end_matches('/')
    );
    validate_oidc_fetch_url(&discovery_url, "OIDC discovery URL")?;
    let http_client = crate::services::http_client::sso_client();
    let discovery_response = http_client
        .get(&discovery_url)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to fetch OIDC discovery: {e}")))?;
    let discovery_response =
        crate::services::http_client::require_idp_success(discovery_response, "OIDC discovery")
            .await
            .map_err(AppError::Internal)?;
    read_json_capped(discovery_response, MAX_OIDC_RESPONSE_BYTES)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse OIDC discovery: {e}")))
}

/// Send the token request `form`, which carries the client secret, to
/// `token_endpoint` and return its JSON answer. A redirect to another origin is
/// not followed ([`credentialed_sso_client`]) and fails with its status.
///
/// [`credentialed_sso_client`]: crate::services::http_client::credentialed_sso_client
async fn request_oidc_tokens(
    token_endpoint: &str,
    form: &[(&str, &str)],
) -> Result<serde_json::Value> {
    let response = crate::services::http_client::credentialed_sso_client()
        .post(token_endpoint)
        .form(form)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Token exchange failed: {e}")))?;
    crate::services::http_client::read_idp_token_response(response, "OIDC token endpoint")
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse token response: {e}")))
}

/// Build the [`SamlService`] for a stored config with the ACS URL the caller
/// resolved for *this* request.
///
/// `saml_login` and `saml_acs` must construct the service identically:
/// `acs_url` and `expected_acs` are derived from the same resolved path
/// segment on both sides, so the `AssertionConsumerServiceURL` we advertise
/// and the `Destination`/`Recipient` we accept are one string.
fn saml_service_from_row(
    db: sqlx::PgPool,
    row: &SamlConfigRow,
    acs_url: &str,
    expected_acs: Option<&str>,
) -> SamlService {
    SamlService::from_db_config(
        db,
        row.id,
        &row.entity_id,
        &row.sso_url,
        row.slo_url.as_deref(),
        Some(&row.certificate),
        &row.sp_entity_id,
        acs_url,
        expected_acs,
        &row.name_id_format,
        &row.attribute_mapping,
        row.sign_requests,
        row.require_signed_assertions,
        row.admin_group.as_deref(),
    )
}

/// Initiate OIDC login redirect
#[utoipa::path(
    get,
    path = "/oidc/{id}/login",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "OIDC provider configuration ID"),
        OidcLoginQuery,
    ),
    responses(
        (status = 307, description = "Redirect to OIDC authorization endpoint"),
        (status = 400, description = "Unsupported prompt value", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "OIDC provider not found", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn oidc_login(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
    Query(query): Query<OidcLoginQuery>,
    headers: HeaderMap,
    base_url: OidcBaseUrl,
) -> Result<Response> {
    // 0. Validate the optional prompt before any session/state is created so
    //    a rejected request leaves nothing behind.
    let prompt = resolve_login_prompt(query.prompt.as_deref())?;
    let client = sso_binding::LoginClient::from_query(query.client.as_deref())?;

    // 1. Get decrypted OIDC config
    let (row, _client_secret) = AuthConfigService::get_oidc_decrypted(&state.db, id).await?;
    require_enabled_provider(row.is_enabled, "OIDC")?;

    // 2. If PKCE is enabled for this provider, generate a verifier and stash
    //    it in the SSO session for use on callback.
    let pkce_verifier = if row.pkce_enabled {
        Some(crate::services::auth_config_service::generate_pkce_verifier())
    } else {
        None
    };

    let session = AuthConfigService::create_sso_session_with_pkce_state_prefix(
        &state.db,
        "oidc",
        id,
        pkce_verifier.clone(),
        match client {
            sso_binding::LoginClient::Browser => "",
            sso_binding::LoginClient::Cli => sso_binding::CLI_OIDC_STATE_PREFIX,
        },
    )
    .await?;
    let state_str = session.state;
    let nonce_str = session.nonce.unwrap_or_default();

    // 3. Fetch OIDC discovery document to find authorization_endpoint
    let discovery = fetch_oidc_discovery(&row.issuer_url).await?;

    let authorization_endpoint = discovery["authorization_endpoint"]
        .as_str()
        .ok_or_else(|| {
            AppError::Internal("OIDC discovery missing authorization_endpoint".into())
        })?;

    // 4. Build redirect_uri from attribute_mapping, falling back to an
    //    externally visible absolute URL derived from the request.
    let redirect_uri = resolve_oidc_redirect_uri(&row.attribute_mapping, &id, base_url.as_str());
    if let Some(hint) = insecure_redirect_uri_hint(
        &redirect_uri,
        &row.attribute_mapping,
        trusted_external_url().is_some(),
    ) {
        tracing::warn!(provider = %row.name, "{hint}");
    }

    // 5. Build authorization URL
    let scope = oidc_request_scope(&row.scopes);

    let mut auth_url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
        authorization_endpoint,
        urlencoding::encode(&row.client_id),
        urlencoding::encode(&redirect_uri),
        urlencoding::encode(&scope),
        urlencoding::encode(&state_str),
        urlencoding::encode(&nonce_str),
    );

    // 6. Append PKCE S256 challenge if enabled (issue #1091).
    if let Some(verifier) = pkce_verifier.as_deref() {
        let challenge = crate::services::auth_config_service::pkce_challenge_s256(verifier);
        auth_url.push_str("&code_challenge=");
        auth_url.push_str(&urlencoding::encode(&challenge));
        auth_url.push_str("&code_challenge_method=S256");
    }

    // 7. Forward the validated prompt (silent check-sso). The explicit
    //    "Sign in with ..." button never sends `prompt`, so its behaviour is
    //    byte-for-byte unchanged.
    if let Some(prompt) = prompt {
        auth_url.push_str("&prompt=");
        auth_url.push_str(prompt);
    }

    // 8. Bind the login to this browser (#5486): the callback is refused
    //    without this cookie, so a state minted here cannot be completed in
    //    another browser.
    let mut response = Redirect::temporary(&auth_url).into_response();
    sso_binding::set_binding_cookie(
        response.headers_mut(),
        &state.config.jwt_secret,
        &state_str,
        binding_cookie_secure(request_scheme_is_https(&headers)),
    );
    Ok(response)
}

/// The space-separated `scope` sent on both the authorization request and the
/// token request, so the two always agree (#4699).
pub(crate) fn oidc_request_scope(scopes: &[String]) -> String {
    if scopes.is_empty() {
        "openid profile email".to_string()
    } else {
        scopes.join(" ")
    }
}

/// The error for a token response that carries no `id_token` (#4699): a 502
/// naming the provider, plus the IdP's own OAuth `error` code when it sent
/// one, so an operator can tell an IdP-side misconfiguration from a backend
/// fault. Only the short `error` code is echoed, never the response body.
pub(crate) fn missing_id_token_error(
    provider_name: &str,
    token_response: &serde_json::Value,
) -> AppError {
    let idp_error = token_response["error"]
        .as_str()
        .map(|code| code.chars().take(64).collect::<String>())
        .map(|code| format!(" (IdP error: {code})"))
        .unwrap_or_default();
    AppError::OidcNoIdToken(format!(
        "OIDC provider '{provider_name}' returned no id_token from its token endpoint{idp_error}. \
         Check that the provider's scopes include 'openid' and that the IdP application \
         is allowed to issue ID tokens."
    ))
}

// ---------------------------------------------------------------------------
// OIDC callback
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
pub struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
    error_uri: Option<String>,
}

/// The OIDC/OAuth error codes that mean "the authorization server needs user
/// interaction" (OIDC Core 3.1.2.6). An IdP returns them (instead of showing
/// UI) precisely when the request carried `prompt=none`, so together they are
/// the "no live IdP session" answer to a silent check-sso probe — an expected
/// outcome for an anonymous visitor, not a login failure.
pub(crate) fn is_interaction_required_error(error: &str) -> bool {
    matches!(
        error,
        "login_required"
            | "interaction_required"
            | "consent_required"
            | "account_selection_required"
    )
}

/// Where a denied silent check-sso attempt lands: the frontend callback page
/// with a `silent_denied` marker and deliberately NO error payload. The web
/// UI treats it as "remain anonymous" (records the attempt and returns the
/// user to where they were); it must never render an error for it.
pub(crate) const SILENT_DENIED_CALLBACK_URL: &str = "/callback?silent_denied=1";

/// Classification of an OIDC authorization callback (RFC 6749 4.1.2 / 4.1.2.1).
#[derive(Debug, PartialEq, Eq)]
enum OidcCallbackOutcome {
    Proceed {
        code: String,
        state: String,
    },
    /// The IdP answered a silent (`prompt=none`) probe with one of the
    /// interaction-required error codes: the visitor simply has no live IdP
    /// session. Not an error — the browser is sent back to the frontend
    /// callback with `silent_denied=1` so it can stay anonymous quietly.
    SilentDenied,
    IdpError {
        error: String,
        description: Option<String>,
    },
    Malformed,
}

/// Pure classifier for an OIDC callback's query parameters.
///
/// An IdP error response (RFC 6749 4.1.2.1) carries `error` and no `code`, so
/// it MUST be checked first; otherwise the missing `code` would be misread as
/// a malformed callback. Within the error family, the interaction-required
/// codes (OIDC Core 3.1.2.6) classify as [`OidcCallbackOutcome::SilentDenied`]
/// because they are the expected "no IdP session" answer to a `prompt=none`
/// probe, never a failure to surface. A well-formed success carries non-empty
/// `code` and `state`; anything else is malformed.
fn classify_oidc_callback(params: &OidcCallbackQuery) -> OidcCallbackOutcome {
    if let Some(error) = params.error.as_deref().filter(|s| !s.is_empty()) {
        if is_interaction_required_error(error) {
            return OidcCallbackOutcome::SilentDenied;
        }
        return OidcCallbackOutcome::IdpError {
            error: error.to_string(),
            description: params
                .error_description
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        };
    }

    match (
        params.code.as_deref().filter(|s| !s.is_empty()),
        params.state.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(code), Some(state)) => OidcCallbackOutcome::Proceed {
            code: code.to_string(),
            state: state.to_string(),
        },
        _ => OidcCallbackOutcome::Malformed,
    }
}

/// A callback that passed [`resolve_oidc_callback`]: either a `code`/`state`
/// pair to exchange, or a silent-probe denial to relay to the frontend
/// without any error payload.
#[derive(Debug, PartialEq, Eq)]
enum ResolvedOidcCallback {
    Proceed { code: String, state: String },
    SilentDenied,
}

/// Resolve an OIDC callback's `code` and `state` before any session lookup or
/// IdP exchange.
///
/// Distinguishes "malformed callback" (the client sent us garbage) from
/// "state mismatch / CSRF" (the client sent us well-formed but unrecognized
/// state). Without this split, an empty state hits the SSO session lookup,
/// misses, and returns 401, which leaks the ordering of our auth checks and
/// confuses legitimate clients that crash mid-redirect.
///
/// Returns `AppError::Validation` (400) for missing/empty parameters and
/// `AppError::Authentication` (401) when the IdP itself redirected back with
/// an error (RFC 6749 4.1.2.1) — except the interaction-required family,
/// which resolves to [`ResolvedOidcCallback::SilentDenied`]: the expected
/// anonymous answer to a `prompt=none` probe, handled with a clean redirect
/// rather than an error status. The CSRF replay defense (401) still fires for
/// non-empty state values that don't match a cached session.
fn resolve_oidc_callback(params: &OidcCallbackQuery) -> Result<ResolvedOidcCallback> {
    match classify_oidc_callback(params) {
        OidcCallbackOutcome::Proceed { code, state } => {
            Ok(ResolvedOidcCallback::Proceed { code, state })
        }
        OidcCallbackOutcome::SilentDenied => {
            tracing::debug!(
                idp_error = ?params.error,
                "silent SSO probe denied by IdP (no live session); returning anonymous"
            );
            Ok(ResolvedOidcCallback::SilentDenied)
        }
        OidcCallbackOutcome::IdpError { error, description } => {
            tracing::warn!(
                idp_error = %error,
                idp_error_uri = ?params.error_uri,
                "OIDC IdP returned an error on callback"
            );
            Err(AppError::Authentication(format!(
                "SSO login failed: {}",
                description.unwrap_or(error)
            )))
        }
        OidcCallbackOutcome::Malformed => Err(AppError::Validation(
            "Invalid OIDC callback parameters: code and state are required".to_string(),
        )),
    }
}

/// Complete a silent (`prompt=none`) probe that the IdP answered with an
/// interaction-required error: consume the one-time SSO session (best effort,
/// so the state value cannot be replayed) and send the browser back to the
/// frontend callback with `silent_denied=1` and NO error payload. The
/// frontend treats that as "remain anonymous" — the user must never see an
/// error UI or a visible IdP login page they did not ask for.
async fn finish_silent_denied(state: &SharedState, sso_state: Option<&str>) -> Response {
    if let Some(s) = sso_state.filter(|s| !s.is_empty()) {
        // A miss is irrelevant here: nothing is exchanged on this path, the
        // lookup exists purely to burn the single-use session row.
        let _ = AuthConfigService::validate_sso_session(&state.db, s).await;
    }
    Redirect::temporary(SILENT_DENIED_CALLBACK_URL).into_response()
}

/// Handle OIDC authorization callback
#[utoipa::path(
    get,
    path = "/oidc/{id}/callback",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "OIDC provider configuration ID"),
        OidcCallbackQuery,
    ),
    responses(
        (status = 307, description = "Redirect to frontend with exchange code, or to /callback?silent_denied=1 when a prompt=none probe found no IdP session"),
        (status = 200, description = "A login started with client=cli: a text/plain page showing the exchange code; no session is set in the browser", content_type = "text/plain"),
        (status = 400, description = "Invalid callback parameters", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "IdP error, invalid/expired SSO state, a login not started in this browser (#5486), or an ID token signed with an algorithm outside the provider's allowed_signing_algs (#6810)", body = crate::api::openapi::ErrorResponse),
        (status = 500, description = "The provider's stored allowed_signing_algs setting is invalid (#6810)", body = crate::api::openapi::ErrorResponse),
        (status = 502, description = "The IdP's token response carried no id_token (code OIDC_NO_ID_TOKEN)", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn oidc_callback(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
    Query(params): Query<OidcCallbackQuery>,
    headers: HeaderMap,
    base_url: OidcBaseUrl,
) -> Result<Response> {
    // Resolve parameter shape BEFORE hitting the session store. Empty state or
    // code is a malformed callback (400), an IdP error redirect is a 401, not a
    // CSRF failure. See `resolve_oidc_callback` doc comment.
    let (auth_code, sso_state) = match resolve_oidc_callback(&params)? {
        ResolvedOidcCallback::Proceed { code, state } => (code, state),
        ResolvedOidcCallback::SilentDenied => {
            return Ok(finish_silent_denied(&state, params.state.as_deref()).await);
        }
    };

    // Validate SSO session (CSRF check), then delegate to shared logic.
    //
    // Security: the path id MUST match the provider_id that was bound to the
    // SSO session at login time. Without this check, an attacker can mint a
    // valid (state, code) pair against provider A and replay the callback at
    // /oidc/{B}/callback so the PKCE code_verifier and code travel to
    // provider B's token endpoint. We derive provider_id from the session
    // (the authoritative side) and reject if the URL path disagrees.
    //
    // #5486: and the state must have been minted for THIS browser, checked
    // before the state is consumed.
    let (binding, handoff) = require_callback_binding(&state, &headers, &sso_state, "oidc").await?;
    let session = AuthConfigService::validate_sso_session(&state.db, &sso_state)
        .await
        .inspect_err(|e| record_sso_auth_failure(e, AuthFailureReason::InvalidToken))?;
    if session.provider_id != id {
        let err = AppError::Authentication("SSO state does not match provider".to_string());
        record_sso_auth_failure(&err, AuthFailureReason::InvalidToken);
        return Err(err);
    }
    oidc_callback_inner(
        state,
        session.provider_id,
        auth_code,
        session.nonce,
        session.pkce_code_verifier,
        base_url,
        binding,
        handoff,
    )
    .await
}

/// Handle OIDC callback without provider UUID in the path.
///
/// Identity providers are typically configured with a single, stable redirect
/// URI like `/api/v1/auth/sso/oidc/callback`. This handler resolves the
/// correct provider from the `state` query parameter, which maps back to the
/// SSO session that was created during the login redirect.
pub async fn oidc_callback_generic(
    State(state): State<SharedState>,
    Query(params): Query<OidcCallbackQuery>,
    headers: HeaderMap,
    base_url: OidcBaseUrl,
) -> Result<Response> {
    // Resolve parameter shape BEFORE hitting the session store. See
    // `resolve_oidc_callback` doc comment.
    let (auth_code, sso_state) = match resolve_oidc_callback(&params)? {
        ResolvedOidcCallback::Proceed { code, state } => (code, state),
        ResolvedOidcCallback::SilentDenied => {
            return Ok(finish_silent_denied(&state, params.state.as_deref()).await);
        }
    };

    // The state must have been minted for this browser (#5486), then the SSO
    // session is consumed and resolves the provider.
    let (binding, handoff) = require_callback_binding(&state, &headers, &sso_state, "oidc").await?;
    let session = AuthConfigService::validate_sso_session(&state.db, &sso_state)
        .await
        .inspect_err(|e| record_sso_auth_failure(e, AuthFailureReason::InvalidToken))?;
    oidc_callback_inner(
        state,
        session.provider_id,
        auth_code,
        session.nonce,
        session.pkce_code_verifier,
        base_url,
        binding,
        handoff,
    )
    .await
}

/// Shared OIDC callback logic used by both the provider-specific and generic
/// callback handlers. Assumes the SSO session has already been validated and
/// its browser binding (#5486) checked; `binding` is carried into the
/// exchange code.
#[allow(clippy::too_many_arguments)]
async fn oidc_callback_inner(
    state: SharedState,
    provider_id: Uuid,
    authorization_code: String,
    session_nonce: Option<String>,
    pkce_code_verifier: Option<String>,
    base_url: OidcBaseUrl,
    binding: String,
    handoff: FederatedHandoff,
) -> Result<Response> {
    // 1. Get decrypted OIDC config
    let (row, client_secret) =
        AuthConfigService::get_oidc_decrypted(&state.db, provider_id).await?;
    // Re-checked here, not only at login: a login started before the
    // operator disabled the provider must not be completable (#5482).
    require_enabled_provider(row.is_enabled, "OIDC")?;
    // A stored value that no longer parses refuses the sign-in rather than
    // dropping the restriction.
    let allowed_algs = allowed_signing_algs(&row.attribute_mapping).map_err(|e| {
        tracing::error!(provider_id = %provider_id, "OIDC provider refused sign-in: {e}");
        AppError::Internal("OIDC provider allowed_signing_algs setting is invalid".into())
    })?;

    // 2. Fetch OIDC discovery for token_endpoint
    let discovery = fetch_oidc_discovery(&row.issuer_url).await?;
    let http_client = crate::services::http_client::sso_client();

    let token_endpoint = discovery["token_endpoint"]
        .as_str()
        .ok_or_else(|| AppError::Internal("OIDC discovery missing token_endpoint".into()))?;
    validate_oidc_fetch_url(token_endpoint, "OIDC token endpoint")?;

    // 3. Build redirect_uri (must match the one used in the login request)
    let redirect_uri =
        resolve_oidc_redirect_uri(&row.attribute_mapping, &provider_id, base_url.as_str());

    // 4. Exchange authorization code for tokens (with PKCE verifier when present).
    //    `scope` repeats the authorization request's scopes: Microsoft Entra's
    //    v2 token endpoint returns an id_token only when the token request
    //    itself carries `openid` (#4699). RFC 6749 permits it here and other
    //    IdPs ignore it.
    let scope = oidc_request_scope(&row.scopes);
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", &authorization_code),
        ("redirect_uri", &redirect_uri),
        ("client_id", &row.client_id),
        ("client_secret", &client_secret),
        ("scope", &scope),
    ];
    if let Some(verifier) = pkce_code_verifier.as_deref() {
        form.push(("code_verifier", verifier));
    }
    let token_response = request_oidc_tokens(token_endpoint, &form).await?;

    let id_token = token_response["id_token"]
        .as_str()
        .ok_or_else(|| missing_id_token_error(&row.name, &token_response))?;

    // Capture the access_token for a later userinfo group fetch (#2831). GitLab
    // delivers only DIRECT memberships in the id_token; the effective set incl.
    // inherited subgroups is read from /userinfo with this bearer token. Absent
    // ⇒ userinfo is skipped and id_token groups are used as-is.
    let access_token = token_response["access_token"].as_str().map(str::to_owned);

    // 5. Verify ID token signature and validate standard claims
    let claims = match validate_id_token(
        &http_client,
        id_token,
        &discovery,
        &row.client_id,
        &row.issuer_url,
        session_nonce.as_deref(),
        row.allow_legacy_rsa_keys,
        allowed_algs.as_deref(),
    )
    .await
    {
        Ok(claims) => claims,
        Err(IdTokenError::SigningAlg(refusal)) => {
            let err = AppError::Authentication(
                "ID token signing algorithm is not allowed for this provider".into(),
            );
            record_sso_auth_failure(&err, AuthFailureReason::InvalidToken);
            tracing::warn!(
                provider_id = %provider_id,
                alg = ?refusal.alg(),
                reason = refusal.reason(),
                "Refused an OIDC ID token outside the provider's allowed_signing_algs"
            );
            audit_federated_login(
                &state,
                AuditAction::LoginFailed,
                None,
                "oidc",
                serde_json::json!({
                    "reason": refusal.reason(),
                    "provider_id": provider_id,
                }),
            )
            .await;
            return Err(err);
        }
        Err(IdTokenError::Invalid(e)) => {
            record_sso_auth_failure(&e, AuthFailureReason::InvalidToken);
            return Err(e);
        }
    };

    // 6. Extract user claims (using attribute_mapping overrides when configured)
    let attr = &row.attribute_mapping;

    let username_claim = resolve_oidc_claim_name(attr, "username_claim", "preferred_username");
    let email_claim = resolve_oidc_claim_name(attr, "email_claim", "email");
    let group_claim_candidates = oidc_groups_claim_candidates(attr);

    let sub = oidc_subject(&claims)
        .inspect_err(|e| record_sso_auth_failure(e, AuthFailureReason::InvalidToken))?;

    let email = oidc_provisioning_email(&claims, email_claim, &sub);

    let preferred_username = claims[username_claim]
        .as_str()
        .or_else(|| claims["email"].as_str())
        .unwrap_or(&sub)
        .to_string();

    let display_name = oidc_display_name(&claims, attr);

    let id_token_groups = extract_oidc_groups(&claims, &group_claim_candidates);

    // Read admin group setting from DB attribute_mapping, falling back to env
    let required_admin_group = attr
        .get("admin_group")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| std::env::var("OIDC_ADMIN_GROUP").ok());

    // 6a. Merge in group memberships from the userinfo endpoint (#2831).
    //
    // GitLab (and OIDC providers that separate direct vs effective membership)
    // deliver only DIRECT groups in the id_token (`groups_direct`) and the full
    // EFFECTIVE set incl. inherited subgroups at `/oauth/userinfo` (`groups`).
    // Reading the id_token alone misses inherited subgroups, so we also fetch
    // userinfo (default-on; opt-out via attribute_mapping.fetch_userinfo_groups)
    // and union the two sets. The fetch is gated so it only fires when groups
    // are actually consumed (group→group mapping or admin-group elevation), and
    // is NON-FATAL: any failure degrades to id_token groups only and login still
    // succeeds.
    let want_userinfo_groups = (row.map_groups_to_groups || required_admin_group.is_some())
        && userinfo_groups_enabled(attr);

    let userinfo_groups: Vec<String> = if want_userinfo_groups {
        match discovery["userinfo_endpoint"].as_str() {
            None => {
                tracing::debug!(
                    "OIDC discovery has no userinfo_endpoint; using id_token groups only"
                );
                Vec::new()
            }
            Some(endpoint) => match validate_oidc_fetch_url(endpoint, "OIDC userinfo endpoint") {
                Err(e) => {
                    tracing::warn!(error = %e, "OIDC userinfo endpoint failed SSRF guard; skipping");
                    Vec::new()
                }
                Ok(()) => {
                    fetch_userinfo_groups(
                        &http_client,
                        endpoint,
                        access_token.as_deref(),
                        &group_claim_candidates,
                    )
                    .await
                }
            },
        }
    } else {
        Vec::new()
    };

    let groups = merge_group_sets(id_token_groups, userinfo_groups);

    // 7. Authenticate via federated flow (find/create user + generate tokens)
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));

    let (user, tokens) = match auth_service
        .authenticate_federated(
            AuthProvider::Oidc,
            FederatedCredentials {
                external_id: sub,
                username: preferred_username.clone(),
                email,
                display_name,
                groups: groups.clone(),
                required_admin_group,
                // #2057: only provision a new local user when the provider's
                // "Auto Create Users" switch is enabled.
                auto_create_users: row.auto_create_users,
                // #5483: bind the account to this provider.
                provider_id: Some(provider_id),
            },
        )
        .await
    {
        Ok(result) => result,
        Err(e) => {
            record_sso_auth_failure(&e, AuthFailureReason::Scope);
            audit_federated_login(
                &state,
                AuditAction::LoginFailed,
                None,
                "oidc",
                serde_json::json!({ "username": preferred_username }),
            )
            .await;
            return Err(e);
        }
    };

    // 7a. Issue #1094: when map_groups_to_groups is enabled, reflect the
    //     OIDC group claim values as Artifact Keeper group memberships.
    //     Auto-create groups (tagged with external_source = 'oidc') on first
    //     sight and reconcile membership so removed groups drop their members.
    if row.map_groups_to_groups {
        if let Err(e) =
            sync_oidc_groups_to_local_groups(&state.db, user.id, provider_id, &groups).await
        {
            tracing::warn!(
                error = %e,
                user_id = %user.id,
                provider_id = %provider_id,
                "Failed to sync OIDC groups to local groups; user login still succeeds"
            );
        }
    }

    // 8. TOTP step if enrolled (#5484), audit, exchange code bound to this
    //    browser's login (#5486), cookies.
    let mut response = complete_federated_login(
        &state,
        &auth_service,
        &user,
        &tokens,
        "oidc",
        &binding,
        handoff,
    )
    .await?;

    // 9. #6505: keep the id_token in this browser for the RP-initiated
    //    logout's `id_token_hint`, when the provider enables it. Only a
    //    completed sign-in does: its session cookies came with the removal of
    //    any earlier hint (`set_signed_in_cookies`), which this login's own
    //    hint replaces. A TOTP challenge (#5484) sets no cookie before the
    //    second factor, the hint included, and TOTP verify then removes any
    //    hint, so an OIDC user who enrolled Artifact Keeper TOTP gets a local
    //    logout only (#6744).
    if let FederatedHandoff::Callback { client_is_https } = handoff {
        let hint = rp_initiated_logout_enabled(attr)
            .then(|| oidc_logout_hint_cookie(id_token, client_is_https))
            .flatten();
        if let Some(hint) = hint {
            // Sets the hint only where a session was issued (the removal is
            // there to replace); on a TOTP challenge it sets nothing.
            replace_oidc_logout_hint(response.headers_mut(), hint);
        }
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// OIDC RP-initiated logout (#6505)
// ---------------------------------------------------------------------------

/// Whether signing out of Artifact Keeper also ends the provider's session
/// (`attribute_mapping.rp_initiated_logout`, off by default).
pub(crate) fn rp_initiated_logout_enabled(attribute_mapping: &serde_json::Value) -> bool {
    attribute_mapping
        .get("rp_initiated_logout")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// The origin (`scheme://host[:port]`) of an absolute http(s) URL.
fn http_origin(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}

/// The origins a `post_logout_redirect_uri` may point at: this instance's
/// externally visible base URL (as trusted for the login `redirect_uri`,
/// #4143), the origin of the provider's pinned `redirect_uri`, and the
/// `CORS_ORIGINS` the web UI may be served from.
pub(crate) fn post_logout_redirect_origins(
    base_url: &str,
    attribute_mapping: &serde_json::Value,
    cors_origins: Option<&str>,
) -> Vec<String> {
    let pinned = attribute_mapping
        .get("redirect_uri")
        .and_then(serde_json::Value::as_str);
    std::iter::once(base_url)
        .chain(pinned)
        .chain(cors_origins.unwrap_or_default().split(','))
        .filter_map(|u| http_origin(u.trim()))
        .collect()
}

/// The provider's `post_logout_redirect_uri`, only when its origin is one of
/// `allowed_origins`. Never taken from the request, so logout cannot be
/// turned into an open redirect; a configured URI outside the allow-list is
/// dropped (the IdP then shows its own signed-out page) and logged.
pub(crate) fn allowed_post_logout_redirect<'a>(
    attribute_mapping: &'a serde_json::Value,
    allowed_origins: &[String],
) -> Option<&'a str> {
    let uri = attribute_mapping
        .get("post_logout_redirect_uri")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())?;
    let allowed = crate::services::auth_config_service::validate_post_logout_redirect_uri(uri)
        .is_ok()
        && http_origin(uri).is_some_and(|origin| allowed_origins.contains(&origin));
    if !allowed {
        tracing::warn!(
            post_logout_redirect_uri = %uri,
            allowed_origins = ?allowed_origins,
            "OIDC post_logout_redirect_uri is not on an allowed origin (this instance, the \
             provider's redirect_uri, CORS_ORIGINS); sending the logout without it"
        );
        return None;
    }
    Some(uri)
}

/// The RP-initiated logout URL (OpenID Connect RP-Initiated Logout 1.0):
/// `end_session_endpoint` with `client_id`, `id_token_hint` and
/// `post_logout_redirect_uri` appended to any query it already has. `None`
/// for an endpoint that is not an absolute URL, or that is plain http while
/// the issuer is not (the hint must not travel in clear text).
pub(crate) fn build_end_session_url(
    end_session_endpoint: &str,
    issuer_url: &str,
    client_id: &str,
    id_token_hint: Option<&str>,
    post_logout_redirect_uri: Option<&str>,
) -> Option<String> {
    let mut url = url::Url::parse(end_session_endpoint).ok()?;
    let issuer_is_http = url::Url::parse(issuer_url).is_ok_and(|issuer| issuer.scheme() == "http");
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => issuer_is_http,
        _ => false,
    };
    if !scheme_ok || url.host_str().is_none() {
        return None;
    }
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("client_id", client_id);
        if let Some(hint) = id_token_hint {
            query.append_pair("id_token_hint", hint);
        }
        if let Some(uri) = post_logout_redirect_uri {
            query.append_pair("post_logout_redirect_uri", uri);
        }
    }
    Some(url.into())
}

/// The claims of the id_token kept as the logout hint, decoded without
/// verifying its signature: it is only ever sent back to the IdP that issued
/// it, and is matched against a configured provider (and the signed-in user)
/// before that.
pub(crate) fn logout_hint_claims(id_token: &str) -> Option<serde_json::Value> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let payload = id_token.split('.').nth(1)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

/// Whether the hint's `iss` is this provider's issuer and its `aud` names
/// this provider's client.
pub(crate) fn logout_hint_matches_provider(
    claims: &serde_json::Value,
    issuer_url: &str,
    client_id: &str,
) -> bool {
    let issuer_matches = claims["iss"]
        .as_str()
        .is_some_and(|iss| iss.trim_end_matches('/') == issuer_url.trim_end_matches('/'));
    let audience_matches = match &claims["aud"] {
        serde_json::Value::String(aud) => aud == client_id,
        serde_json::Value::Array(auds) => auds.iter().any(|a| a.as_str() == Some(client_id)),
        _ => false,
    };
    issuer_matches && audience_matches
}

/// Where to send the browser to end its session at the OIDC provider (#6505),
/// or `None`. Never an error: the local logout has already happened.
///
/// Driven by the `id_token_hint` this browser holds; without one nothing is
/// fetched. The hint names the provider: an enabled OIDC provider with
/// `rp_initiated_logout`, whose issuer is the hint's `iss` and whose client is
/// in its `aud`. When the request is signed in (`user_id`), the hint must also
/// be that user's own (same provider, `sub` = the user's `external_id`), so a
/// hint left behind by an earlier user of the browser is never sent. When it
/// is not (the access token already expired), the hint alone identifies the
/// session, so an idle user's sign-out still reaches the IdP; the resulting
/// URL carries nothing the caller did not already hold.
pub(crate) async fn oidc_end_session_url(
    db: &sqlx::PgPool,
    user_id: Option<Uuid>,
    id_token_hint: Option<&str>,
    base_url: &str,
) -> Option<String> {
    let hint = id_token_hint.filter(|h| !h.is_empty())?;
    let Some(claims) = logout_hint_claims(hint) else {
        tracing::debug!("RP-initiated logout: the hint cookie is not a JWT; ignored");
        return None;
    };
    let signed_in_as: Option<(Option<Uuid>, Option<String>)> = match user_id {
        None => None,
        Some(user_id) => Some(
            sqlx::query_as(
                "SELECT auth_provider_id, external_id FROM users \
                 WHERE id = $1 AND auth_provider = 'oidc'",
            )
            .bind(user_id)
            .fetch_optional(db)
            .await
            .inspect_err(|e| tracing::warn!(error = %e, "RP-initiated logout: user lookup failed"))
            .ok()
            .flatten()
            .unwrap_or((None, None)),
        ),
    };
    if let Some((_, external_id)) = &signed_in_as {
        if external_id.is_none() || claims["sub"].as_str() != external_id.as_deref() {
            tracing::debug!("RP-initiated logout: the hint is not the signed-in user's; ignored");
            return None;
        }
    }
    let providers = AuthConfigService::list_oidc(db)
        .await
        .inspect_err(|e| tracing::warn!(error = %e, "RP-initiated logout: provider lookup failed"))
        .ok()?;
    let row = providers.into_iter().find(|p| {
        p.is_enabled
            && rp_initiated_logout_enabled(&p.attribute_mapping)
            && logout_hint_matches_provider(&claims, &p.issuer_url, &p.client_id)
            && signed_in_as
                .as_ref()
                .is_none_or(|(provider_id, _)| *provider_id == Some(p.id))
    })?;
    let discovery = match fetch_oidc_discovery(&row.issuer_url).await {
        Ok(discovery) => discovery,
        Err(e) => {
            tracing::warn!(error = %e, provider = %row.name, "RP-initiated logout: discovery failed; the IdP session stays open");
            return None;
        }
    };
    let Some(endpoint) = discovery["end_session_endpoint"].as_str() else {
        tracing::warn!(
            provider = %row.name,
            "RP-initiated logout is enabled but the provider's discovery document has no \
             end_session_endpoint; the IdP session stays open"
        );
        return None;
    };
    let cors_origins = std::env::var("CORS_ORIGINS").ok();
    let allowed =
        post_logout_redirect_origins(base_url, &row.attribute_mapping, cors_origins.as_deref());
    build_end_session_url(
        endpoint,
        &row.issuer_url,
        &row.client_id,
        Some(hint),
        allowed_post_logout_redirect(&row.attribute_mapping, &allowed),
    )
}

// ---------------------------------------------------------------------------
// LDAP login
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct LdapLoginRequest {
    username: String,
    password: String,
}

/// Authenticate via LDAP
#[utoipa::path(
    post,
    path = "/ldap/{id}/login",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    params(
        ("id" = Uuid, Path, description = "LDAP provider configuration ID")
    ),
    request_body = LdapLoginRequest,
    responses(
        (status = 200, description = "Authentication successful with tokens"),
        (status = 401, description = "Invalid credentials", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "LDAP provider not found", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn ldap_login(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<LdapLoginRequest>,
) -> Result<Response> {
    let client_is_https = request_scheme_is_https(&headers);
    // Get decrypted LDAP config
    let (row, bind_password) = AuthConfigService::get_ldap_decrypted(&state.db, id).await?;
    require_enabled_provider(row.is_enabled, "LDAP")?;

    // Create LDAP service from DB config
    let ldap_svc =
        AuthConfigService::ldap_service_from_row(state.db.clone(), &row, bind_password.as_deref());

    // Authenticate against LDAP. A bind/credential failure is the LDAP
    // equivalent of a bad password on the local login path, so it emits
    // LoginFailed for audit parity (#1617 Phase 1).
    let ldap_user = match ldap_svc.authenticate(&req.username, &req.password).await {
        Ok(u) => u,
        Err(e) => {
            record_sso_auth_failure(&e, AuthFailureReason::BadPassword);
            audit_federated_login(
                &state,
                AuditAction::LoginFailed,
                None,
                "ldap",
                serde_json::json!({ "username": req.username }),
            )
            .await;
            return Err(e);
        }
    };

    // Keep copies for the group sync below; the `ldap_user` fields move
    // into FederatedCredentials.
    let ldap_dn = ldap_user.dn.clone();
    let ldap_username = ldap_user.username.clone();
    let ldap_member_of = ldap_user.groups.clone();

    // Sync user to local DB and generate JWT
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
    let (user, tokens) = auth_service
        .authenticate_federated(
            AuthProvider::Ldap,
            FederatedCredentials {
                external_id: ldap_user.dn,
                username: ldap_user.username,
                email: ldap_user.email,
                display_name: ldap_user.display_name,
                groups: ldap_user.groups,
                required_admin_group: row.admin_group_dn.clone(),
                // LDAP has no per-provider auto-create toggle; preserve the
                // existing always-provision behaviour (#2057 is OIDC-scoped).
                auto_create_users: true,
                provider_id: Some(id),
            },
        )
        .await?;

    // #3830: remember which provider this user authenticated through, so the
    // periodic directory reconcile re-reads them with this provider's base,
    // filter and service account rather than guessing from the DN.
    // Non-fatal: login still succeeds if the write fails.
    if let Err(e) =
        crate::services::ldap_sync_service::record_ldap_provider(&state.db, user.id, id).await
    {
        tracing::warn!(
            user_id = %user.id,
            provider_id = %id,
            error = %e,
            "Failed to record the LDAP provider for this user; login still succeeds"
        );
    }

    // Issue #2468: when group sync is configured (group_base_dn and/or
    // group_filter set), reflect the user's LDAP/AD groups as Artifact
    // Keeper group memberships through the shared external-group
    // reconciler (same mechanism as OIDC #1094 / SAML #2333): groups are
    // auto-created tagged external_source = 'ldap', memberships upserted,
    // and stale 'ldap'-managed memberships pruned per provider. Non-fatal:
    // login still succeeds if the directory or DB hiccups.
    if ldap_svc.group_sync_configured() {
        let group_names = ldap_svc
            .resolve_group_names(&ldap_dn, &ldap_username, &ldap_member_of)
            .await;
        if let Err(e) =
            sync_federated_groups_to_local_groups(&state.db, user.id, id, "ldap", &group_names)
                .await
        {
            tracing::warn!(
                user_id = %user.id,
                provider_id = %id,
                error = %e,
                "Failed to sync LDAP groups to local groups; user login still succeeds"
            );
        }
    }

    // #5484: the directory password is one factor. An LDAP user who enrolled
    // TOTP gets the same challenge `POST /auth/login` answers with — a
    // single-use `totp_token` to redeem at `POST /auth/totp/verify` — and no
    // session until then. (The TOTP policy's enrolment requirement applies to
    // local accounts only, so it never fires here.)
    if auth_service.password_only_refusal(&user).await?
        == Some(crate::services::auth_service::PasswordOnlyRefusal::SecondFactorRequired)
    {
        let totp_token = auth_service.generate_totp_pending_token(&user)?;
        let body = serde_json::json!({
            "access_token": "",
            "refresh_token": "",
            "token_type": "Bearer",
            "expires_in": tokens.expires_in,
            "must_change_password": user.must_change_password,
            "totp_required": true,
            "totp_token": totp_token,
        });
        return Ok(Json(body).into_response());
    }

    audit_federated_login(
        &state,
        AuditAction::Login,
        Some(user.id),
        "ldap",
        serde_json::json!({ "username": user.username }),
    )
    .await;

    // `expires_in` is the access token's real lifetime
    // (JWT_ACCESS_TOKEN_EXPIRY_MINUTES), as `POST /auth/login` reports it
    // (#4648); it was missing here and the cookie assumed one hour.
    let body = serde_json::json!({
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
        "token_type": "Bearer",
        "expires_in": tokens.expires_in,
    });

    let mut response = Json(body).into_response();
    set_signed_in_cookies(
        response.headers_mut(),
        &tokens.access_token,
        &tokens.refresh_token,
        tokens.expires_in,
        client_is_https,
    );
    Ok(response)
}

// ---------------------------------------------------------------------------
// SAML login + ACS
// ---------------------------------------------------------------------------

/// Build the AssertionConsumerService URL the SP embeds in the
/// AuthnRequest and verifies on the ACS callback.
///
/// When `use_absolute` is false (the default, matching the codebase's
/// pre-138 behaviour), the historical relative path is returned so existing
/// SAML providers see no wire-format change on upgrade.
///
/// When `use_absolute` is true, the URL is rebased onto `trusted_base` —
/// which MUST come from a trusted config source (`AK_EXTERNAL_URL`), NEVER
/// from attacker-influenceable request headers (`Host`, `X-Forwarded-Host`,
/// etc.). This value is embedded in the outbound AuthnRequest's
/// `AssertionConsumerServiceURL` and validated back on the callback; a
/// spoofable source would let an attacker advertise a hostile ACS to the
/// IdP and receive the signed assertion (see PR #2040 review). When the
/// flag is on but no trusted base is configured, this function fails
/// closed to the relative form and emits a warning so an operator can spot
/// the misconfiguration in logs — a hard error here would block SAML
/// login on the same providers this flag exists to help, and the relative
/// form is the safe fallback (identical to the pre-138 baseline).
///
/// Any trailing slash on `trusted_base` is dropped before concatenation so
/// the result has exactly one `/` between origin and path.
///
/// `segment` is the *resolved* path segment for the provider (#2583): the
/// canonical UUID text for a UUID-addressed request, the stored `slug` for a
/// slug-addressed one, as produced by [`resolve_saml_config`]. Deriving the
/// URL from the segment rather than from the row's id is what keeps the
/// AuthnRequest's `AssertionConsumerServiceURL` and the callback's
/// `Destination`/`Recipient` binding byte-identical strings whichever form the
/// IdP is configured with — including a mixed setup, because each side is
/// computed from the segment its own request arrived on.
fn build_saml_acs_url(use_absolute: bool, trusted_base: Option<&str>, segment: &str) -> String {
    if use_absolute {
        match trusted_base {
            Some(base) => format!(
                "{}/api/v1/auth/sso/saml/{}/acs",
                base.trim_end_matches('/'),
                segment
            ),
            None => {
                tracing::warn!(
                    saml_provider_id = %segment,
                    "use_absolute_acs_url is enabled on this SAML provider but AK_EXTERNAL_URL is unset. \
                     Falling back to the relative ACS URL form (identical to use_absolute_acs_url=false). \
                     Set AK_EXTERNAL_URL to a trusted absolute base to enable the absolute form."
                );
                format!("/api/v1/auth/sso/saml/{}/acs", segment)
            }
        }
    } else {
        format!("/api/v1/auth/sso/saml/{}/acs", segment)
    }
}

/// Resolve the `{id}` path segment of a public SAML route to its
/// configuration, returning the row and the canonical spelling of the segment.
///
/// #2583: the segment is either the configuration's UUID — the historical and
/// still-primary address, unchanged by this feature — or the operator-chosen
/// `slug` from migration 218. The UUID is tried FIRST so every URL that works
/// today keeps resolving exactly as it did, its case-insensitivity included; a
/// slug that would parse as a UUID is refused at write time
/// (`validate_saml_slug`) so the two namespaces cannot collide.
///
/// The returned segment is canonical, never the raw request text: the UUID's
/// own `Display` form (as before this change) or the slug as stored. Both
/// build_saml_acs_url calls in a request use that one value, so the ACS URL a
/// request computes cannot vary with how the caller spelled the path.
///
/// Both SAML entry points (login and ACS) resolve through here, so a disabled
/// provider is refused for either spelling (#5482).
async fn resolve_saml_config(db: &sqlx::PgPool, segment: &str) -> Result<(SamlConfigRow, String)> {
    if let Ok(id) = Uuid::parse_str(segment) {
        let row = AuthConfigService::get_saml_decrypted(db, id).await?;
        require_enabled_provider(row.is_enabled, "SAML")?;
        let canonical = row.id.to_string();
        return Ok((row, canonical));
    }
    let row = AuthConfigService::get_saml_decrypted_by_slug(db, segment).await?;
    require_enabled_provider(row.is_enabled, "SAML")?;
    // `get_saml_decrypted_by_slug` matched on this column, so it is Some; the
    // fallback keeps the resolution total rather than panicking.
    let canonical = row.slug.clone().unwrap_or_else(|| row.id.to_string());
    Ok((row, canonical))
}

/// Initiate SAML login redirect
#[utoipa::path(
    get,
    path = "/saml/{id}/login",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    params(
        ("id" = String, Path, description = "SAML provider configuration ID (UUID) or slug"),
        SamlLoginQuery,
    ),
    responses(
        (status = 307, description = "Redirect to SAML IdP SSO endpoint"),
        (status = 400, description = "Unsupported client value", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "SAML provider not found", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn saml_login(
    State(state): State<SharedState>,
    Path(segment): Path<String>,
    Query(query): Query<SamlLoginQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let client = sso_binding::LoginClient::from_query(query.client.as_deref())?;
    // Get SAML config from DB, by UUID or by slug (#2583).
    let (row, segment) = resolve_saml_config(&state.db, &segment).await?;
    let id = row.id;

    // Build ACS URL — per-provider opt-in to absolute form (migration 139).
    // The trusted base MUST come from AK_EXTERNAL_URL, not from request
    // headers; otherwise a spoofed X-Forwarded-Host would let an attacker
    // steer the IdP into POSTing the signed assertion elsewhere.
    let acs_url = build_saml_acs_url(row.use_absolute_acs_url, trusted_external_url(), &segment);

    // Expected absolute ACS URL for the callback-side Destination/Recipient
    // binding, only when AK_EXTERNAL_URL is set (the trusted absolute form).
    // With `None` the bearer Recipient is still required, and its path must
    // be this provider's ACS path. This is independent of the wire-format
    // opt-in above: a strict IdP echoes the absolute ACS it delivered to
    // whether or not we advertised it relatively.
    let expected_acs =
        trusted_external_url().map(|base| build_saml_acs_url(true, Some(base), &segment));

    // Create SAML service from DB config
    let saml_svc = saml_service_from_row(state.db.clone(), &row, &acs_url, expected_acs.as_deref());

    // Generate AuthnRequest
    let authn_request = match client {
        sso_binding::LoginClient::Browser => saml_svc.create_authn_request()?,
        sso_binding::LoginClient::Cli => {
            saml_svc.create_authn_request_with_id_prefix(sso_binding::CLI_SAML_REQUEST_PREFIX)?
        }
    };

    // Persist the AuthnRequest ID as a single-use SSO session so the ACS
    // callback can require + consume a matching `InResponseTo` (replay +
    // unsolicited-response protection). The state column is the request_id.
    let _session = AuthConfigService::create_sso_session_with_state(
        &state.db,
        "saml",
        id,
        &authn_request.request_id,
    )
    .await?;

    // Bind the login to this browser (#5486). The ACS POST arrives
    // cross-site, so the cookie is checked at the same-site completion step
    // (`/complete`) the ACS redirects to.
    let mut response = Redirect::temporary(&authn_request.redirect_url).into_response();
    sso_binding::set_binding_cookie(
        response.headers_mut(),
        &state.config.jwt_secret,
        &authn_request.request_id,
        binding_cookie_secure(request_scheme_is_https(&headers)),
    );
    Ok(response)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SamlAcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(rename = "RelayState")]
    #[allow(dead_code)]
    relay_state: Option<String>,
}

/// Handle SAML Assertion Consumer Service (ACS) callback
#[utoipa::path(
    post,
    path = "/saml/{id}/acs",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    params(
        ("id" = String, Path, description = "SAML provider configuration ID (UUID) or slug")
    ),
    responses(
        (status = 303, description = "Redirect to /api/v1/auth/sso/complete with an exchange code bound to the browser that started the login"),
        (status = 200, description = "A login started with client=cli: a text/plain page showing the exchange code; no session is set in the browser", content_type = "text/plain"),
        (status = 400, description = "Invalid SAML response", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn saml_acs(
    State(state): State<SharedState>,
    Path(segment): Path<String>,
    axum::extract::Form(form): axum::extract::Form<SamlAcsForm>,
) -> Result<Response> {
    // Get SAML config from DB, by UUID or by slug (#2583). The assertion is
    // bound below to the ACS URL derived from this same resolved segment, so
    // an assertion issued for one spelling is not accepted at the other.
    let (row, segment) = resolve_saml_config(&state.db, &segment).await?;
    let id = row.id;

    // Build ACS URL — must agree with the value bound into the AuthnRequest
    // in `saml_login`. Sourced from the same trusted-only helper so the
    // callback-side validation cannot be steered by a spoofed request
    // header either.
    let acs_url = build_saml_acs_url(row.use_absolute_acs_url, trusted_external_url(), &segment);

    // Expected ACS for the Destination/Recipient binding — same trusted-only
    // derivation as `saml_login` so the two sides agree.
    let expected_acs =
        trusted_external_url().map(|base| build_saml_acs_url(true, Some(base), &segment));

    // Create SAML service
    let saml_svc = saml_service_from_row(state.db.clone(), &row, &acs_url, expected_acs.as_deref());

    // Process SAML response. A rejected assertion (bad signature, replay,
    // expired, etc. — the Phase 2 checks from #2040) is a failed login; emit
    // LoginFailed for audit parity without altering that validation logic
    // (#1617 Phase 1).
    let (saml_user, request_id) = match saml_svc.authenticate_request(&form.saml_response).await {
        Ok(u) => u,
        Err(e) => {
            record_sso_auth_failure(&e, AuthFailureReason::InvalidToken);
            audit_federated_login(
                &state,
                AuditAction::LoginFailed,
                None,
                "saml",
                serde_json::json!({}),
            )
            .await;
            return Err(e);
        }
    };

    // Keep a copy of the assertion group values for the membership sync
    // below; `saml_user.groups` itself moves into FederatedCredentials.
    let saml_groups = saml_user.groups.clone();

    // Sync user and generate tokens
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
    let (user, tokens) = auth_service
        .authenticate_federated(
            AuthProvider::Saml,
            FederatedCredentials {
                external_id: saml_user.name_id,
                username: saml_user.username,
                email: saml_user.email,
                display_name: saml_user.display_name,
                groups: saml_user.groups,
                required_admin_group: row.admin_group.clone(),
                // SAML has no per-provider auto-create toggle; preserve the
                // existing always-provision behaviour (#2057 is OIDC-scoped).
                auto_create_users: true,
                provider_id: Some(id),
            },
        )
        .await?;

    // Issue #2333 (parity with OIDC #1094): when map_groups_to_groups is
    // enabled, reflect the SAML assertion group values as Artifact Keeper
    // group memberships. Auto-create groups (tagged with
    // external_source = 'saml') on first sight and reconcile membership so
    // removed groups drop their members. Non-fatal: login still succeeds if
    // the sync fails.
    if row.map_groups_to_groups {
        if let Err(e) =
            sync_federated_groups_to_local_groups(&state.db, user.id, id, "saml", &saml_groups)
                .await
        {
            tracing::warn!(
                error = %e,
                user_id = %user.id,
                provider_id = %id,
                "Failed to sync SAML groups to local groups; user login still succeeds"
            );
        }
    }

    // TOTP step if enrolled (#5484), audit, and an exchange code bound to the
    // browser that started this login (#5486). The ACS POST is cross-site, so
    // it carries no `SameSite=Lax` cookie and its response sets no session:
    // the browser is sent (303, as a GET) to the same-site completion step,
    // which checks the binding cookie and only then sets the session cookies.
    //
    // A command-line login (`?client=cli`) has its cookie in the client, not
    // in this browser: the code is only shown, for the client to redeem.
    let binding = sso_binding::binding_value(&state.config.jwt_secret, &request_id);
    let handoff = match sso_binding::LoginClient::of_state(&request_id) {
        sso_binding::LoginClient::Browser => FederatedHandoff::SamlComplete,
        sso_binding::LoginClient::Cli => FederatedHandoff::Cli,
    };
    complete_federated_login(
        &state,
        &auth_service,
        &user,
        &tokens,
        "saml",
        &binding,
        handoff,
    )
    .await
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct SsoCompleteQuery {
    code: String,
}

/// Complete a SAML sign-in in the browser that started it (#5486)
///
/// The ACS answers the IdP's cross-site POST with a 303 here. This top-level
/// GET carries the `SameSite=Lax` binding cookie set by `saml_login`; the
/// exchange code must have been minted for it. The session cookies are set on
/// the redirect to the frontend `/callback` (#1405), which still POSTs the
/// code to `/exchange` (the code is not consumed here).
#[utoipa::path(
    get,
    path = "/complete",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    params(SsoCompleteQuery),
    responses(
        (status = 307, description = "Redirect to the frontend /callback with the exchange code and session cookies"),
        (status = 401, description = "The exchange code is unknown, expired, or was not issued to this browser", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn sso_complete(
    State(state): State<SharedState>,
    Query(query): Query<SsoCompleteQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let client_is_https = request_scheme_is_https(&headers);
    sso_binding::require_exchange_binding(&headers, &state.config.jwt_secret, &query.code)
        .inspect_err(|e| record_sso_auth_failure(e, AuthFailureReason::InvalidToken))?;
    let (access_token, refresh_token) =
        AuthConfigService::peek_exchange_code(&state.db, &query.code)
            .await
            .inspect_err(|e| record_sso_auth_failure(e, AuthFailureReason::InvalidToken))?;
    // A TOTP pending code (#5484) holds no session: hand it to `/callback`
    // as is, without cookies. (The ACS sends those there directly; this only
    // keeps a hand-made `/complete` link from setting a pending token as the
    // session.)
    if refresh_token.is_empty() {
        return Ok(Redirect::temporary(&build_frontend_callback_url(&query.code)).into_response());
    }
    let expires_in = access_token_expires_in(
        &access_token,
        chrono::Utc::now().timestamp(),
        (state.config.jwt_access_token_expiry_minutes.max(0) as u64) * 60,
    );
    build_sso_callback_redirect(
        &build_frontend_callback_url(&query.code),
        &access_token,
        &refresh_token,
        expires_in,
        client_is_https,
    )
}

// ---------------------------------------------------------------------------
// Exchange code endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct ExchangeCodeRequest {
    // #3713: `code` is bound into `DELETE FROM sso_exchange_codes WHERE code
    // = $1` on a route that needs no credential, so a `\0` in it was an
    // anonymous 500 from the driver where the same request without it is a
    // 401. Refused at the field, as `LoginRequest::username` is (#3673), so
    // the 400 comes out of the `Json` extractor before the query.
    #[serde(deserialize_with = "crate::api::extractors::deserialize_nul_free_string")]
    code: String,
}

#[derive(Debug, Serialize, ToSchema)]
struct ExchangeCodeResponse {
    access_token: String,
    refresh_token: String,
    token_type: String,
    /// Seconds until `access_token` expires (#4648). Login sessions are
    /// short-lived (`JWT_ACCESS_TOKEN_EXPIRY_MINUTES`, 30 by default);
    /// automation should mint an API token instead.
    expires_in: u64,
    /// Present (and `true`) when the account has TOTP enrolled (#5484): the
    /// code carried no session. `access_token` and `refresh_token` are empty
    /// and `totp_token` is redeemed at `POST /api/v1/auth/totp/verify`, as
    /// after `POST /api/v1/auth/login`.
    #[serde(skip_serializing_if = "Option::is_none")]
    totp_required: Option<bool>,
    /// Single-use TOTP pending token; see `totp_required`.
    #[serde(skip_serializing_if = "Option::is_none")]
    totp_token: Option<String>,
}

/// Seconds left before `access_token` expires, read from its `exp` claim
/// (#4648). The exchange code stores only the token strings, and the token
/// was minted at callback time, so the remaining lifetime is what a client
/// should schedule against. A token without a readable `exp` (never minted
/// by this backend) reports `fallback_secs`.
pub(crate) fn access_token_expires_in(access_token: &str, now: i64, fallback_secs: u64) -> u64 {
    // Unverified read of a token this backend minted moments ago, used only
    // to report its remaining lifetime; it authorises nothing.
    jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>(access_token)
        .ok()
        .and_then(|data| data.claims["exp"].as_i64())
        .map(|exp| exp.saturating_sub(now).max(0) as u64)
        .unwrap_or(fallback_secs)
}

/// Exchange a short-lived code for access and refresh tokens
#[utoipa::path(
    post,
    path = "/exchange",
    context_path = "/api/v1/auth/sso",
    tag = "sso",
    request_body = ExchangeCodeRequest,
    responses(
        (status = 200, description = "Token exchange successful", body = ExchangeCodeResponse),
        (status = 400, description = "Invalid or expired exchange code", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "The exchange code was not issued to the browser or command-line client presenting it: its ak_sso_bind_* cookie is missing (#5486)", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn exchange_code(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ExchangeCodeRequest>,
) -> Result<Response> {
    let client_is_https = request_scheme_is_https(&headers);
    // #5486: only the browser the code was issued to may redeem it. Checked
    // before the code is consumed, so another browser cannot burn it.
    let binding =
        sso_binding::require_exchange_binding(&headers, &state.config.jwt_secret, &req.code)
            .inspect_err(|e| record_sso_auth_failure(e, AuthFailureReason::InvalidToken))?;
    let (access_token, refresh_token) = AuthConfigService::exchange_code(&state.db, &req.code)
        .await
        .inspect_err(|e| record_sso_auth_failure(e, AuthFailureReason::InvalidToken))?;

    // #5484: a code minted by `sso_totp_challenge_redirect` holds a TOTP
    // pending token and no refresh token. Hand the challenge on; no cookies.
    if refresh_token.is_empty() {
        let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
        if auth_service
            .validate_totp_pending_token(&access_token)
            .is_ok()
        {
            return Ok(Json(ExchangeCodeResponse {
                access_token: String::new(),
                refresh_token: String::new(),
                token_type: "Bearer".to_string(),
                expires_in: 0,
                totp_required: Some(true),
                totp_token: Some(access_token),
            })
            .into_response());
        }
    }

    let expires_in = access_token_expires_in(
        &access_token,
        chrono::Utc::now().timestamp(),
        (state.config.jwt_access_token_expiry_minutes.max(0) as u64) * 60,
    );
    let body = ExchangeCodeResponse {
        access_token: access_token.clone(),
        refresh_token: refresh_token.clone(),
        token_type: "Bearer".to_string(),
        expires_in,
        totp_required: None,
        totp_token: None,
    };

    let mut response = Json(body).into_response();
    // The callback or `/complete` redirect already set this sign-in's cookies
    // (and its OIDC logout hint, #6505); these re-set the auth cookies only,
    // so the hint the OIDC callback just stored is kept.
    set_auth_cookies(
        response.headers_mut(),
        &access_token,
        &refresh_token,
        expires_in,
        client_is_https,
    );
    // The login is complete: drop its binding cookie.
    sso_binding::clear_binding_cookie(
        response.headers_mut(),
        &binding,
        binding_cookie_secure(client_is_https),
    );
    Ok(response)
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_providers,
        oidc_login,
        oidc_callback,
        ldap_login,
        saml_login,
        saml_acs,
        sso_complete,
        exchange_code,
    ),
    components(schemas(
        LdapLoginRequest,
        SamlAcsForm,
        ExchangeCodeRequest,
        ExchangeCodeResponse,
        crate::services::auth_config_service::SsoProviderInfo,
    ))
)]
pub struct SsoApiDoc;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// How [`complete_federated_login`] hands the exchange code to the browser
/// (#5486).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FederatedHandoff {
    /// OIDC callback: a top-level GET from the IdP that carries the binding
    /// cookie, already checked. The session cookies go on the redirect to
    /// `/callback` (#1405).
    Callback { client_is_https: bool },
    /// SAML ACS: a cross-site POST that carries no `SameSite=Lax` cookie. No
    /// session is set; a 303 sends the browser to the same-site
    /// `/api/v1/auth/sso/complete`, which checks the binding first.
    SamlComplete,
    /// A login a command-line client started (`?client=cli`): the binding
    /// cookie is in the client, so this browser gets no session, only a page
    /// showing the exchange code to enter in the client, which redeems it
    /// with its cookie.
    Cli,
}

/// The page a command-line login (#5486) ends on in the browser: the exchange
/// code to enter in the client. Plain text (nothing to inject into), never
/// cached, and not leaked in a `Referer`.
fn cli_code_page(exchange_code: &str) -> Response {
    let body = format!(
        "Sign-in complete. Return to the command line and enter this code:\n\n\
         {exchange_code}\n\n\
         It works only for the command-line session that started this sign-in, \
         once, and expires in 60 seconds.\n"
    );
    (
        axum::http::StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (axum::http::header::REFERRER_POLICY, "no-referrer"),
            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

/// Finish an OIDC callback or SAML ACS for a user the IdP authenticated.
///
/// An account that enrolled TOTP in Artifact Keeper stops at the TOTP step
/// (#5484): `POST /auth/login` and LDAP login answer it with a TOTP
/// challenge, and the IdP completions used to mint the session straight
/// away. For such an account the exchange code carries a single-use TOTP
/// pending token instead of a session, the redirect sets no auth cookies, and
/// `POST /exchange` returns `totp_required: true` with the `totp_token` to
/// redeem at `POST /api/v1/auth/totp/verify` (which writes the `LOGIN` audit
/// row). Otherwise the login is audited and the browser is sent to the
/// frontend `/callback` with a short-lived exchange code, never raw tokens in
/// the URL. Every code is bound to `binding`, the browser that started the
/// login (#5486), and a SAML ACS goes through `/complete` first (see
/// [`FederatedHandoff`]).
///
/// The session cookies are set on the redirect itself (closes #1405). Without
/// this, the browser arrives at `/callback?code=...` with no auth cookie set.
/// The web AuthProvider mounts and fires `GET /auth/me` before the page-level
/// `POST /exchange` completes, gets a 401 (no cookie), and redirects to
/// `/login`. With multiple backend replicas the cookie-set response from
/// `/exchange` and the cookieless `/auth/me` can interleave (the customer
/// mitigation was ALB sticky sessions, confirming the race is per-replica
/// state). Setting cookies on the 307 ensures the cookie is installed in the
/// browser the instant it lands on `/callback`, so any eager `/auth/me` from
/// the frontend succeeds. The `/exchange` POST still runs and re-sets cookies
/// (idempotent) so the existing flow continues to work for frontends that
/// read the response body.
async fn complete_federated_login(
    state: &SharedState,
    auth_service: &AuthService,
    user: &crate::models::user::User,
    tokens: &crate::services::auth_service::TokenPair,
    provider: &str,
    binding: &str,
    handoff: FederatedHandoff,
) -> Result<Response> {
    let secret = &state.config.jwt_secret;
    if auth_service.password_only_refusal(user).await?
        == Some(crate::services::auth_service::PasswordOnlyRefusal::SecondFactorRequired)
    {
        let totp_token = auth_service.generate_totp_pending_token(user)?;
        // Bound like any other code (#5486): only the starting browser can
        // collect the TOTP challenge at `/exchange`.
        let code = sso_binding::mint_exchange_code(secret, binding);
        AuthConfigService::store_exchange_code(&state.db, &code, &totp_token, "").await?;
        let url = build_frontend_callback_url(&code);
        return Ok(match handoff {
            FederatedHandoff::Callback { .. } => Redirect::temporary(&url).into_response(),
            // 303: the browser re-requests with GET, never re-POSTing the
            // assertion to the web UI.
            FederatedHandoff::SamlComplete => Redirect::to(&url).into_response(),
            FederatedHandoff::Cli => cli_code_page(&code),
        });
    }

    audit_federated_login(
        state,
        AuditAction::Login,
        Some(user.id),
        provider,
        serde_json::json!({ "username": user.username }),
    )
    .await;

    let exchange_code = sso_binding::mint_exchange_code(secret, binding);
    AuthConfigService::store_exchange_code(
        &state.db,
        &exchange_code,
        &tokens.access_token,
        &tokens.refresh_token,
    )
    .await?;
    match handoff {
        FederatedHandoff::Callback { client_is_https } => build_sso_callback_redirect(
            &build_frontend_callback_url(&exchange_code),
            &tokens.access_token,
            &tokens.refresh_token,
            tokens.expires_in,
            client_is_https,
        ),
        FederatedHandoff::SamlComplete => {
            Ok(Redirect::to(&build_sso_complete_url(&exchange_code)).into_response())
        }
        FederatedHandoff::Cli => Ok(cli_code_page(&exchange_code)),
    }
}

/// Build the frontend callback URL for the SSO exchange code flow.
///
/// The Next.js frontend serves the callback page at `/callback` (the `(auth)`
/// route group does not add a URL prefix). The exchange code is URL-encoded
/// and passed as a query parameter so the frontend can exchange it for tokens.
pub(crate) fn build_frontend_callback_url(exchange_code: &str) -> String {
    format!("/callback?code={}", urlencoding::encode(exchange_code))
}

/// The same-site completion step a SAML ACS redirects to (#5486).
pub(crate) fn build_sso_complete_url(exchange_code: &str) -> String {
    format!(
        "/api/v1/auth/sso/complete?code={}",
        urlencoding::encode(exchange_code)
    )
}

/// Build a 307 redirect to the frontend `/callback` page that also carries
/// the auth cookies (`Set-Cookie` headers).
///
/// This closes #1405. The web `AuthProvider` mounts on every route — including
/// `/callback?code=...` — and eagerly fires `GET /api/v1/auth/me` to populate
/// `user`. Before this change, that request raced the page-level `POST
/// /api/v1/auth/sso/exchange` that installs the cookies: on multi-replica
/// backends the eager `/auth/me` reached a replica without a cookie and 401-ed,
/// which the frontend interpreted as "not authenticated" and bounced back to
/// `/login` even though the exchange itself was about to (or had just) succeed.
///
/// Setting the cookies on the redirect itself means the browser stores them
/// before it even loads the callback page, so the eager `/auth/me` always
/// carries the JWT cookie and resolves to the authenticated user.
///
/// The exchange-code abstraction is preserved: the code is still single-use
/// and the frontend still POSTs it to `/exchange` to retrieve raw tokens for
/// JS-side storage. `/exchange` re-sets the same cookies (idempotent), so a
/// frontend that ignores the redirect cookies continues to work.
pub(crate) fn build_sso_callback_redirect(
    frontend_url: &str,
    access_token: &str,
    refresh_token: &str,
    expires_in: u64,
    client_is_https: bool,
) -> Result<Response> {
    let mut response = Redirect::temporary(frontend_url).into_response();
    set_signed_in_cookies(
        response.headers_mut(),
        access_token,
        refresh_token,
        expires_in,
        client_is_https,
    );
    Ok(response)
}

/// The externally visible base URL the OIDC `redirect_uri` is built from
/// (#4143).
///
/// `AK_EXTERNAL_URL` wins when set. Otherwise `X-Forwarded-Proto` /
/// `X-Forwarded-Host` are honoured only when [`forwarded_headers_trusted`]
/// accepts the TCP peer against `RATE_LIMIT_TRUSTED_PROXY_CIDRS`; from any
/// other peer they are ignored, so a client cannot steer the `redirect_uri`
/// the backend sends to the IdP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcBaseUrl(pub String);

impl OidcBaseUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pure core of [`OidcBaseUrl`]: see its docs.
pub(crate) fn oidc_base_url(
    headers: &HeaderMap,
    uri: Option<&axum::http::Uri>,
    peer: Option<std::net::IpAddr>,
    trusted_proxies: &[crate::api::middleware::rate_limit::CidrRange],
) -> String {
    if forwarded_headers_trusted(peer, trusted_proxies) {
        request_base_url_from_request(headers, uri)
    } else {
        request_base_url_ignoring_forwarded(headers, uri)
    }
}

#[async_trait]
impl FromRequestParts<SharedState> for OidcBaseUrl {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> std::result::Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0.ip());
        Ok(Self(oidc_base_url(
            &parts.headers,
            Some(&parts.uri),
            peer,
            &state.config.rate_limit_trusted_proxy_cidrs,
        )))
    }
}

/// The operator hint for a plain-`http://` OIDC `redirect_uri` (#4143), or
/// `None` when the URI is `https://` or was pinned explicitly. An IdP that
/// registered the `https://` callback (Microsoft Entra rejects the mismatch
/// with AADSTS50011) fails the login, and the usual cause is a TLS-terminating
/// proxy that does not send `X-Forwarded-Proto: https` with no
/// `AK_EXTERNAL_URL` set.
pub(crate) fn insecure_redirect_uri_hint(
    redirect_uri: &str,
    attribute_mapping: &serde_json::Value,
    external_url_configured: bool,
) -> Option<String> {
    let pinned = attribute_mapping.get("redirect_uri").is_some();
    if pinned || external_url_configured || !redirect_uri.starts_with("http://") {
        return None;
    }
    Some(format!(
        "OIDC redirect_uri {redirect_uri} was derived from the request and is plain http. \
         If users reach Artifact Keeper over HTTPS, set AK_EXTERNAL_URL to the public \
         https:// base URL, or have the reverse proxy send X-Forwarded-Proto: https \
         (and list it in RATE_LIMIT_TRUSTED_PROXY_CIDRS when that is set)."
    ))
}

/// Resolve the redirect URI from OIDC attribute_mapping, falling back to an
/// absolute URL built from the external request base URL.
///
/// OIDC providers (Keycloak, Entra ID, Okta, etc.) require the redirect_uri
/// to be an absolute URL. When no explicit value is configured in
/// `attribute_mapping`, this function constructs one from the base URL already
/// resolved from request metadata. The generic callback route resolves the
/// provider from the `state` query parameter, so the redirect URI no longer
/// needs the provider UUID embedded in the path.
pub(crate) fn resolve_oidc_redirect_uri(
    attribute_mapping: &serde_json::Value,
    _provider_id: &uuid::Uuid,
    base_url: &str,
) -> String {
    attribute_mapping
        .get("redirect_uri")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| format!("{}/api/v1/auth/sso/oidc/callback", base_url))
}

/// Resolve a claim name from OIDC attribute_mapping, returning the configured
/// value or the provided default.
pub(crate) fn resolve_oidc_claim_name<'a>(
    attribute_mapping: &'a serde_json::Value,
    key: &str,
    default: &'a str,
) -> &'a str {
    attribute_mapping
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
}

/// The display name for an OIDC login (#6505).
///
/// The claim named by `attribute_mapping.display_name_claim` (what the admin
/// UI writes and `OIDC_DISPLAY_NAME_CLAIM` seeds) wins. When it is unset, or
/// the token does not carry it as a non-blank string, the standard claims
/// follow: `name`, then `given_name` and `family_name` joined. `None` when
/// none of them yields a name.
pub(crate) fn oidc_display_name(
    claims: &serde_json::Value,
    attribute_mapping: &serde_json::Value,
) -> Option<String> {
    let claim = |key: &str| {
        claims[key]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let configured = attribute_mapping
        .get("display_name_claim")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if let Some(name) = configured.and_then(claim).or_else(|| claim("name")) {
        return Some(name.to_string());
    }
    let parts: Vec<&str> = ["given_name", "family_name"]
        .into_iter()
        .filter_map(claim)
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// The federated identity key of a verified id_token: its `sub`, which must be
/// a non-blank string (#5482). `sub` is what `users.external_id` is matched
/// on, so accepting `""` (or whitespace) would map every such token from the
/// provider to one shared account.
fn oidc_subject(claims: &serde_json::Value) -> Result<String> {
    match claims["sub"].as_str() {
        Some(sub) if !sub.trim().is_empty() => Ok(sub.to_string()),
        _ => Err(AppError::Authentication(
            "ID token has no usable sub claim".into(),
        )),
    }
}

/// Address to store in `users.email` for a user arriving through the
/// **DB-configured** OIDC provider callback (#3416).
///
/// The `email` claim is OPTIONAL in OIDC: it is released only when the `email`
/// scope is granted *and* the IdP chooses to disclose it. `users.email` is
/// `VARCHAR(255) UNIQUE NOT NULL`, so this callback used to read it as
/// `claims[email_claim].as_str().unwrap_or_default()` — collapsing "absent" to
/// a shared `""`. Only the FIRST claim-less user could then provision; the
/// SECOND died on `users_email_key`, so a login broke later, for a different
/// user, for a reason with no visible connection to the one who caused it, and
/// the row holding `""` stayed put so it never self-healed.
///
/// That is bug #3119 verbatim, living in a code path the #3161 fix never
/// touched: #3161 fixed `services/oidc_service.rs`, while this handler is a
/// second, independent OIDC implementation for providers configured in the
/// database. Route it through the same derivation both service paths already
/// use, keyed on the OIDC `sub` — which is also what this callback provisions
/// `external_id` against. `Option<&str>` is passed through deliberately so
/// "claim absent" stays distinguishable from "claim present and empty"
/// (`resolve_federated_email` treats blank as missing, rather than storing it).
fn oidc_provisioning_email(claims: &serde_json::Value, email_claim: &str, sub: &str) -> String {
    resolve_federated_email(claims[email_claim].as_str(), sub)
}

/// Delimiters used to split a scalar (string) OIDC groups claim into
/// individual group names. IdPs that flatten a multi-valued claim into one
/// string use comma / semicolon / whitespace; splitting on all of them covers
/// the common shapes without needing per-provider configuration. Group names
/// that legitimately contain a delimiter are only affected when the IdP emits
/// them as a scalar string — the array form (below) preserves them verbatim.
const OIDC_GROUP_CLAIM_DELIMS: &[char] = &[',', ';', ' ', '\t', '\n', '\r'];

/// Ordered OIDC groups-claim candidates.
///
/// An explicit non-empty `attribute_mapping.groups_claim` pins resolution to
/// that single claim (behaviour unchanged from today); otherwise fall through
/// the documented default order `groups` → `groups_direct` → `roles`.
///
/// The default order covers the common IdPs without per-provider config:
/// Keycloak/Okta/Azure publish under `groups`; GitLab (issue #2831) publishes
/// membership paths under `groups_direct`; some setups map roles under `roles`.
/// Only the first candidate that yields a non-empty list is used
/// ([`extract_oidc_groups`]), so a provider that emits several of these keys
/// resolves deterministically by this precedence.
pub(crate) fn oidc_groups_claim_candidates(attr: &serde_json::Value) -> Vec<&str> {
    match attr.get("groups_claim").and_then(|v| v.as_str()) {
        Some(name) if !name.trim().is_empty() => vec![name],
        _ => vec!["groups", "groups_direct", "roles"],
    }
}

/// Parse a single OIDC claim value into a list of group names.
///
/// Handles the two shapes IdPs emit the groups claim in (issue #2781):
/// - a JSON **array** of names — the standard form (Keycloak/Okta/Azure with a
///   groups mapper). Only string elements are kept, verbatim. GitLab full
///   group **paths** (e.g. `"platform/backend"`, issue #2831) pass through
///   unchanged — the `/` is not a delimiter, so paths are never split.
/// - a single JSON **string** — some IdPs/claim-mappers emit the groups claim
///   as one scalar value, either a lone group name (`"admins"`) or a delimited
///   list (`"admins,developers"` / `"admins developers"`). It is split on the
///   usual list delimiters (which do NOT include `/`, so a single GitLab path
///   string stays intact).
///
/// Blank entries are discarded and each name is trimmed. Non-string / absent
/// claims yield no groups.
fn groups_from_claim(v: &serde_json::Value) -> Vec<String> {
    match v {
        serde_json::Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        serde_json::Value::String(s) => s
            .split(OIDC_GROUP_CLAIM_DELIMS)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}

/// Extract user groups from JWT claims, trying each candidate claim name in
/// order and returning the first that yields a non-empty list.
///
/// The candidate list comes from [`oidc_groups_claim_candidates`]: an explicit
/// single-element slice when a provider configures `groups_claim`, or the
/// default fallback order otherwise. GitLab (issue #2831) delivers membership
/// paths under `groups_direct`, so the default order lets it resolve without
/// per-provider config while explicit configuration is honoured exactly.
///
/// The result is passed straight into the shared, namespace-scoped reconciler,
/// so this never over-grants: names only ever auto-create or attach within this
/// provider's `external_source='oidc'` namespace and can never bind to an
/// operator-managed group (#2759).
pub(crate) fn extract_oidc_groups(claims: &serde_json::Value, candidates: &[&str]) -> Vec<String> {
    for name in candidates {
        let groups = groups_from_claim(&claims[*name]);
        if !groups.is_empty() {
            return groups;
        }
    }
    Vec::new()
}

/// Union of the id_token-derived and userinfo-derived OIDC group sets.
///
/// Order: id_token (direct) groups first, then any userinfo (effective) groups
/// not already present. Dedup is exact-string (GitLab paths are preserved
/// verbatim — no normalization, case-folding, or trimming here). GitLab (issue
/// #2831) carries only DIRECT memberships in the id_token (`groups_direct`) and
/// the full EFFECTIVE set including inherited subgroups at `/oauth/userinfo`
/// (`groups`); the union is what surfaces inherited subgroups.
pub(crate) fn merge_group_sets(
    id_token_groups: Vec<String>,
    userinfo_groups: Vec<String>,
) -> Vec<String> {
    let mut out = id_token_groups;
    for g in userinfo_groups {
        if !out.iter().any(|e| e == &g) {
            out.push(g);
        }
    }
    out
}

/// Whether to fetch groups from the OIDC `/userinfo` endpoint for a provider.
///
/// On by default; an operator disables it per-provider with
/// `attribute_mapping.fetch_userinfo_groups = false` (stored in the free-form
/// `attribute_mapping` JSON, so this needs no schema column). Absent or
/// non-boolean ⇒ enabled.
pub(crate) fn userinfo_groups_enabled(attr: &serde_json::Value) -> bool {
    attr.get("fetch_userinfo_groups")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

/// Fetch and extract group memberships from the OIDC userinfo endpoint.
///
/// NON-FATAL by contract: every failure path (no access_token / non-200 /
/// network / timeout / non-JSON / no groups) returns an empty `Vec` after a
/// `warn!`/`debug!`. It never returns `Err` and never propagates `?`, so a
/// userinfo outage cannot break login — it degrades to the id_token-only group
/// set (issue #2831).
///
/// SECURITY: the caller MUST have already passed `userinfo_endpoint` through
/// [`validate_oidc_fetch_url`] (the same SSRF guard used for the token
/// endpoint). That gate is the sole entry to this function, so the
/// `Authorization: Bearer <access_token>` is only ever sent to an
/// SSRF-validated host. `http_client` is the shared [`sso_client`] whose
/// per-hop redirect policy re-runs the SSRF block-list on every hop and whose
/// SSRF DNS resolver blocks rebinding; the per-request 10s timeout bounds a
/// slow/hung userinfo so it cannot pin a login worker.
///
/// [`sso_client`]: crate::services::http_client::sso_client
async fn fetch_userinfo_groups(
    http_client: &reqwest::Client,
    userinfo_endpoint: &str,
    access_token: Option<&str>,
    candidates: &[&str],
) -> Vec<String> {
    let Some(token) = access_token else {
        tracing::warn!("no access_token for OIDC userinfo; using id_token groups only");
        return Vec::new();
    };
    let resp = match http_client
        .get(userinfo_endpoint)
        .bearer_auth(token)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "OIDC userinfo request failed; using id_token groups only");
            return Vec::new();
        }
    };
    if !resp.status().is_success() {
        tracing::warn!(status = %resp.status(), "OIDC userinfo non-200; using id_token groups only");
        return Vec::new();
    }
    let body: serde_json::Value = match read_json_capped(resp, MAX_OIDC_RESPONSE_BYTES).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "OIDC userinfo not JSON; using id_token groups only");
            return Vec::new();
        }
    };
    // Same candidate resolution as the id_token path; GitLab delivers the
    // effective set under `groups` (candidate[0]).
    extract_oidc_groups(&body, candidates)
}

/// Reconcile an OIDC user's group memberships against the `groups` table.
/// Thin wrapper over [`sync_federated_groups_to_local_groups`] with the
/// `oidc` source tag, preserved so the #1094 call site and tests stay
/// unchanged.
pub(crate) async fn sync_oidc_groups_to_local_groups(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    provider_id: Uuid,
    oidc_groups: &[String],
) -> Result<()> {
    sync_federated_groups_to_local_groups(pool, user_id, provider_id, "oidc", oidc_groups).await
}

/// Reconcile a federated user's group memberships against the `groups` table.
///
/// For each group name in `idp_groups`:
/// - Find the group by name **within this provider's namespace** — i.e. only
///   a group already tagged with `external_source = source` and
///   `external_provider_id = provider_id` is reused; if missing, auto-create
///   it with those tags.
/// - Ensure a `user_group_members` row exists.
///
/// A name collision with any group OUTSIDE that namespace — operator-managed
/// (`external_source IS NULL`) or owned by another source/provider — is
/// refused and logged instead of granting membership (issue #2759): matching
/// by name alone would let an IdP-supplied group name (e.g. an AD `cn` from a
/// low-privilege OU, #2468) attach a federated user to a same-named
/// privileged local group the operator created.
///
/// Then remove the user from any group that:
/// - is tagged with this same `external_source` + `external_provider_id`, AND
/// - is not present in `idp_groups`.
///
/// The prune is scoped to `(source, provider_id)`, so SAML-managed and
/// OIDC-managed memberships never strip each other, and operator-managed
/// groups (NULL `external_source`) are never modified by this sync.
/// (Issues #1094, #2333, #2759.)
/// Maximum length of `groups.name` (`VARCHAR(255)`, see
/// `018_groups_permissions.sql`). Postgres counts characters, not bytes, for
/// `varchar(n)`.
pub(crate) const MAX_GROUP_NAME_CHARS: usize = 255;

/// Why a provider-supplied group name cannot be synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupNameRejection {
    /// Blank / whitespace-only claim entry — silently skipped, as before.
    Empty,
    /// Longer than `groups.name` can hold. Pre-#2835 this aborted the whole
    /// transaction with `value too long for type character varying(255)`, so a
    /// single oversized claim entry dropped **all** of the user's groups.
    TooLong { chars: usize },
}

/// Validate one IdP-supplied group name against what `groups.name` can store.
///
/// Returns `None` when the name is syncable. The name itself is returned to the
/// caller untouched (not trimmed) so an existing group created from the raw
/// claim value still matches on the `ON CONFLICT (name)` upsert.
pub(crate) fn federated_group_name_rejection(name: &str) -> Option<GroupNameRejection> {
    if name.trim().is_empty() {
        return Some(GroupNameRejection::Empty);
    }
    let chars = name.chars().count();
    if chars > MAX_GROUP_NAME_CHARS {
        return Some(GroupNameRejection::TooLong { chars });
    }
    None
}

/// Savepoint name wrapping one group's DB work so a single failure rolls back
/// only that group rather than aborting the whole sync transaction (#2835).
const GROUP_SYNC_SAVEPOINT: &str = "federated_group_sync";

/// Find or create a federated group inside one provider namespace.
///
/// Returns the group id, or `None` when the name is already owned by a local
/// group or by a different federated source/provider. The ownership guard is
/// shared by normal login synchronization and admin pre-provisioning.
pub(crate) async fn ensure_federated_group(
    conn: &mut sqlx::PgConnection,
    provider_id: Uuid,
    source: &str,
    name: &str,
) -> Result<Option<Uuid>> {
    // Find-or-create the group atomically, scoped to THIS provider's
    // namespace. Concurrent first-logins for the same brand-new group
    // name from different users would race a separate SELECT + INSERT,
    // with the loser of the race hitting the UNIQUE constraint on
    // `groups.name` and aborting the transaction. ON CONFLICT (name)
    // DO UPDATE … RETURNING id collapses the race into a single atomic
    // upsert; the no-op `DO UPDATE` assignment is what makes RETURNING
    // populate for the conflicting row.
    //
    // The DO UPDATE … WHERE clause is the #2759 ownership guard: the
    // conflicting row is "updated" (and therefore returned) ONLY when it
    // is already tagged with this same source + provider id. A collision
    // with an operator-managed group (NULL external_source — the
    // NULL = $3 comparison is never true) or with a group owned by a
    // different source/provider returns no row.
    let group_id: Option<(Uuid,)> = sqlx::query_as(
        r#"
            INSERT INTO groups (name, description, external_source, external_provider_id)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
            WHERE groups.external_source = EXCLUDED.external_source
              AND groups.external_provider_id = EXCLUDED.external_provider_id
            RETURNING id
            "#,
    )
    .bind(name)
    .bind(match source {
        "saml" => format!("Auto-created from SAML group attribute: {name}"),
        "ldap" => format!("Auto-created from LDAP group: {name}"),
        _ => format!("Auto-created from OIDC group claim: {name}"),
    })
    .bind(source)
    .bind(provider_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(group_id.map(|(group_id,)| group_id))
}

/// Upsert one federated group and ensure the user's membership in it.
///
/// Returns the group id, or `None` when the name collides with a group outside
/// this provider's namespace (the #2759 ownership refusal).
async fn sync_one_federated_group(
    conn: &mut sqlx::PgConnection,
    user_id: Uuid,
    provider_id: Uuid,
    source: &str,
    name: &str,
) -> Result<Option<Uuid>> {
    let group_id = ensure_federated_group(&mut *conn, provider_id, source, name).await?;
    let Some(group_id) = group_id else {
        return Ok(None);
    };

    sqlx::query(
        r#"
            INSERT INTO user_group_members (user_id, group_id)
            VALUES ($1, $2)
            ON CONFLICT (user_id, group_id) DO NOTHING
            "#,
    )
    .bind(user_id)
    .bind(group_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(Some(group_id))
}

pub(crate) async fn sync_federated_groups_to_local_groups(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    provider_id: Uuid,
    source: &str,
    idp_groups: &[String],
) -> Result<()> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    // Upsert each external group: find-or-create, then ensure membership.
    //
    // Each group's DB work runs inside its own SAVEPOINT (#2835). Before this,
    // one bad group name aborted the whole transaction, so a user whose IdP
    // emitted a single oversized name lost ALL of their group memberships —
    // including the legitimate ones from the id_token. Names that cannot fit
    // `groups.name` are now rejected up front (no statement is issued, so the
    // transaction is never poisoned), and any residual per-group failure is
    // logged and rolled back to the savepoint so the remaining groups still
    // sync.
    let mut current_group_ids: Vec<Uuid> = Vec::with_capacity(idp_groups.len());
    for name in idp_groups {
        match federated_group_name_rejection(name) {
            None => {}
            Some(GroupNameRejection::Empty) => continue,
            Some(GroupNameRejection::TooLong { chars }) => {
                tracing::warn!(
                    source = %source,
                    provider_id = %provider_id,
                    user_id = %user_id,
                    name_chars = chars,
                    max_chars = MAX_GROUP_NAME_CHARS,
                    "Skipping federated group: name exceeds groups.name capacity; \
                     the user's remaining groups still sync (#2835)"
                );
                continue;
            }
        }

        sqlx::query(sqlx::AssertSqlSafe(&*format!(
            "SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
        )))
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        match sync_one_federated_group(&mut tx, user_id, provider_id, source, name).await {
            // (savepoint bookkeeping below keeps one bad group from poisoning
            // the transaction the rest of the sync runs in)
            Ok(Some(group_id)) => {
                sqlx::query(sqlx::AssertSqlSafe(&*format!(
                    "RELEASE SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
                )))
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                current_group_ids.push(group_id);
            }
            Ok(None) => {
                sqlx::query(sqlx::AssertSqlSafe(&*format!(
                    "RELEASE SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
                )))
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                tracing::warn!(
                    group = %name,
                    source = %source,
                    provider_id = %provider_id,
                    user_id = %user_id,
                    "Refusing to add federated user to name-colliding group not \
                     managed by this provider (operator-managed or foreign-source \
                     group of the same name exists); membership not granted (#2759)"
                );
            }
            Err(e) => {
                sqlx::query(sqlx::AssertSqlSafe(&*format!(
                    "ROLLBACK TO SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
                )))
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                tracing::warn!(
                    group = %name,
                    source = %source,
                    provider_id = %provider_id,
                    user_id = %user_id,
                    error = %e,
                    "Federated group sync failed for one group; continuing with \
                     the rest (#2835)"
                );
            }
        }
    }

    // Remove the user from any group managed by this same source (and same
    // provider) that they are no longer a member of according to the latest
    // values. We deliberately limit the scope to groups marked
    // external_source = source AND external_provider_id = provider_id so we
    // never strip membership in operator-managed groups, groups owned by
    // other IdPs, or groups managed by the other protocol (SAML vs OIDC).
    sqlx::query(
        r#"
        DELETE FROM user_group_members
        WHERE user_id = $1
          AND group_id IN (
              SELECT id FROM groups
              WHERE external_source = $4
                AND external_provider_id = $2
                AND NOT (id = ANY($3))
          )
        "#,
    )
    .bind(user_id)
    .bind(provider_id)
    .bind(&current_group_ids)
    .bind(source)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(())
}

/// Build a `DecodingKey` from a JWK JSON value based on its key type.
fn decoding_key_from_jwk(jwk: &serde_json::Value) -> Result<jsonwebtoken::DecodingKey> {
    use jsonwebtoken::DecodingKey;
    let kty = jwk["kty"].as_str().unwrap_or("");
    if kty == "RSA" {
        let n = jwk["n"]
            .as_str()
            .ok_or_else(|| AppError::Internal("JWK missing RSA modulus".into()))?;
        let e = jwk["e"]
            .as_str()
            .ok_or_else(|| AppError::Internal("JWK missing RSA exponent".into()))?;
        DecodingKey::from_rsa_components(n, e)
            .map_err(|err| AppError::Internal(format!("Failed to build RSA decoding key: {err}")))
    } else if kty == "EC" {
        let x = jwk["x"]
            .as_str()
            .ok_or_else(|| AppError::Internal("JWK missing EC x coordinate".into()))?;
        let y = jwk["y"]
            .as_str()
            .ok_or_else(|| AppError::Internal("JWK missing EC y coordinate".into()))?;
        DecodingKey::from_ec_components(x, y)
            .map_err(|err| AppError::Internal(format!("Failed to build EC decoding key: {err}")))
    } else {
        Err(AppError::Internal(format!(
            "Unsupported JWK key type: {kty}"
        )))
    }
}

/// Select a JWK from the JWKS keys array, matching by `kid` if present,
/// otherwise falling back to the first usable RSA or EC key. Returns the raw
/// JWK JSON value so the caller can inspect the modulus length before
/// deciding between the strict (jsonwebtoken + aws_lc_rs) and the legacy
/// RSA-1024 (manual `rsa` + `sha2`) verification paths.
///
/// `prefer` is the header's algorithm when the provider sets
/// `allowed_signing_algs` (#6810): among the candidates, a key published for
/// it wins over the first one. Without a list the first candidate is taken,
/// as before.
fn select_jwk(
    keys: &[serde_json::Value],
    kid: Option<&str>,
    prefer: Option<jsonwebtoken::Algorithm>,
) -> Result<serde_json::Value> {
    let candidates: Vec<&serde_json::Value> = match kid {
        Some(kid) => keys
            .iter()
            .filter(|k| k["kid"].as_str() == Some(kid))
            .collect(),
        None => keys
            .iter()
            .filter(|k| matches!(k["kty"].as_str(), Some("RSA" | "EC")))
            .collect(),
    };
    let preferred = prefer.and_then(|alg| {
        candidates
            .iter()
            .find(|k| k["alg"].as_str().and_then(|a| a.parse().ok()) == Some(alg))
    });
    match (preferred.or(candidates.first()), kid) {
        (Some(jwk), _) => Ok((*jwk).clone()),
        (None, Some(_)) => Err(AppError::Authentication(
            "No matching JWK found for kid".into(),
        )),
        (None, None) => Err(AppError::Internal("No usable JWK found in JWKS".into())),
    }
}

/// Return the bit length of the RSA modulus encoded in a JWK, or `None` if
/// the JWK is not RSA or has no decodable `n` parameter.
///
/// The bit count strips leading zero bytes and counts the leading zeros in
/// the high byte so a 2048-bit modulus that happens to encode with a leading
/// 0x00 still reports as 2048 bits, not 2056.
fn rsa_modulus_bit_len(jwk: &serde_json::Value) -> Option<usize> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    if jwk["kty"].as_str()? != "RSA" {
        return None;
    }
    let n_b64 = jwk["n"].as_str()?;
    let n_bytes = URL_SAFE_NO_PAD.decode(n_b64).ok()?;
    let mut bytes = n_bytes.as_slice();
    while bytes.first() == Some(&0) {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() {
        return Some(0);
    }
    let leading = bytes[0].leading_zeros() as usize;
    Some(bytes.len() * 8 - leading)
}

/// Manually verify the signature of an ID token signed with an RSA key
/// whose modulus is shorter than the 2048-bit minimum enforced by ring /
/// aws_lc_rs (`RSA_PKCS1_2048_8192_SHA256` and friends). Restricted to
/// RS256 / RS384 / RS512 (PKCS#1 v1.5 over SHA-2). The legacy fallback path
/// never relaxes the rule for PS* (RSA-PSS), ES* (ECDSA), or HS* (HMAC).
///
/// Once the signature is verified, the JWT claims are validated through
/// `jsonwebtoken::decode` with signature verification explicitly disabled
/// (`Validation::insecure_disable_signature_validation`) — needed because
/// asking jsonwebtoken to verify the signature here would route back into
/// aws_lc_rs and re-trigger the 2048-bit reject. The audience, issuer, and
/// expiry checks are intact; only the signature-verify step is moved into
/// this function.
fn verify_id_token_with_legacy_rsa(
    id_token: &str,
    jwk: &serde_json::Value,
    alg: jsonwebtoken::Algorithm,
    client_id: &str,
    issuer_url: &str,
) -> Result<serde_json::Value> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;
    use rsa::{BigUint, RsaPublicKey};
    use sha2::{Sha256, Sha384, Sha512};

    let parts: Vec<&str> = id_token.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::Authentication(
            "ID token does not have three segments".into(),
        ));
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let signature_bytes = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|e| {
        AppError::Authentication(format!("Invalid ID token signature encoding: {e}"))
    })?;

    let n_b64 = jwk["n"]
        .as_str()
        .ok_or_else(|| AppError::Authentication("JWK missing RSA modulus".into()))?;
    let e_b64 = jwk["e"]
        .as_str()
        .ok_or_else(|| AppError::Authentication("JWK missing RSA exponent".into()))?;
    let n_bytes = URL_SAFE_NO_PAD
        .decode(n_b64)
        .map_err(|e| AppError::Authentication(format!("Invalid JWK modulus encoding: {e}")))?;
    let e_bytes = URL_SAFE_NO_PAD
        .decode(e_b64)
        .map_err(|e| AppError::Authentication(format!("Invalid JWK exponent encoding: {e}")))?;
    let n = BigUint::from_bytes_be(&n_bytes);
    let e = BigUint::from_bytes_be(&e_bytes);
    let pubkey = RsaPublicKey::new(n, e).map_err(|e| {
        AppError::Authentication(format!("Failed to build legacy RSA public key: {e}"))
    })?;

    let sig = Signature::try_from(signature_bytes.as_slice())
        .map_err(|e| AppError::Authentication(format!("Invalid ID token signature length: {e}")))?;

    let signing_input_bytes = signing_input.as_bytes();
    match alg {
        jsonwebtoken::Algorithm::RS256 => VerifyingKey::<Sha256>::new(pubkey)
            .verify(signing_input_bytes, &sig)
            .map_err(|e| {
                AppError::Authentication(format!("ID token signature verification failed: {e}"))
            })?,
        jsonwebtoken::Algorithm::RS384 => VerifyingKey::<Sha384>::new(pubkey)
            .verify(signing_input_bytes, &sig)
            .map_err(|e| {
                AppError::Authentication(format!("ID token signature verification failed: {e}"))
            })?,
        jsonwebtoken::Algorithm::RS512 => VerifyingKey::<Sha512>::new(pubkey)
            .verify(signing_input_bytes, &sig)
            .map_err(|e| {
                AppError::Authentication(format!("ID token signature verification failed: {e}"))
            })?,
        other => {
            return Err(AppError::Authentication(format!(
                "Legacy RSA fallback only accepts RS256 / RS384 / RS512; got {other:?}"
            )));
        }
    }

    // Signature confirmed above. Pull the claims via the zero-validation
    // `dangerous::insecure_decode` (the previous
    // `Validation::insecure_disable_signature_validation` route is deprecated
    // in jsonwebtoken 10.x) and run the standard OIDC claim checks
    // ourselves: aud, iss, exp, nbf. The strict path's DecodingKey would
    // still trip the 2048-bit guard, so we cannot ask jsonwebtoken to run
    // its validator for us. Audience accepts both string and string-array
    // shapes (RFC 7519 §4.1.3); a 60-second leeway matches the
    // jsonwebtoken default.
    let token_data = jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>(id_token)
        .map_err(|e| AppError::Authentication(format!("ID token decode failed: {e}")))?;
    let claims = token_data.claims;
    validate_legacy_rsa_claims(&claims, client_id, issuer_url)?;
    Ok(claims)
}

/// Manual aud / iss / exp / nbf check used by the legacy RSA fallback path.
/// Kept separate so the validation logic is unit-testable in isolation.
fn validate_legacy_rsa_claims(
    claims: &serde_json::Value,
    expected_aud: &str,
    expected_iss: &str,
) -> Result<()> {
    let iss = claims["iss"]
        .as_str()
        .ok_or_else(|| AppError::Authentication("ID token missing iss claim".into()))?;
    if iss != expected_iss {
        return Err(AppError::Authentication(format!(
            "ID token iss mismatch: expected {expected_iss}, got {iss}"
        )));
    }

    let aud_ok = match &claims["aud"] {
        serde_json::Value::String(s) => s == expected_aud,
        serde_json::Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(expected_aud)),
        _ => false,
    };
    if !aud_ok {
        return Err(AppError::Authentication(
            "ID token aud does not include the configured client_id".into(),
        ));
    }

    let exp = claims["exp"]
        .as_i64()
        .ok_or_else(|| AppError::Authentication("ID token missing exp claim".into()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let leeway: i64 = 60;
    if exp + leeway < now {
        return Err(AppError::Authentication("ID token has expired".into()));
    }

    if let Some(nbf) = claims["nbf"].as_i64() {
        if nbf > now + leeway {
            return Err(AppError::Authentication(
                "ID token not yet valid (nbf in the future)".into(),
            ));
        }
    }

    Ok(())
}

/// Verify an ID token signed by a key at or above the RSA baseline (or any EC /
/// PSS key) and check `iss`, `aud` and `exp`.
///
/// All three are *required* (#5482): `jsonwebtoken` compares `iss` and `aud`
/// only when the token carries them in a parseable shape, so an id_token with
/// no `aud`, `aud: null`, a non-string `aud` or no `iss` used to pass. The
/// legacy RSA path (`validate_legacy_rsa_claims`) already required both.
fn verify_id_token_strict(
    id_token: &str,
    jwk: &serde_json::Value,
    alg: jsonwebtoken::Algorithm,
    client_id: &str,
    issuer_url: &str,
) -> Result<serde_json::Value> {
    let decoding_key = decoding_key_from_jwk(jwk)?;
    let mut validation = jsonwebtoken::Validation::new(alg);
    validation.set_audience(&[client_id]);
    validation.set_issuer(&[issuer_url]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    jsonwebtoken::decode::<serde_json::Value>(id_token, &decoding_key, &validation)
        .map(|data| data.claims)
        .map_err(|e| AppError::Authentication(format!("ID token validation failed: {e}")))
}

/// An ID token refused by the provider's `allowed_signing_algs` (#6810),
/// before any signature check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigningAlgRefusal {
    /// The token header names an algorithm outside the list.
    NotAllowed(jsonwebtoken::Algorithm),
    /// The JWK the header selects is published for a different algorithm
    /// (its `alg`) than the header names.
    KeyAlgMismatch(jsonwebtoken::Algorithm),
    /// The token header names an algorithm `jsonwebtoken` does not know
    /// (`ES512`, `none`), so it cannot be in the list either.
    UnknownAlg,
}

impl SigningAlgRefusal {
    fn alg(self) -> Option<jsonwebtoken::Algorithm> {
        match self {
            Self::NotAllowed(alg) | Self::KeyAlgMismatch(alg) => Some(alg),
            Self::UnknownAlg => None,
        }
    }

    /// `details.reason` of the `LOGIN_FAILED` audit row.
    fn reason(self) -> &'static str {
        match self {
            Self::NotAllowed(_) | Self::UnknownAlg => "signing_alg_not_allowed",
            Self::KeyAlgMismatch(_) => "signing_key_alg_mismatch",
        }
    }
}

/// Whether the header of `id_token` is a JSON object whose `alg` is a string
/// `jsonwebtoken` cannot parse, such as `ES512` or `none` (#6810).
fn header_names_unknown_alg(id_token: &str) -> bool {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let Some(header) = id_token
        .split('.')
        .next()
        .and_then(|segment| URL_SAFE_NO_PAD.decode(segment).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return false;
    };
    header["alg"]
        .as_str()
        .is_some_and(|alg| alg.parse::<jsonwebtoken::Algorithm>().is_err())
}

enum IdTokenError {
    SigningAlg(SigningAlgRefusal),
    Invalid(AppError),
}

impl From<AppError> for IdTokenError {
    fn from(e: AppError) -> Self {
        Self::Invalid(e)
    }
}

/// Apply `allowed_signing_algs` to the algorithm the token header names and,
/// once it is selected, to the JWK. `None` accepts every supported algorithm.
/// Verification always uses the header algorithm, so a JWK `alg` can only
/// refuse a token here, never widen the list.
fn enforce_signing_alg(
    token_alg: jsonwebtoken::Algorithm,
    jwk: Option<&serde_json::Value>,
    allowed: Option<&[jsonwebtoken::Algorithm]>,
) -> std::result::Result<(), SigningAlgRefusal> {
    let Some(allowed) = allowed else {
        return Ok(());
    };
    if !allowed.contains(&token_alg) {
        return Err(SigningAlgRefusal::NotAllowed(token_alg));
    }
    if let Some(key_alg) = jwk.and_then(|k| k.get("alg")) {
        let key_alg = key_alg
            .as_str()
            .and_then(|name| name.parse::<jsonwebtoken::Algorithm>().ok());
        if key_alg != Some(token_alg) {
            return Err(SigningAlgRefusal::KeyAlgMismatch(token_alg));
        }
    }
    Ok(())
}

/// Validate an OIDC ID token by verifying its signature against the provider's
/// JWKS and checking the `iss`, `aud`, `exp`, and `nonce` claims.
///
/// `allow_legacy_rsa_keys` (defaults to `false` at the provider config layer)
/// toggles whether an RSA key whose modulus is shorter than 2048 bits is
/// accepted via the manual `rsa` + `sha2` PKCS#1 v1.5 fallback. Strict path
/// otherwise (jsonwebtoken + aws_lc_rs, which enforces RFC 7518 + OWASP).
///
/// `allowed_algs` is the provider's `allowed_signing_algs` (#6810), checked
/// before the JWKS fetch and again against the selected key.
#[allow(clippy::too_many_arguments)]
async fn validate_id_token(
    http_client: &reqwest::Client,
    id_token: &str,
    discovery: &serde_json::Value,
    client_id: &str,
    issuer_url: &str,
    session_nonce: Option<&str>,
    allow_legacy_rsa_keys: bool,
    allowed_algs: Option<&[jsonwebtoken::Algorithm]>,
) -> std::result::Result<serde_json::Value, IdTokenError> {
    use jsonwebtoken::{decode_header, Algorithm};

    let header = match decode_header(id_token) {
        Ok(header) => header,
        Err(_) if allowed_algs.is_some() && header_names_unknown_alg(id_token) => {
            return Err(IdTokenError::SigningAlg(SigningAlgRefusal::UnknownAlg));
        }
        Err(e) => {
            return Err(AppError::Authentication(format!("Invalid ID token header: {e}")).into())
        }
    };
    enforce_signing_alg(header.alg, None, allowed_algs).map_err(IdTokenError::SigningAlg)?;

    let jwks_uri = discovery["jwks_uri"]
        .as_str()
        .ok_or_else(|| AppError::Internal("OIDC discovery missing jwks_uri".into()))?;
    validate_oidc_fetch_url(jwks_uri, "OIDC JWKS URI")?;

    let jwks_response = http_client
        .get(jwks_uri)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to fetch JWKS: {e}")))?;
    let jwks_response =
        crate::services::http_client::require_idp_success(jwks_response, "OIDC JWKS endpoint")
            .await
            .map_err(AppError::Internal)?;
    let jwks: serde_json::Value = read_json_capped(jwks_response, MAX_OIDC_RESPONSE_BYTES)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse JWKS: {e}")))?;

    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| AppError::Internal("JWKS missing keys array".into()))?;

    let jwk = select_jwk(
        keys,
        header.kid.as_deref(),
        allowed_algs.map(|_| header.alg),
    )?;
    enforce_signing_alg(header.alg, Some(&jwk), allowed_algs).map_err(IdTokenError::SigningAlg)?;

    let alg = match header.alg {
        jsonwebtoken::Algorithm::RS256 => Algorithm::RS256,
        jsonwebtoken::Algorithm::RS384 => Algorithm::RS384,
        jsonwebtoken::Algorithm::RS512 => Algorithm::RS512,
        jsonwebtoken::Algorithm::ES256 => Algorithm::ES256,
        jsonwebtoken::Algorithm::ES384 => Algorithm::ES384,
        jsonwebtoken::Algorithm::PS256 => Algorithm::PS256,
        jsonwebtoken::Algorithm::PS384 => Algorithm::PS384,
        jsonwebtoken::Algorithm::PS512 => Algorithm::PS512,
        other => {
            return Err(AppError::Authentication(format!(
                "Unsupported ID token algorithm: {other:?}"
            ))
            .into())
        }
    };

    // Legacy RSA fallback branch: only engaged for RSA keys whose modulus is
    // strictly below the 2048-bit OWASP baseline, AND only when the operator
    // has explicitly enabled the per-provider flag.
    let claims = if let Some(n_bits) = rsa_modulus_bit_len(&jwk) {
        if n_bits < 2048 {
            if !allow_legacy_rsa_keys {
                return Err(AppError::Authentication(format!(
                    "ID token RSA key is {n_bits} bits, below the 2048-bit baseline. \
                     Enable `allow_legacy_rsa_keys` on this OIDC provider only if you \
                     intend to accept IdPs that publish sub-2048-bit RSA keys."
                ))
                .into());
            }
            verify_id_token_with_legacy_rsa(id_token, &jwk, alg, client_id, issuer_url)?
        } else {
            verify_id_token_strict(id_token, &jwk, alg, client_id, issuer_url)?
        }
    } else {
        verify_id_token_strict(id_token, &jwk, alg, client_id, issuer_url)?
    };

    if let Some(expected_nonce) = session_nonce {
        let token_nonce = claims["nonce"]
            .as_str()
            .ok_or_else(|| AppError::Authentication("ID token missing nonce claim".into()))?;
        if token_nonce != expected_nonce {
            return Err(AppError::Authentication(
                "ID token nonce does not match session nonce".into(),
            )
            .into());
        }
    }

    Ok(claims)
}

/// Decode the payload segment of a JWT without verifying the signature.
///
/// WARNING: This function does NOT verify the JWT signature. Use
/// `validate_id_token` for security-sensitive flows.
#[cfg(test)]
pub(crate) fn decode_jwt_payload(token: &str) -> Result<serde_json::Value> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::Internal("Invalid JWT format".into()));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| AppError::Internal(format!("Failed to decode JWT payload: {e}")))?;

    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AppError::Internal(format!("Failed to parse JWT claims: {e}")))?;

    Ok(claims)
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    // -----------------------------------------------------------------------
    // #2835: federated group sync must validate name length and stay resilient
    //
    // `groups.name` is VARCHAR(255). A provider-controlled group name longer
    // than that used to reach Postgres and abort the whole sync transaction
    // ("value too long for type character varying(255)"), so ALL of the user's
    // groups — including the legitimate id_token ones — failed to sync.
    // -----------------------------------------------------------------------

    #[test]
    fn ordinary_group_names_are_syncable() {
        for name in [
            "developers",
            "acme/team-a",
            "CN=Admins,OU=Corp,DC=acme,DC=com",
        ] {
            assert_eq!(
                federated_group_name_rejection(name),
                None,
                "{name} must sync"
            );
        }
        // Exactly at the column width is still fine.
        let at_limit = "g".repeat(MAX_GROUP_NAME_CHARS);
        assert_eq!(federated_group_name_rejection(&at_limit), None);
    }

    #[test]
    fn oversized_group_name_is_rejected_not_sent_to_postgres() {
        let too_long = "g".repeat(MAX_GROUP_NAME_CHARS + 1);
        assert_eq!(
            federated_group_name_rejection(&too_long),
            Some(GroupNameRejection::TooLong {
                chars: MAX_GROUP_NAME_CHARS + 1
            }),
            "an oversized IdP group name must be rejected before it reaches \
             Postgres, or it aborts the transaction and drops every other \
             group the user has (#2835)"
        );

        // A hostile provider can send something far larger; still just a skip.
        let huge = "x".repeat(64 * 1024);
        assert!(matches!(
            federated_group_name_rejection(&huge),
            Some(GroupNameRejection::TooLong { .. })
        ));
    }

    /// `varchar(n)` counts characters, not bytes: a 200-char name of 3-byte
    /// characters fits even though it is 600 bytes, and must not be dropped.
    #[test]
    fn group_name_length_is_measured_in_characters() {
        let multibyte = "é".repeat(MAX_GROUP_NAME_CHARS);
        assert!(
            multibyte.len() > MAX_GROUP_NAME_CHARS,
            "fixture is multibyte"
        );
        assert_eq!(federated_group_name_rejection(&multibyte), None);

        let over = "é".repeat(MAX_GROUP_NAME_CHARS + 1);
        assert_eq!(
            federated_group_name_rejection(&over),
            Some(GroupNameRejection::TooLong {
                chars: MAX_GROUP_NAME_CHARS + 1
            })
        );
    }

    #[test]
    fn blank_group_names_are_skipped_as_before() {
        for name in ["", "   ", "\t\n"] {
            assert_eq!(
                federated_group_name_rejection(name),
                Some(GroupNameRejection::Empty)
            );
        }
    }

    /// The whole point of #2835: one bad name must cost only that name. This
    /// pins the partition a claim set is split into, which is what the sync
    /// loop consumes.
    #[test]
    fn one_bad_name_does_not_drop_the_others() {
        let claimed = [
            "developers".to_string(),
            "g".repeat(MAX_GROUP_NAME_CHARS + 1),
            String::new(),
            "release-managers".to_string(),
        ];
        let syncable: Vec<&String> = claimed
            .iter()
            .filter(|n| federated_group_name_rejection(n).is_none())
            .collect();
        assert_eq!(
            syncable,
            vec!["developers", "release-managers"],
            "the legitimate groups must still sync alongside a rejected one"
        );
    }

    /// Structural guard: each group's DB work must run inside its own
    /// savepoint, so a residual per-group failure rolls back only that group
    /// instead of poisoning the surrounding transaction.
    #[test]
    fn group_sync_wraps_each_group_in_a_savepoint() {
        const SSO_RS_SRC: &str = include_str!("sso.rs");
        assert!(SSO_RS_SRC.contains("SAVEPOINT {GROUP_SYNC_SAVEPOINT}"));
        assert!(SSO_RS_SRC.contains("ROLLBACK TO SAVEPOINT {GROUP_SYNC_SAVEPOINT}"));
        assert!(SSO_RS_SRC.contains("RELEASE SAVEPOINT {GROUP_SYNC_SAVEPOINT}"));
    }

    /// Helper: build a fake JWT token with the given payload JSON.
    fn make_jwt(payload: &serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let signature = URL_SAFE_NO_PAD.encode(b"fake_signature");
        format!("{}.{}.{}", header, payload_b64, signature)
    }

    // -----------------------------------------------------------------------
    // validate_oidc_fetch_url (SSRF guard before each server-side first hop)
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_oidc_fetch_url_rejects_internal() {
        // Loopback and cloud-metadata targets must be rejected before the
        // server issues the discovery/token/jwks fetch.
        assert!(validate_oidc_fetch_url(
            "http://127.0.0.1/.well-known/openid-configuration",
            "OIDC discovery URL"
        )
        .is_err());
        assert!(validate_oidc_fetch_url(
            "http://169.254.169.254/latest/meta-data",
            "OIDC token endpoint"
        )
        .is_err());
    }

    #[test]
    fn test_validate_oidc_fetch_url_accepts_public() {
        assert!(validate_oidc_fetch_url(
            "https://idp.example.com/.well-known/openid-configuration",
            "OIDC discovery URL"
        )
        .is_ok());
    }

    #[test]
    fn test_validate_oidc_fetch_url_private_block_is_actionable() {
        // Issue #1891: the private-IP block (the reported regression) must
        // surface the operator-fixable config knobs, not an opaque error.
        // No env mutation needed — SSO private IPs are off by default, and
        // this asserts the message wording only.
        let err = validate_oidc_fetch_url(
            "https://10.10.0.8/realms/x/.well-known/openid-configuration",
            "OIDC discovery URL",
        )
        .expect_err("private IdP must be blocked by default");
        let msg = err.to_string();
        assert!(msg.contains("private/internal network"), "msg: {msg}");
        assert!(msg.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"), "msg: {msg}");
        assert!(msg.contains("SSO_ALLOW_PRIVATE_IPS"), "msg: {msg}");
    }

    // -----------------------------------------------------------------------
    // decode_jwt_payload
    // -----------------------------------------------------------------------

    #[test]
    fn test_oidc_request_scope_defaults_and_joins() {
        assert_eq!(oidc_request_scope(&[]), "openid profile email");
        let scopes = vec!["openid".to_string(), "offline_access".to_string()];
        assert_eq!(oidc_request_scope(&scopes), "openid offline_access");
    }

    #[test]
    fn test_missing_id_token_error_names_provider_and_idp_error() {
        let err = missing_id_token_error(
            "Entra",
            &serde_json::json!({"error": "invalid_scope", "error_description": "secret detail"}),
        );
        assert!(matches!(err, AppError::OidcNoIdToken(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("'Entra'"), "{msg}");
        assert!(msg.contains("id_token"), "{msg}");
        assert!(msg.contains("IdP error: invalid_scope"), "{msg}");
        assert!(!msg.contains("secret detail"), "{msg}");

        let plain = missing_id_token_error("Entra", &serde_json::json!({"access_token": "x"}));
        assert!(!plain.to_string().contains("IdP error"));
    }

    #[test]
    fn test_access_token_expires_in_reads_exp() {
        let token = make_jwt(&serde_json::json!({ "sub": "u", "exp": 10_001_800 }));
        assert_eq!(access_token_expires_in(&token, 10_000_000, 60), 1800);
        // Already expired: zero, never a wrapped huge value.
        assert_eq!(access_token_expires_in(&token, 10_009_999, 60), 0);
        // No readable exp: the configured lifetime.
        assert_eq!(access_token_expires_in("not-a-jwt", 0, 1800), 1800);
        let no_exp = make_jwt(&serde_json::json!({ "sub": "u" }));
        assert_eq!(access_token_expires_in(&no_exp, 0, 1800), 1800);
    }

    #[test]
    fn test_decode_jwt_payload_valid() {
        let claims = serde_json::json!({
            "sub": "user-123",
            "email": "user@example.com",
            "name": "Test User"
        });
        let token = make_jwt(&claims);
        let result = decode_jwt_payload(&token).unwrap();
        assert_eq!(result["sub"], "user-123");
        assert_eq!(result["email"], "user@example.com");
        assert_eq!(result["name"], "Test User");
    }

    #[test]
    fn test_decode_jwt_payload_with_groups() {
        let claims = serde_json::json!({
            "sub": "user-456",
            "groups": ["admin", "developers"]
        });
        let token = make_jwt(&claims);
        let result = decode_jwt_payload(&token).unwrap();
        let groups = result["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0], "admin");
        assert_eq!(groups[1], "developers");
    }

    #[test]
    fn test_decode_jwt_payload_empty_claims() {
        let claims = serde_json::json!({});
        let token = make_jwt(&claims);
        let result = decode_jwt_payload(&token).unwrap();
        assert!(result.is_object());
        assert!(result.as_object().unwrap().is_empty());
    }

    #[test]
    fn test_decode_jwt_payload_too_few_parts() {
        let result = decode_jwt_payload("header.payload");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_jwt_payload_too_many_parts() {
        let result = decode_jwt_payload("a.b.c.d");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_jwt_payload_empty_string() {
        let result = decode_jwt_payload("");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_jwt_payload_single_segment() {
        let result = decode_jwt_payload("only_one_segment");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_jwt_payload_invalid_base64() {
        let result = decode_jwt_payload("header.!!!invalid-base64!!!.signature");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_jwt_payload_invalid_json() {
        // Valid base64 but not valid JSON
        let bad_payload = URL_SAFE_NO_PAD.encode(b"not json at all");
        let token = format!("header.{}.signature", bad_payload);
        let result = decode_jwt_payload(&token);
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_jwt_payload_numeric_claims() {
        let claims = serde_json::json!({
            "sub": "user-789",
            "iat": 1700000000,
            "exp": 1700003600,
            "nbf": 1699999900
        });
        let token = make_jwt(&claims);
        let result = decode_jwt_payload(&token).unwrap();
        assert_eq!(result["iat"], 1700000000);
        assert_eq!(result["exp"], 1700003600);
    }

    #[test]
    fn test_decode_jwt_payload_preferred_username() {
        let claims = serde_json::json!({
            "sub": "guid-abc",
            "preferred_username": "alice",
            "email": "alice@corp.com"
        });
        let token = make_jwt(&claims);
        let result = decode_jwt_payload(&token).unwrap();
        assert_eq!(result["preferred_username"], "alice");
    }

    // -----------------------------------------------------------------------
    // Request/Response serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_oidc_callback_query_deserialize() {
        let json = r#"{"code":"auth_code_123","state":"csrf_state_456"}"#;
        let q: OidcCallbackQuery = serde_json::from_str(json).unwrap();
        assert_eq!(q.code, Some("auth_code_123".to_string()));
        assert_eq!(q.state, Some("csrf_state_456".to_string()));
    }

    // -----------------------------------------------------------------------
    // OIDC callback parameter validation (#1369)
    //
    // Empty state used to fall through to the SSO session lookup and return
    // 401 ("Invalid or expired SSO state"). That leaked the ordering of our
    // auth checks (info-leak via 401 vs 400) and confused legitimate clients
    // that lost the state value mid-redirect. Malformed callbacks now get a
    // 400; the 401 path is reserved for non-empty state values that miss the
    // session cache (CSRF replay defense).
    // -----------------------------------------------------------------------

    /// Assert that an `AppError` maps to the expected HTTP status code.
    /// Uses the same status mapping as the real `IntoResponse` impl.
    fn assert_status(err: &AppError, expected: axum::http::StatusCode) {
        let actual = match err {
            AppError::Validation(_) => axum::http::StatusCode::BAD_REQUEST,
            AppError::Authentication(_) => axum::http::StatusCode::UNAUTHORIZED,
            AppError::Unauthorized(_) => axum::http::StatusCode::UNAUTHORIZED,
            AppError::NotFound(_) => axum::http::StatusCode::NOT_FOUND,
            other => panic!("unexpected error variant: {other:?}"),
        };
        assert_eq!(
            actual, expected,
            "expected status {expected:?} for {err:?}, got {actual:?}"
        );
    }

    /// Build an `OidcCallbackQuery` from optional fields for terse test setup.
    fn query(
        code: Option<&str>,
        state: Option<&str>,
        error: Option<&str>,
        error_description: Option<&str>,
    ) -> OidcCallbackQuery {
        OidcCallbackQuery {
            code: code.map(str::to_string),
            state: state.map(str::to_string),
            error: error.map(str::to_string),
            error_description: error_description.map(str::to_string),
            error_uri: None,
        }
    }

    #[test]
    fn test_resolve_oidc_callback_empty_state_returns_400() {
        let params = query(Some("valid_code"), Some(""), None, None);
        let err = resolve_oidc_callback(&params).expect_err("empty state must reject");
        assert!(
            matches!(err, AppError::Validation(_)),
            "empty state should map to Validation (400), got {err:?}"
        );
        assert_status(&err, axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_resolve_oidc_callback_empty_code_returns_400() {
        let params = query(Some(""), Some("valid_state"), None, None);
        let err = resolve_oidc_callback(&params).expect_err("empty code must reject");
        assert!(
            matches!(err, AppError::Validation(_)),
            "empty code should map to Validation (400), got {err:?}"
        );
        assert_status(&err, axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_resolve_oidc_callback_both_empty_returns_400() {
        let params = query(Some(""), Some(""), None, None);
        let err = resolve_oidc_callback(&params).expect_err("empty code and state must reject");
        assert!(matches!(err, AppError::Validation(_)));
        assert_status(&err, axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_resolve_oidc_callback_well_formed_passes() {
        // Well-formed values (any non-empty string) pass the shape check and
        // delegate the CSRF / cache-miss decision to validate_sso_session,
        // which keeps returning 401 (Authentication) on miss. We don't
        // exercise the DB path here; the contract is that this resolver
        // does NOT veto well-formed inputs.
        let params = query(Some("ac_xyz"), Some("st_xyz"), None, None);
        let resolved = resolve_oidc_callback(&params).expect("well-formed params should pass");
        assert_eq!(
            resolved,
            ResolvedOidcCallback::Proceed {
                code: "ac_xyz".to_string(),
                state: "st_xyz".to_string(),
            }
        );
    }

    #[test]
    fn test_resolve_oidc_callback_error_message_no_leak() {
        // The 400 message must not name internal subsystems (SSO sessions
        // table, SQL, etc.). It only states what the caller did wrong.
        let params = query(Some("ac"), Some(""), None, None);
        let err = resolve_oidc_callback(&params).expect_err("must reject");
        let msg = match &err {
            AppError::Validation(m) => m.clone(),
            other => panic!("expected Validation, got {other:?}"),
        };
        let lower = msg.to_lowercase();
        assert!(!lower.contains("sso_sessions"), "leaks table name: {msg}");
        assert!(!lower.contains("select"), "leaks SQL: {msg}");
        assert!(!lower.contains("delete"), "leaks SQL: {msg}");
        assert!(lower.contains("state"), "should mention what is missing");
    }

    #[test]
    fn test_oidc_callback_400_distinct_from_401() {
        // Regression for #1369: an empty state must NOT collide with the
        // "session not found" 401 path. The two cases route to different
        // AppError variants with different status codes.
        let empty = query(Some("ac"), Some(""), None, None);
        let empty_err = resolve_oidc_callback(&empty).expect_err("must reject");
        // Empty -> 400 Validation
        assert!(matches!(empty_err, AppError::Validation(_)));

        // Non-empty but unrecognized state would flow to
        // validate_sso_session, which returns AppError::Authentication
        // ("Invalid or expired SSO state") -> 401. Simulate that path's
        // error here so the test pins the contract.
        let csrf_miss = AppError::Authentication("Invalid or expired SSO state".to_string());
        assert_status(&empty_err, axum::http::StatusCode::BAD_REQUEST);
        assert_status(&csrf_miss, axum::http::StatusCode::UNAUTHORIZED);
    }

    // -----------------------------------------------------------------------
    // OIDC IdP error redirects (#1657, RFC 6749 4.1.2.1)
    //
    // When the IdP redirects back with `?state=..&error=access_denied&..` and
    // no `code`, the request used to fail deserialization with the raw serde
    // message "missing field code". It now classifies as an IdP error and
    // returns a clear 401.
    // -----------------------------------------------------------------------

    #[test]
    fn test_classify_oidc_callback_idp_error_takes_precedence() {
        let params = query(
            None,
            Some("csrf_state_456"),
            Some("access_denied"),
            Some("User is not assigned to the client application."),
        );
        assert_eq!(
            classify_oidc_callback(&params),
            OidcCallbackOutcome::IdpError {
                error: "access_denied".to_string(),
                description: Some("User is not assigned to the client application.".to_string()),
            }
        );
    }

    #[test]
    fn test_resolve_oidc_callback_idp_error_is_401_with_reason() {
        let params = query(
            None,
            Some("csrf_state_456"),
            Some("access_denied"),
            Some("User is not assigned to the client application."),
        );
        let err = resolve_oidc_callback(&params).expect_err("IdP error must reject");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "IdP error should map to Authentication (401), got {err:?}"
        );
        assert_status(&err, axum::http::StatusCode::UNAUTHORIZED);
        let msg = match &err {
            AppError::Authentication(m) => m.clone(),
            other => panic!("expected Authentication, got {other:?}"),
        };
        assert!(msg.contains("SSO login failed"), "message: {msg}");
        assert!(msg.contains("User is not assigned"), "message: {msg}");
    }

    #[test]
    fn test_classify_oidc_callback_proceeds_on_code_and_state() {
        let params = query(Some("auth_code_123"), Some("csrf_state_456"), None, None);
        assert_eq!(
            classify_oidc_callback(&params),
            OidcCallbackOutcome::Proceed {
                code: "auth_code_123".to_string(),
                state: "csrf_state_456".to_string(),
            }
        );
    }

    #[test]
    fn test_classify_oidc_callback_malformed_when_no_code_no_error() {
        let params = query(None, Some("csrf_state_456"), None, None);
        assert_eq!(
            classify_oidc_callback(&params),
            OidcCallbackOutcome::Malformed
        );
        let err = resolve_oidc_callback(&params).expect_err("no code, no error must reject");
        assert!(matches!(err, AppError::Validation(_)));
        assert_status(&err, axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_oidc_callback_query_idp_error_urlencoded_classifies() {
        // Faithful repro of #1657: the IdP redirects back with state + error +
        // error_description and NO code. On main this from_str returned
        // Err("missing field code"), which is the exact bug. With code/state
        // optional and the error fields present, it deserializes and
        // classifies as an IdP error.
        let q: OidcCallbackQuery = serde_urlencoded::from_str(
            "state=abc&error=access_denied&error_description=User+is+not+assigned+to+the+client+application.",
        )
        .unwrap();
        assert_eq!(
            classify_oidc_callback(&q),
            OidcCallbackOutcome::IdpError {
                error: "access_denied".to_string(),
                description: Some("User is not assigned to the client application.".to_string()),
            }
        );
    }

    // -----------------------------------------------------------------------
    // Silent SSO (check-sso, prompt=none)
    //
    // The web UI probes for a live IdP session with `prompt=none`. The IdP
    // answers "no session" with the OIDC Core 3.1.2.6 interaction-required
    // error family; that is the EXPECTED outcome for an anonymous visitor and
    // must resolve to a clean `silent_denied` redirect, never an error UI and
    // never a visible IdP login page the visitor did not ask for.
    // -----------------------------------------------------------------------

    #[test]
    fn test_interaction_required_error_family() {
        for code in [
            "login_required",
            "interaction_required",
            "consent_required",
            "account_selection_required",
        ] {
            assert!(
                is_interaction_required_error(code),
                "{code} is in the OIDC interaction-required family"
            );
        }
    }

    #[test]
    fn test_interaction_required_rejects_other_errors() {
        // Everything else keeps the pre-existing 401 error behaviour: these
        // are real failures (or garbage), not the anonymous-probe answer.
        for code in [
            "access_denied",
            "server_error",
            "temporarily_unavailable",
            "invalid_request",
            // Case-sensitive per RFC 6749 (ASCII error codes): a non-standard
            // casing is not silently normalized into the silent path.
            "Login_Required",
            "LOGIN_REQUIRED",
            "login_required ",
            "",
        ] {
            assert!(
                !is_interaction_required_error(code),
                "{code:?} must NOT classify as interaction-required"
            );
        }
    }

    #[test]
    fn test_classify_login_required_is_silent_denied() {
        for code in [
            "login_required",
            "interaction_required",
            "consent_required",
            "account_selection_required",
        ] {
            let params = query(None, Some("csrf_state_456"), Some(code), None);
            assert_eq!(
                classify_oidc_callback(&params),
                OidcCallbackOutcome::SilentDenied,
                "{code} must classify as SilentDenied"
            );
        }
    }

    #[test]
    fn test_resolve_silent_denied_is_ok_not_error() {
        // The whole point: a denied probe is NOT an AppError. It resolves Ok
        // so the handler can answer with a clean redirect instead of a 401.
        let params = query(
            None,
            Some("csrf_state_456"),
            Some("login_required"),
            Some("Authentication required"),
        );
        assert_eq!(
            resolve_oidc_callback(&params).expect("silent denial must resolve Ok"),
            ResolvedOidcCallback::SilentDenied
        );
    }

    #[test]
    fn test_classify_access_denied_still_an_idp_error() {
        // Regression guard: introducing the silent-denied family must not
        // absorb the ordinary IdP error path (#1657 behaviour unchanged).
        let params = query(None, Some("csrf_state_456"), Some("access_denied"), None);
        assert_eq!(
            classify_oidc_callback(&params),
            OidcCallbackOutcome::IdpError {
                error: "access_denied".to_string(),
                description: None,
            }
        );
        let err = resolve_oidc_callback(&params).expect_err("access_denied stays an error");
        assert_status(&err, axum::http::StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_silent_denied_beats_stray_code() {
        // An IdP error with a stray code param still classifies by the error
        // (error precedence is unchanged from #1657); the silent family maps
        // to SilentDenied even then.
        let params = query(
            Some("stray-code"),
            Some("csrf_state_456"),
            Some("login_required"),
            None,
        );
        assert_eq!(
            classify_oidc_callback(&params),
            OidcCallbackOutcome::SilentDenied
        );
    }

    #[test]
    fn test_silent_denied_redirect_carries_no_error_payload() {
        // The frontend contract: a marker, not an error. If this URL ever
        // grows an `error` parameter the callback page will render an error
        // card for every anonymous visitor with no IdP session.
        assert!(SILENT_DENIED_CALLBACK_URL.starts_with("/callback?"));
        assert!(SILENT_DENIED_CALLBACK_URL.contains("silent_denied=1"));
        assert!(!SILENT_DENIED_CALLBACK_URL.contains("error"));
    }

    #[test]
    fn test_resolve_login_prompt_accepts_only_none() {
        assert_eq!(resolve_login_prompt(None).unwrap(), None);
        assert_eq!(resolve_login_prompt(Some("none")).unwrap(), Some("none"));
        for bad in [
            "login",
            "consent",
            "select_account",
            "NONE",
            "",
            "none login",
        ] {
            let err = resolve_login_prompt(Some(bad))
                .expect_err("only prompt=none may be forwarded to the IdP");
            assert!(matches!(err, AppError::Validation(_)), "{bad:?} -> 400");
            assert_status(&err, axum::http::StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn test_oidc_login_query_deserializes_prompt() {
        let q: OidcLoginQuery = serde_urlencoded::from_str("prompt=none").unwrap();
        assert_eq!(q.prompt.as_deref(), Some("none"));
        let q: OidcLoginQuery = serde_urlencoded::from_str("").unwrap();
        assert_eq!(q.prompt, None);
    }

    #[test]
    fn test_ldap_login_request_deserialize() {
        let json = r#"{"username":"alice","password":"secret"}"#;
        let req: LdapLoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.username, "alice");
        assert_eq!(req.password, "secret");
    }

    #[test]
    fn test_saml_acs_form_deserialize() {
        let json = r#"{"SAMLResponse":"base64_encoded_response","RelayState":"some_state"}"#;
        let form: SamlAcsForm = serde_json::from_str(json).unwrap();
        assert_eq!(form.saml_response, "base64_encoded_response");
        assert_eq!(form.relay_state, Some("some_state".to_string()));
    }

    #[test]
    fn test_saml_acs_form_no_relay_state() {
        let json = r#"{"SAMLResponse":"encoded_resp"}"#;
        let form: SamlAcsForm = serde_json::from_str(json).unwrap();
        assert_eq!(form.saml_response, "encoded_resp");
        assert!(form.relay_state.is_none());
    }

    #[test]
    fn test_exchange_code_request_deserialize() {
        let json = r#"{"code":"exchange_code_abc"}"#;
        let req: ExchangeCodeRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.code, "exchange_code_abc");
    }

    #[test]
    fn test_exchange_code_response_serialize() {
        let resp = ExchangeCodeResponse {
            access_token: "at_123".to_string(),
            refresh_token: "rt_456".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: 1800,
            totp_required: None,
            totp_token: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json.get("totp_required").is_none());
        assert!(json.get("totp_token").is_none());
        assert_eq!(json["expires_in"], 1800);
        assert_eq!(json["access_token"], "at_123");
        assert_eq!(json["refresh_token"], "rt_456");
        assert_eq!(json["token_type"], "Bearer");
    }

    // -----------------------------------------------------------------------
    // build_frontend_callback_url
    // -----------------------------------------------------------------------

    #[test]
    fn test_frontend_callback_url_simple_code() {
        let url = build_frontend_callback_url("abc123");
        assert_eq!(url, "/callback?code=abc123");
    }

    #[test]
    fn test_frontend_callback_url_does_not_use_auth_prefix() {
        let url = build_frontend_callback_url("test");
        assert!(url.starts_with("/callback?"));
        assert!(!url.contains("/auth/callback"));
    }

    #[test]
    fn test_frontend_callback_url_encodes_special_chars() {
        let url = build_frontend_callback_url("code with spaces&symbols=yes");
        assert_eq!(url, "/callback?code=code%20with%20spaces%26symbols%3Dyes");
    }

    #[test]
    fn test_frontend_callback_url_empty_code() {
        let url = build_frontend_callback_url("");
        assert_eq!(url, "/callback?code=");
    }

    #[test]
    fn test_frontend_callback_url_unicode_code() {
        let url = build_frontend_callback_url("token-\u{00e9}\u{00e8}");
        // urlencoding will percent-encode the non-ASCII bytes
        assert!(url.starts_with("/callback?code="));
        assert!(!url.contains('\u{00e9}'));
    }

    // -----------------------------------------------------------------------
    // build_sso_callback_redirect (#1405)
    //
    // The SSO callback must install the auth cookies on the 307 redirect
    // itself, not only on the later POST /exchange response. Without cookies
    // on the redirect, the web AuthProvider fires GET /auth/me as soon as the
    // frontend mounts at /callback, and on multi-replica backends that
    // request can land on a replica before /exchange has had a chance to set
    // cookies, returning 401 and bouncing the user back to /login even
    // though the SSO exchange itself succeeds a moment later.
    // -----------------------------------------------------------------------

    #[test]
    fn test_sso_callback_redirect_is_307_to_frontend_callback() {
        let response = build_sso_callback_redirect(
            "/callback?code=abc",
            "access_token_value",
            "refresh_token_value",
            3600,
            false,
        )
        .expect("build_sso_callback_redirect must succeed");
        assert_eq!(
            response.status(),
            axum::http::StatusCode::TEMPORARY_REDIRECT,
            "SSO callback must be a 307 redirect"
        );
        let location = response
            .headers()
            .get(axum::http::header::LOCATION)
            .expect("redirect must set Location")
            .to_str()
            .unwrap();
        assert_eq!(location, "/callback?code=abc");
    }

    #[test]
    fn test_sso_callback_redirect_sets_access_and_refresh_cookies() {
        // Regression for #1405: the 307 redirect must carry Set-Cookie
        // headers for both tokens so the browser has the auth cookies
        // installed by the time it lands on the frontend /callback page.
        let response = build_sso_callback_redirect(
            "/callback?code=xyz",
            "the_access_token",
            "the_refresh_token",
            7200,
            false,
        )
        .expect("build_sso_callback_redirect must succeed");
        let cookies: Vec<String> = response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(
            cookies.len(),
            3,
            "must set both access and refresh cookies on the redirect, and remove \
             an earlier sign-in's OIDC logout hint (#6505), got {cookies:?}"
        );
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("ak_oidc_logout_hint=;") && c.contains("Max-Age=0")),
            "a completed sign-in removes an earlier OIDC logout hint, got {cookies:?}"
        );
        let access = cookies
            .iter()
            .find(|c| c.contains("ak_access_token="))
            .expect("must include ak_access_token Set-Cookie");
        assert!(
            access.contains("ak_access_token=the_access_token"),
            "access cookie must carry the token value, got {access}"
        );
        assert!(
            access.contains("HttpOnly"),
            "access cookie must be HttpOnly so JS cannot exfiltrate the JWT, got {access}"
        );
        assert!(
            access.contains("SameSite=Strict"),
            "access cookie must be SameSite=Strict, got {access}"
        );
        let refresh = cookies
            .iter()
            .find(|c| c.contains("ak_refresh_token="))
            .expect("must include ak_refresh_token Set-Cookie");
        assert!(
            refresh.contains("ak_refresh_token=the_refresh_token"),
            "refresh cookie must carry the token value, got {refresh}"
        );
        assert!(
            refresh.contains("Path=/api/v1/auth/refresh"),
            "refresh cookie must be scoped to the refresh path, got {refresh}"
        );
    }

    #[test]
    fn test_sso_callback_redirect_uses_passed_access_token_max_age() {
        // The access cookie Max-Age must match the token's `expires_in`
        // (in seconds) so the cookie expires roughly when the JWT does.
        let response = build_sso_callback_redirect(
            "/callback?code=mm",
            "at",
            "rt",
            1800, // 30 minutes
            false,
        )
        .expect("build_sso_callback_redirect must succeed");
        let access_cookie = response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .find(|c| c.contains("ak_access_token="))
            .expect("must include access cookie");
        assert!(
            access_cookie.contains("Max-Age=1800"),
            "access cookie Max-Age must equal expires_in (1800), got {access_cookie}"
        );
    }

    // -----------------------------------------------------------------------
    // resolve_oidc_redirect_uri
    // -----------------------------------------------------------------------

    #[test]
    fn test_redirect_uri_from_attribute_mapping() {
        let attr = serde_json::json!({
            "redirect_uri": "https://app.example.com/callback"
        });
        let id = uuid::Uuid::nil();
        assert_eq!(
            resolve_oidc_redirect_uri(&attr, &id, "http://localhost"),
            "https://app.example.com/callback"
        );
    }

    #[test]
    fn test_redirect_uri_fallback_builds_absolute_url() {
        let attr = serde_json::json!({});
        let id = uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        assert_eq!(
            resolve_oidc_redirect_uri(&attr, &id, "http://localhost"),
            "http://localhost/api/v1/auth/sso/oidc/callback"
        );
    }

    #[test]
    fn test_redirect_uri_fallback_when_null() {
        let attr = serde_json::json!({ "redirect_uri": null });
        let id = uuid::Uuid::nil();
        assert_eq!(
            resolve_oidc_redirect_uri(&attr, &id, "http://localhost"),
            "http://localhost/api/v1/auth/sso/oidc/callback"
        );
    }

    #[test]
    fn test_redirect_uri_fallback_when_non_string() {
        let attr = serde_json::json!({ "redirect_uri": 42 });
        let id = uuid::Uuid::nil();
        assert_eq!(
            resolve_oidc_redirect_uri(&attr, &id, "http://localhost"),
            "http://localhost/api/v1/auth/sso/oidc/callback"
        );
    }

    #[test]
    fn test_redirect_uri_with_null_attribute_mapping() {
        let attr = serde_json::Value::Null;
        let id = uuid::Uuid::nil();
        let uri = resolve_oidc_redirect_uri(&attr, &id, "http://localhost");
        assert!(uri.starts_with("http"));
        assert!(uri.contains("/callback"));
    }

    #[test]
    fn test_redirect_uri_uses_supplied_base_url() {
        let attr = serde_json::json!({});
        let id = uuid::Uuid::nil();
        assert_eq!(
            resolve_oidc_redirect_uri(&attr, &id, "https://external.example.com"),
            "https://external.example.com/api/v1/auth/sso/oidc/callback"
        );
    }

    fn forwarded_https_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("host", "backend:8080".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        headers.insert("x-forwarded-host", "ak.example.com".parse().unwrap());
        headers
    }

    fn proxy_cidrs() -> Vec<crate::api::middleware::rate_limit::CidrRange> {
        vec![crate::api::middleware::rate_limit::CidrRange::parse("10.0.0.0/8").unwrap()]
    }

    #[test]
    fn test_oidc_base_url_honours_forwarded_headers_from_trusted_proxy() {
        let peer = Some("10.1.2.3".parse().unwrap());
        assert_eq!(
            oidc_base_url(&forwarded_https_headers(), None, peer, &proxy_cidrs()),
            "https://ak.example.com"
        );
    }

    #[test]
    fn test_oidc_base_url_ignores_forwarded_headers_from_untrusted_peer() {
        let headers = forwarded_https_headers();
        let outside = Some("203.0.113.9".parse().unwrap());
        assert_eq!(
            oidc_base_url(&headers, None, outside, &proxy_cidrs()),
            "http://backend:8080"
        );
        // No ConnectInfo: no peer to vouch for, so untrusted too.
        assert_eq!(
            oidc_base_url(&headers, None, None, &proxy_cidrs()),
            "http://backend:8080"
        );
    }

    #[test]
    fn test_oidc_base_url_empty_proxy_list_keeps_accept_all() {
        let outside = Some("203.0.113.9".parse().unwrap());
        assert_eq!(
            oidc_base_url(&forwarded_https_headers(), None, outside, &[]),
            "https://ak.example.com"
        );
    }

    #[test]
    fn test_insecure_redirect_uri_hint() {
        let empty = serde_json::json!({});
        let hint = insecure_redirect_uri_hint(
            "http://ak.example.com/api/v1/auth/sso/oidc/callback",
            &empty,
            false,
        )
        .expect("plain http derived from the request gets a hint");
        assert!(hint.contains("AK_EXTERNAL_URL"), "{hint}");
        assert!(hint.contains("X-Forwarded-Proto"), "{hint}");
        assert!(insecure_redirect_uri_hint("https://ak.example.com/cb", &empty, false).is_none());
        assert!(insecure_redirect_uri_hint("http://ak.example.com/cb", &empty, true).is_none());
        let pinned = serde_json::json!({ "redirect_uri": "http://ak.example.com/cb" });
        assert!(insecure_redirect_uri_hint("http://ak.example.com/cb", &pinned, false).is_none());
    }

    #[test]
    fn test_redirect_uri_explicit_overrides_base_url() {
        let attr = serde_json::json!({
            "redirect_uri": "https://custom.example.com/oidc/cb"
        });
        let id = uuid::Uuid::nil();
        assert_eq!(
            resolve_oidc_redirect_uri(&attr, &id, "https://other.example.com"),
            "https://custom.example.com/oidc/cb"
        );
    }

    // -----------------------------------------------------------------------
    // resolve_oidc_claim_name
    // -----------------------------------------------------------------------

    #[test]
    fn test_claim_name_custom_groups_claim() {
        let attr = serde_json::json!({ "groups_claim": "roles" });
        assert_eq!(
            resolve_oidc_claim_name(&attr, "groups_claim", "groups"),
            "roles"
        );
    }

    #[test]
    fn test_claim_name_default_groups() {
        let attr = serde_json::json!({});
        assert_eq!(
            resolve_oidc_claim_name(&attr, "groups_claim", "groups"),
            "groups"
        );
    }

    /// #6505: the configured display-name claim wins; otherwise `name`,
    /// then `given_name` + `family_name`; blank values never count.
    #[test]
    fn oidc_display_name_follows_the_configured_claim_then_falls_back_6505() {
        use serde_json::json;
        let full = json!({
            "name": "Ada Lovelace",
            "preferred_username": "ada",
            "given_name": "Ada",
            "family_name": "Lovelace",
            "blank": "  ",
        });
        let names_only = json!({ "given_name": "Ada", "family_name": "Lovelace" });
        let given_only = json!({ "given_name": "Ada" });
        // (claims, attribute_mapping, expected)
        for (claims, attr, expected) in [
            (
                &full,
                json!({ "display_name_claim": "preferred_username" }),
                Some("ada"),
            ),
            (&full, json!({}), Some("Ada Lovelace")),
            (
                &full,
                json!({ "display_name_claim": "missing" }),
                Some("Ada Lovelace"),
            ),
            (
                &full,
                json!({ "display_name_claim": "blank" }),
                Some("Ada Lovelace"),
            ),
            (
                &full,
                json!({ "display_name_claim": "" }),
                Some("Ada Lovelace"),
            ),
            (
                &full,
                json!({ "display_name_claim": 7 }),
                Some("Ada Lovelace"),
            ),
            (&full, serde_json::Value::Null, Some("Ada Lovelace")),
            (&names_only, json!({}), Some("Ada Lovelace")),
            (&given_only, json!({}), Some("Ada")),
            (&json!({ "sub": "x" }), json!({}), None),
        ] {
            assert_eq!(
                oidc_display_name(claims, &attr).as_deref(),
                expected,
                "claims {claims} with mapping {attr}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // RP-initiated logout (#6505)
    // -----------------------------------------------------------------------

    #[test]
    fn rp_initiated_logout_is_opt_in_6505() {
        use serde_json::json;
        for (attr, enabled) in [
            (json!({ "rp_initiated_logout": true }), true),
            (json!({ "rp_initiated_logout": false }), false),
            (json!({ "rp_initiated_logout": "true" }), false),
            (json!({}), false),
            (serde_json::Value::Null, false),
        ] {
            assert_eq!(rp_initiated_logout_enabled(&attr), enabled, "{attr}");
        }
    }

    /// Only the configured URI, only on an allowed origin: this instance,
    /// the provider's pinned redirect_uri, CORS_ORIGINS. Anything else is
    /// dropped, never redirected to.
    #[test]
    fn post_logout_redirect_is_limited_to_allowed_origins_6505() {
        use serde_json::json;
        let attr = |uri: serde_json::Value| {
            json!({
                "redirect_uri": "https://sso.example.com:8443/api/v1/auth/sso/oidc/callback",
                "post_logout_redirect_uri": uri,
            })
        };
        let origins = post_logout_redirect_origins(
            "https://registry.example.com",
            &attr(json!(null)),
            Some("https://ui.example.com, not a url"),
        );
        assert_eq!(
            origins,
            [
                "https://registry.example.com",
                "https://sso.example.com:8443",
                "https://ui.example.com",
            ]
        );
        for (uri, allowed) in [
            ("https://registry.example.com/login", true),
            ("https://sso.example.com:8443/signed-out", true),
            ("https://ui.example.com/", true),
            ("https://evil.example.com/login", false),
            ("http://registry.example.com/login", false),
            ("https://registry.example.com.evil.example/", false),
            ("https://user:pw@registry.example.com/", false),
            ("https://registry.example.com/login#frag", false),
            ("javascript:alert(1)", false),
            ("/login", false),
            ("", false),
        ] {
            let attr = attr(json!(uri));
            assert_eq!(
                allowed_post_logout_redirect(&attr, &origins),
                allowed.then_some(uri),
                "{uri}"
            );
        }
        assert_eq!(allowed_post_logout_redirect(&json!({}), &origins), None);
    }

    #[test]
    fn end_session_url_carries_the_logout_parameters_6505() {
        let url = build_end_session_url(
            "https://idp.example.com/logout?tenant=a",
            "https://idp.example.com",
            "ak client",
            Some("hdr.payload.sig"),
            Some("https://registry.example.com/login?x=1&y=2"),
        )
        .expect("url");
        let parsed = url::Url::parse(&url).unwrap();
        let query: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
        assert_eq!(parsed.path(), "/logout");
        assert_eq!(
            query,
            [
                ("tenant".to_string(), "a".to_string()),
                ("client_id".into(), "ak client".into()),
                ("id_token_hint".into(), "hdr.payload.sig".into()),
                (
                    "post_logout_redirect_uri".into(),
                    "https://registry.example.com/login?x=1&y=2".into()
                ),
            ]
        );
        // Without a hint or a redirect only client_id is sent.
        let bare = build_end_session_url(
            "https://idp.example.com/logout",
            "https://idp.example.com",
            "ak",
            None,
            None,
        );
        assert_eq!(
            bare.as_deref(),
            Some("https://idp.example.com/logout?client_id=ak")
        );
        // (endpoint, issuer, usable)
        for (endpoint, issuer, usable) in [
            ("http://idp.local/logout", "http://idp.local", true),
            (
                "http://idp.example.com/logout",
                "https://idp.example.com",
                false,
            ),
            ("javascript:alert(1)", "https://idp.example.com", false),
            ("/logout", "https://idp.example.com", false),
            ("data:text/html,x", "https://idp.example.com", false),
        ] {
            assert_eq!(
                build_end_session_url(endpoint, issuer, "ak", None, None).is_some(),
                usable,
                "{endpoint} for issuer {issuer}"
            );
        }
    }

    /// The hint names its provider by `iss` and `aud` (#6505 review).
    #[test]
    fn logout_hint_matches_only_its_own_provider_6505() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use serde_json::json;
        let token = |claims: serde_json::Value| {
            format!(
                "e30.{}.sig",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
            )
        };
        let claims = logout_hint_claims(&token(json!({
            "iss": "https://idp.example.com/realms/ak",
            "aud": "ak-client",
            "sub": "u1",
        })))
        .expect("claims");
        assert_eq!(claims["sub"], "u1");
        // (issuer_url, client_id, matches)
        for (issuer, client, matches) in [
            ("https://idp.example.com/realms/ak", "ak-client", true),
            ("https://idp.example.com/realms/ak/", "ak-client", true),
            ("https://idp.example.com/realms/other", "ak-client", false),
            ("https://idp.example.com/realms/ak", "other-client", false),
        ] {
            assert_eq!(
                logout_hint_matches_provider(&claims, issuer, client),
                matches,
                "{issuer} / {client}"
            );
        }
        let multi = json!({ "iss": "https://i", "aud": ["x", "ak-client"] });
        assert!(logout_hint_matches_provider(
            &multi,
            "https://i",
            "ak-client"
        ));
        assert!(!logout_hint_matches_provider(
            &json!({ "iss": "https://i" }),
            "https://i",
            "ak-client"
        ));
        for not_a_jwt in ["", "abc", "a.!!!.c", "a.bm90IGpzb24.c"] {
            assert!(logout_hint_claims(not_a_jwt).is_none(), "{not_a_jwt}");
        }
    }

    #[test]
    fn logout_hint_cookie_holds_only_a_compact_jws_that_fits_6505() {
        use crate::api::handlers::auth::{oidc_logout_hint_cookie, OIDC_LOGOUT_HINT_COOKIE};
        let cookie = oidc_logout_hint_cookie("aGVhZA.cGF5bG9hZA.c2ln-_", true).expect("cookie");
        let cookie = cookie.to_str().unwrap();
        assert!(cookie.starts_with(&format!(
            "{OIDC_LOGOUT_HINT_COOKIE}=aGVhZA.cGF5bG9hZA.c2ln-_;"
        )));
        for attr in [
            "HttpOnly",
            "Secure",
            "SameSite=Strict",
            "Path=/api/v1/auth/logout",
        ] {
            assert!(cookie.contains(attr), "{cookie} lacks {attr}");
        }
        let oversized = "a".repeat(3801);
        for token in ["", "a.b;c", "a b", "a\nb", oversized.as_str()] {
            assert!(oidc_logout_hint_cookie(token, true).is_none(), "{token:?}");
        }
    }

    #[test]
    fn allowed_signing_algs_parses_only_supported_names_6810() {
        use crate::services::auth_config_service::allowed_signing_algs;
        use jsonwebtoken::Algorithm;
        use serde_json::json;
        assert_eq!(allowed_signing_algs(&json!({})).unwrap(), None);
        assert_eq!(
            allowed_signing_algs(&json!({ "allowed_signing_algs": null })).unwrap(),
            None
        );
        assert_eq!(
            allowed_signing_algs(&json!({ "allowed_signing_algs": ["RS384", "ES384"] })).unwrap(),
            Some(vec![Algorithm::RS384, Algorithm::ES384])
        );
        for bad in [
            json!([]),
            json!("RS256"),
            json!(["rs256"]),
            json!([" RS256"]),
            json!(["HS256"]),
            json!(["none"]),
            json!(["EdDSA"]),
            json!(["RS256", "RS256"]),
            json!([null]),
        ] {
            let err = allowed_signing_algs(&json!({ "allowed_signing_algs": bad })).unwrap_err();
            assert!(matches!(err, AppError::Validation(_)), "{bad}: {err}");
        }
    }

    #[test]
    fn enforce_signing_alg_6810() {
        use jsonwebtoken::Algorithm::{ES256, RS256, RS384};
        use serde_json::json;
        let only_rs384: &[jsonwebtoken::Algorithm] = &[RS384];
        let key = |alg: serde_json::Value| json!({ "kty": "RSA", "alg": alg });
        let no_alg = json!({ "kty": "RSA" });

        assert_eq!(enforce_signing_alg(ES256, None, None), Ok(()));
        assert_eq!(
            enforce_signing_alg(RS384, Some(&key(json!("RS256"))), None),
            Ok(())
        );
        assert_eq!(enforce_signing_alg(RS384, None, Some(only_rs384)), Ok(()));
        assert_eq!(
            enforce_signing_alg(RS384, Some(&no_alg), Some(only_rs384)),
            Ok(())
        );
        assert_eq!(
            enforce_signing_alg(RS384, Some(&key(json!("RS384"))), Some(only_rs384)),
            Ok(())
        );
        assert_eq!(
            enforce_signing_alg(RS256, None, Some(only_rs384)),
            Err(SigningAlgRefusal::NotAllowed(RS256))
        );
        assert_eq!(
            enforce_signing_alg(RS256, Some(&key(json!("RS256"))), Some(only_rs384)),
            Err(SigningAlgRefusal::NotAllowed(RS256))
        );
        for key_alg in [json!("RS256"), json!("rs384"), json!(384), json!(null)] {
            assert_eq!(
                enforce_signing_alg(RS384, Some(&key(key_alg.clone())), Some(only_rs384)),
                Err(SigningAlgRefusal::KeyAlgMismatch(RS384)),
                "{key_alg}"
            );
        }
    }

    #[test]
    fn oidc_logout_settings_are_validated_on_write_6505() {
        use crate::services::auth_config_service::validate_oidc_logout_settings;
        use serde_json::json;
        for (attr, ok) in [
            (json!({}), true),
            (json!({ "rp_initiated_logout": true }), true),
            (json!({ "rp_initiated_logout": null }), true),
            (json!({ "rp_initiated_logout": "yes" }), false),
            (
                json!({ "post_logout_redirect_uri": "https://ak.example.com/login" }),
                true,
            ),
            (
                json!({ "post_logout_redirect_uri": "http://localhost:3000/" }),
                true,
            ),
            (json!({ "post_logout_redirect_uri": null }), true),
            (json!({ "post_logout_redirect_uri": 3 }), false),
            (json!({ "post_logout_redirect_uri": "/login" }), false),
            (
                json!({ "post_logout_redirect_uri": "javascript:alert(1)" }),
                false,
            ),
            (
                json!({ "post_logout_redirect_uri": "https://u:p@ak.example.com/" }),
                false,
            ),
            (
                json!({ "post_logout_redirect_uri": "https://ak.example.com/#x" }),
                false,
            ),
        ] {
            assert_eq!(validate_oidc_logout_settings(&attr).is_ok(), ok, "{attr}");
        }
    }

    #[test]
    fn test_claim_name_custom_username() {
        let attr = serde_json::json!({ "username_claim": "upn" });
        assert_eq!(
            resolve_oidc_claim_name(&attr, "username_claim", "preferred_username"),
            "upn"
        );
    }

    #[test]
    fn test_claim_name_default_username() {
        let attr = serde_json::json!({});
        assert_eq!(
            resolve_oidc_claim_name(&attr, "username_claim", "preferred_username"),
            "preferred_username"
        );
    }

    #[test]
    fn test_claim_name_custom_email() {
        let attr = serde_json::json!({ "email_claim": "mail" });
        assert_eq!(
            resolve_oidc_claim_name(&attr, "email_claim", "email"),
            "mail"
        );
    }

    #[test]
    fn test_claim_name_default_email() {
        let attr = serde_json::json!({});
        assert_eq!(
            resolve_oidc_claim_name(&attr, "email_claim", "email"),
            "email"
        );
    }

    // -----------------------------------------------------------------------
    // #3416: the DB-configured OIDC callback's `users.email` derivation.
    //
    // This handler is a SECOND, independent OIDC implementation; the #3161 fix
    // for the same defect (#3119) only reached `services/oidc_service.rs`.
    // -----------------------------------------------------------------------

    #[test]
    fn oidc_provisioning_email_returns_the_claim_when_present() {
        let claims = serde_json::json!({ "sub": "guid-abc", "email": "alice@corp.com" });
        assert_eq!(
            oidc_provisioning_email(&claims, "email", "guid-abc"),
            "alice@corp.com"
        );
    }

    #[test]
    fn oidc_provisioning_email_honours_a_custom_email_claim() {
        let claims = serde_json::json!({ "sub": "guid-abc", "mail": "bob@corp.com" });
        assert_eq!(
            oidc_provisioning_email(&claims, "mail", "guid-abc"),
            "bob@corp.com"
        );
    }

    /// The defect itself. `""` is a single value and `users.email` is UNIQUE,
    /// so the old `.unwrap_or_default()` let exactly one claim-less user
    /// provision and broke every later one — a delayed, misattributed failure.
    #[test]
    fn oidc_provisioning_email_never_collapses_a_missing_claim_to_empty() {
        let one = serde_json::json!({ "sub": "guid-one" });
        let two = serde_json::json!({ "sub": "guid-two" });

        let email_one = oidc_provisioning_email(&one, "email", "guid-one");
        let email_two = oidc_provisioning_email(&two, "email", "guid-two");

        assert!(
            !email_one.is_empty() && !email_two.is_empty(),
            "a missing claim must never resolve to the empty string"
        );
        assert_ne!(
            email_one, email_two,
            "two claim-less users must get two addresses, or the second one \
             fails on the users_email_key UNIQUE constraint"
        );
        for email in [&email_one, &email_two] {
            assert!(
                email.ends_with(".invalid"),
                "synthetic addresses must be non-routable: {}",
                email
            );
            assert!(email.len() <= 255, "must fit users.email: {}", email);
        }
    }

    /// A blank claim collides exactly the way a missing one does, and some IdPs
    /// send it for machine identities.
    #[test]
    fn oidc_provisioning_email_treats_a_blank_claim_as_missing() {
        let blank = serde_json::json!({ "sub": "guid-abc", "email": "   " });
        let absent = serde_json::json!({ "sub": "guid-abc" });
        assert_eq!(
            oidc_provisioning_email(&blank, "email", "guid-abc"),
            oidc_provisioning_email(&absent, "email", "guid-abc")
        );
    }

    /// Re-login rewrites `users.email` from this value, so it must be a pure
    /// function of the subject — a per-login value would rewrite (or, on the
    /// provisioning path, duplicate) the account every time.
    #[test]
    fn oidc_provisioning_email_is_stable_for_one_subject() {
        let claims = serde_json::json!({ "sub": "guid-abc" });
        assert_eq!(
            oidc_provisioning_email(&claims, "email", "guid-abc"),
            oidc_provisioning_email(&claims, "email", "guid-abc")
        );
    }

    #[test]
    fn test_claim_name_null_value_uses_default() {
        let attr = serde_json::json!({ "groups_claim": null });
        assert_eq!(
            resolve_oidc_claim_name(&attr, "groups_claim", "groups"),
            "groups"
        );
    }

    #[test]
    fn test_claim_name_non_string_uses_default() {
        let attr = serde_json::json!({ "groups_claim": 123 });
        assert_eq!(
            resolve_oidc_claim_name(&attr, "groups_claim", "groups"),
            "groups"
        );
    }

    #[test]
    fn test_claim_name_null_mapping_uses_default() {
        let attr = serde_json::Value::Null;
        assert_eq!(
            resolve_oidc_claim_name(&attr, "groups_claim", "groups"),
            "groups"
        );
    }

    // -----------------------------------------------------------------------
    // extract_oidc_groups
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_groups_standard() {
        let claims = serde_json::json!({
            "groups": ["admin", "developers", "users"]
        });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert_eq!(groups, vec!["admin", "developers", "users"]);
    }

    #[test]
    fn test_extract_groups_custom_claim() {
        let claims = serde_json::json!({
            "roles": ["manager", "viewer"]
        });
        let groups = extract_oidc_groups(&claims, &["roles"]);
        assert_eq!(groups, vec!["manager", "viewer"]);
    }

    #[test]
    fn test_extract_groups_missing_claim() {
        let claims = serde_json::json!({ "sub": "user-123" });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert!(groups.is_empty());
    }

    #[test]
    fn test_extract_groups_empty_array() {
        let claims = serde_json::json!({ "groups": [] });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert!(groups.is_empty());
    }

    #[test]
    fn test_extract_groups_single_string_claim() {
        // Some IdPs emit a lone group as a bare string, not a 1-element array.
        // This must sync as a single group, not be dropped (#2781).
        let claims = serde_json::json!({ "groups": "admin" });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert_eq!(groups, vec!["admin"]);
    }

    #[test]
    fn test_extract_groups_comma_delimited_string() {
        let claims = serde_json::json!({ "groups": "admin,developers,users" });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert_eq!(groups, vec!["admin", "developers", "users"]);
    }

    #[test]
    fn test_extract_groups_space_delimited_string() {
        let claims = serde_json::json!({ "groups": "admin developers users" });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert_eq!(groups, vec!["admin", "developers", "users"]);
    }

    #[test]
    fn test_extract_groups_delimited_string_trims_and_drops_blanks() {
        // Mixed delimiters + stray whitespace must not yield empty entries.
        let claims = serde_json::json!({ "groups": " admin, ,developers;  users " });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert_eq!(groups, vec!["admin", "developers", "users"]);
    }

    #[test]
    fn test_extract_groups_array_trims_whitespace() {
        let claims = serde_json::json!({ "groups": [" admin ", "developers", "  "] });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert_eq!(groups, vec!["admin", "developers"]);
    }

    #[test]
    fn test_extract_groups_non_string_scalar_claim() {
        // A numeric/boolean claim is still not a valid groups value.
        let claims = serde_json::json!({ "groups": 42 });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert!(groups.is_empty());
    }

    #[test]
    fn test_extract_groups_mixed_types_in_array() {
        let claims = serde_json::json!({
            "groups": ["admin", 42, "users", null, true]
        });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        // Only string values are extracted
        assert_eq!(groups, vec!["admin", "users"]);
    }

    #[test]
    fn test_extract_groups_null_claim() {
        let claims = serde_json::json!({ "groups": null });
        let groups = extract_oidc_groups(&claims, &["groups"]);
        assert!(groups.is_empty());
    }

    // -----------------------------------------------------------------------
    // oidc_groups_claim_candidates (multi-name resolution, #2831)
    // -----------------------------------------------------------------------

    #[test]
    fn test_candidates_explicit_pins_single_claim() {
        let attr = serde_json::json!({ "groups_claim": "roles" });
        assert_eq!(oidc_groups_claim_candidates(&attr), vec!["roles"]);
    }

    #[test]
    fn test_candidates_absent_uses_default_order() {
        let attr = serde_json::json!({});
        assert_eq!(
            oidc_groups_claim_candidates(&attr),
            vec!["groups", "groups_direct", "roles"]
        );
    }

    #[test]
    fn test_candidates_empty_string_uses_default_order() {
        let attr = serde_json::json!({ "groups_claim": "" });
        assert_eq!(
            oidc_groups_claim_candidates(&attr),
            vec!["groups", "groups_direct", "roles"]
        );
    }

    #[test]
    fn test_candidates_whitespace_only_uses_default_order() {
        let attr = serde_json::json!({ "groups_claim": "   " });
        assert_eq!(
            oidc_groups_claim_candidates(&attr),
            vec!["groups", "groups_direct", "roles"]
        );
    }

    #[test]
    fn test_candidates_non_string_uses_default_order() {
        let attr = serde_json::json!({ "groups_claim": 42 });
        assert_eq!(
            oidc_groups_claim_candidates(&attr),
            vec!["groups", "groups_direct", "roles"]
        );
    }

    // -----------------------------------------------------------------------
    // extract_oidc_groups candidate-slice resolution (#2831)
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_groups_first_non_empty_candidate_wins() {
        // `groups` absent/empty, `groups_direct` populated → groups_direct wins.
        let claims = serde_json::json!({
            "groups": [],
            "groups_direct": ["platform", "platform/backend"],
        });
        let groups = extract_oidc_groups(&claims, &["groups", "groups_direct", "roles"]);
        assert_eq!(groups, vec!["platform", "platform/backend"]);
    }

    #[test]
    fn test_extract_groups_precedence_groups_over_direct() {
        // Both present → first candidate (`groups`) wins deterministically.
        let claims = serde_json::json!({
            "groups": ["from-groups"],
            "groups_direct": ["from-direct"],
        });
        let groups = extract_oidc_groups(&claims, &["groups", "groups_direct", "roles"]);
        assert_eq!(groups, vec!["from-groups"]);
    }

    #[test]
    fn test_extract_groups_all_candidates_empty() {
        let claims = serde_json::json!({ "sub": "u1" });
        let groups = extract_oidc_groups(&claims, &["groups", "groups_direct", "roles"]);
        assert!(groups.is_empty());
    }

    #[test]
    fn test_extract_groups_gitlab_paths_preserved_verbatim() {
        // GitLab full paths must not be split, lowercased, or trimmed of slashes.
        let claims = serde_json::json!({
            "groups_direct": ["Platform", "platform/backend", "infra/backend"],
        });
        let groups = extract_oidc_groups(&claims, &["groups", "groups_direct", "roles"]);
        assert_eq!(
            groups,
            vec!["Platform", "platform/backend", "infra/backend"]
        );
    }

    #[test]
    fn test_extract_groups_third_candidate_roles_fallback() {
        let claims = serde_json::json!({ "roles": ["role-team"] });
        let groups = extract_oidc_groups(&claims, &["groups", "groups_direct", "roles"]);
        assert_eq!(groups, vec!["role-team"]);
    }

    // -----------------------------------------------------------------------
    // merge_group_sets (id_token + userinfo union, #2831)
    // -----------------------------------------------------------------------

    #[test]
    fn test_merge_group_sets_userinfo_empty_is_id_token_verbatim() {
        let merged = merge_group_sets(
            vec!["platform".to_string(), "platform/backend".to_string()],
            vec![],
        );
        assert_eq!(merged, vec!["platform", "platform/backend"]);
    }

    #[test]
    fn test_merge_group_sets_id_token_empty_is_userinfo_verbatim() {
        let merged = merge_group_sets(vec![], vec!["platform".to_string()]);
        assert_eq!(merged, vec!["platform"]);
    }

    #[test]
    fn test_merge_group_sets_union_dedup_id_token_first() {
        // bob: id_token direct = [platform]; userinfo effective =
        // [platform, platform/backend] → union with the inherited subgroup,
        // deduped, id_token order first.
        let merged = merge_group_sets(
            vec!["platform".to_string()],
            vec!["platform".to_string(), "platform/backend".to_string()],
        );
        assert_eq!(merged, vec!["platform", "platform/backend"]);
    }

    #[test]
    fn test_merge_group_sets_paths_verbatim_case_sensitive() {
        // Exact-string dedup: differing case is NOT collapsed.
        let merged = merge_group_sets(vec!["Platform".to_string()], vec!["platform".to_string()]);
        assert_eq!(merged, vec!["Platform", "platform"]);
    }

    #[test]
    fn test_merge_group_sets_both_empty() {
        let merged = merge_group_sets(vec![], vec![]);
        assert!(merged.is_empty());
    }

    // -----------------------------------------------------------------------
    // userinfo_groups_enabled toggle (#2831)
    // -----------------------------------------------------------------------

    #[test]
    fn test_userinfo_groups_enabled_default_on() {
        assert!(userinfo_groups_enabled(&serde_json::json!({})));
    }

    #[test]
    fn test_userinfo_groups_enabled_opt_out() {
        assert!(!userinfo_groups_enabled(
            &serde_json::json!({ "fetch_userinfo_groups": false })
        ));
    }

    #[test]
    fn test_userinfo_groups_enabled_explicit_true() {
        assert!(userinfo_groups_enabled(
            &serde_json::json!({ "fetch_userinfo_groups": true })
        ));
    }

    #[test]
    fn test_userinfo_groups_enabled_non_bool_defaults_on() {
        assert!(userinfo_groups_enabled(
            &serde_json::json!({ "fetch_userinfo_groups": "yes" })
        ));
    }

    /// The client secret stays on the token endpoint's origin, also on a 307
    /// or 308, which repeat the form body.
    #[tokio::test]
    async fn test_token_request_does_not_follow_a_redirect_to_another_origin() {
        use crate::api::handlers::test_db_helpers as tdh;

        let (idp, _allowlisted) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&idp);
        for status in [307, 308] {
            let (moved, renamed) = (format!("/moved-{status}"), format!("/renamed-{status}"));
            let other = tdh::mount_redirects(&idp, status, &moved, &renamed, "/token").await;
            for server in [&idp, &other] {
                wiremock::Mock::given(wiremock::matchers::path("/token"))
                    .respond_with(
                        wiremock::ResponseTemplate::new(200)
                            .set_body_json(serde_json::json!({"id_token": "t"})),
                    )
                    .mount(server)
                    .await;
            }
            let form = [("client_id", "ak"), ("client_secret", "s3cret")];
            let refused = request_oidc_tokens(&format!("{}{moved}", idp.uri()), &form).await;
            let followed = request_oidc_tokens(&format!("{}{renamed}", idp.uri()), &form).await;

            let at_other = other.received_requests().await.unwrap_or_default();
            assert!(
                at_other.is_empty(),
                "{status} repeated the form: {at_other:?}"
            );
            assert!(refused.is_err(), "{status}: {refused:?}");
            assert_eq!(
                followed.expect("control: a redirect on the same origin")["id_token"],
                "t"
            );
        }
        let sent = idp.received_requests().await.unwrap_or_default();
        assert_eq!(
            sent.iter()
                .filter(|r| r.url.path() == "/token"
                    && String::from_utf8_lossy(&r.body).contains("client_secret=s3cret"))
                .count(),
            2,
            "control: the same origin gets the form again"
        );
    }

    // -----------------------------------------------------------------------
    // fetch_userinfo_groups NON-FATAL contract (#2831)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_fetch_userinfo_groups_no_access_token_is_empty() {
        // No access_token ⇒ empty Vec, never a panic/error (login must survive
        // a missing token). No network is touched on this branch.
        let client = crate::services::http_client::sso_client();
        let groups = fetch_userinfo_groups(
            &client,
            "https://idp.example.com/oauth/userinfo",
            None,
            &["groups", "groups_direct", "roles"],
        )
        .await;
        assert!(groups.is_empty());
    }

    // -----------------------------------------------------------------------
    // Nested object claims (existing test extended)
    // -----------------------------------------------------------------------

    #[test]
    fn test_decode_jwt_payload_with_nested_object() {
        let claims = serde_json::json!({
            "sub": "user-nested",
            "realm_access": {
                "roles": ["admin", "user"]
            }
        });
        let token = make_jwt(&claims);
        let result = decode_jwt_payload(&token).unwrap();
        let roles = result["realm_access"]["roles"].as_array().unwrap();
        assert_eq!(roles.len(), 2);
    }

    #[test]
    fn test_decode_jwt_payload_unicode_claims() {
        let claims = serde_json::json!({
            "sub": "user-unicode",
            "name": "Jean-Pierre Dupont"
        });
        let token = make_jwt(&claims);
        let result = decode_jwt_payload(&token).unwrap();
        assert_eq!(result["name"], "Jean-Pierre Dupont");
    }

    // --- validate_id_token logic coverage ---
    // The full function is async + needs HTTP, but we can test the sub-logic.

    #[test]
    fn test_algorithm_mapping_rs256() {
        use jsonwebtoken::Algorithm;
        let alg = jsonwebtoken::Algorithm::RS256;
        let mapped = match alg {
            jsonwebtoken::Algorithm::RS256 => Algorithm::RS256,
            jsonwebtoken::Algorithm::RS384 => Algorithm::RS384,
            jsonwebtoken::Algorithm::RS512 => Algorithm::RS512,
            jsonwebtoken::Algorithm::ES256 => Algorithm::ES256,
            jsonwebtoken::Algorithm::ES384 => Algorithm::ES384,
            jsonwebtoken::Algorithm::PS256 => Algorithm::PS256,
            jsonwebtoken::Algorithm::PS384 => Algorithm::PS384,
            jsonwebtoken::Algorithm::PS512 => Algorithm::PS512,
            _ => panic!("unsupported"),
        };
        assert_eq!(mapped, Algorithm::RS256);
    }

    #[test]
    fn test_algorithm_mapping_es256() {
        use jsonwebtoken::Algorithm;
        let alg = jsonwebtoken::Algorithm::ES256;
        let mapped = match alg {
            jsonwebtoken::Algorithm::RS256 => Algorithm::RS256,
            jsonwebtoken::Algorithm::ES256 => Algorithm::ES256,
            _ => panic!("unsupported"),
        };
        assert_eq!(mapped, Algorithm::ES256);
    }

    #[test]
    fn test_nonce_validation_match() {
        let claims = serde_json::json!({"nonce": "abc123"});
        let expected = "abc123";
        let token_nonce = claims["nonce"].as_str().unwrap();
        assert_eq!(token_nonce, expected);
    }

    #[test]
    fn test_nonce_validation_mismatch() {
        let claims = serde_json::json!({"nonce": "abc123"});
        let expected = "different";
        let token_nonce = claims["nonce"].as_str().unwrap();
        assert_ne!(token_nonce, expected);
    }

    #[test]
    fn test_nonce_validation_missing_claim() {
        let claims = serde_json::json!({"sub": "user"});
        assert!(claims["nonce"].as_str().is_none());
    }

    #[test]
    fn test_discovery_missing_jwks_uri() {
        let discovery = serde_json::json!({"issuer": "https://idp.example.com"});
        assert!(discovery["jwks_uri"].as_str().is_none());
    }

    #[test]
    fn test_discovery_with_jwks_uri() {
        let discovery = serde_json::json!({
            "jwks_uri": "https://idp.example.com/.well-known/jwks.json"
        });
        assert_eq!(
            discovery["jwks_uri"].as_str().unwrap(),
            "https://idp.example.com/.well-known/jwks.json"
        );
    }

    #[test]
    fn test_jwks_key_selection_by_kid() {
        let jwks = serde_json::json!({
            "keys": [
                {"kid": "key1", "kty": "RSA"},
                {"kid": "key2", "kty": "EC"}
            ]
        });
        let keys = jwks["keys"].as_array().unwrap();
        let target_kid = "key2";
        let found = keys.iter().find(|k| k["kid"].as_str() == Some(target_kid));
        assert!(found.is_some());
        assert_eq!(found.unwrap()["kty"].as_str().unwrap(), "EC");
    }

    #[test]
    fn test_jwks_key_fallback_first_key() {
        let jwks = serde_json::json!({
            "keys": [{"kty": "RSA", "n": "abc", "e": "AQAB"}]
        });
        let keys = jwks["keys"].as_array().unwrap();
        // No kid match, fall back to first
        let fallback = keys.first();
        assert!(fallback.is_some());
        assert_eq!(fallback.unwrap()["kty"].as_str().unwrap(), "RSA");
    }

    #[test]
    fn test_jwks_empty_keys_array() {
        let jwks = serde_json::json!({"keys": []});
        let keys = jwks["keys"].as_array().unwrap();
        assert!(keys.is_empty());
    }

    // --- decoding_key_from_jwk ---

    #[test]
    fn test_decoding_key_from_jwk_unsupported_type() {
        let jwk = serde_json::json!({"kty": "OKP"});
        let result = super::decoding_key_from_jwk(&jwk);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Unsupported JWK key type"));
    }

    #[test]
    fn test_decoding_key_from_jwk_rsa_missing_n() {
        let jwk = serde_json::json!({"kty": "RSA", "e": "AQAB"});
        let result = super::decoding_key_from_jwk(&jwk);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("modulus"));
    }

    #[test]
    fn test_decoding_key_from_jwk_rsa_missing_e() {
        let jwk = serde_json::json!({"kty": "RSA", "n": "abc"});
        let result = super::decoding_key_from_jwk(&jwk);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("exponent"));
    }

    #[test]
    fn test_decoding_key_from_jwk_ec_missing_x() {
        let jwk = serde_json::json!({"kty": "EC", "y": "abc"});
        let result = super::decoding_key_from_jwk(&jwk);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("x coordinate"));
    }

    #[test]
    fn test_decoding_key_from_jwk_ec_missing_y() {
        let jwk = serde_json::json!({"kty": "EC", "x": "abc"});
        let result = super::decoding_key_from_jwk(&jwk);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("y coordinate"));
    }

    #[test]
    fn test_decoding_key_from_jwk_empty_kty() {
        let jwk = serde_json::json!({"n": "abc"});
        let result = super::decoding_key_from_jwk(&jwk);
        assert!(result.is_err());
    }

    // The previous `select_jwk_key` (which returned a `DecodingKey` and
    // therefore eagerly rejected unsupported `kty` values like OKP) has been
    // replaced by `select_jwk` (which returns the raw JWK so the caller can
    // also inspect the modulus length before choosing the strict /
    // legacy-RSA path). The new `select_jwk` is covered by the legacy_rsa
    // submodule's `test_select_jwk_*` tests below; the OKP-rejection case
    // moved to `decoding_key_from_jwk`'s tests above. The empty-keys and
    // kid-not-found contracts are pinned by
    // `test_select_jwk_no_usable_returns_error` and
    // `test_select_jwk_kid_no_match_returns_auth_error`.

    // -----------------------------------------------------------------------
    // ExchangeCodeRequest — NUL in `code` (#3713)
    // -----------------------------------------------------------------------

    /// `code` is bound into `DELETE FROM sso_exchange_codes WHERE code = $1`
    /// on a route that needs no credential, and Postgres rejects a `\0` at
    /// the wire protocol, so a NUL in it was an anonymous 500 where the same
    /// request without it is a 401. The field refuses one at deserialization
    /// — the `Json` extractor's ordinary 400 VALIDATION_ERROR envelope, before
    /// the handler and before the pool checkout. Router-level and DB-backed
    /// (no-op without `DATABASE_URL`) because the counterfactual *is* the
    /// query: with the hook removed this answers 500.
    /// #4676: a rejected SSO step is counted in
    /// `ak_auth_failures_total{surface="sso"}`: an unknown exchange code and
    /// an unknown callback `state` are `invalid_token`. A request refused as
    /// malformed (a NUL in the code) is not an auth failure.
    #[test]
    fn rejected_sso_steps_are_counted_4676() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::metrics_service::capture_counters_async;
        let (ran, counted) = capture_counters_async(|| async {
            let Some(pool) = tdh::try_pool().await else {
                return false;
            };
            let dir = std::env::temp_dir().join(format!("ph-4676-{}", uuid::Uuid::new_v4()));
            let state = tdh::build_state(pool, dir.to_string_lossy().as_ref());
            let app = tdh::router_anon(super::router(), state);
            let exchange = |body: String| {
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/exchange")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap()
            };
            let (status, _) = tdh::send(
                app.clone(),
                exchange(format!("{{\"code\":\"ph-4676-{}\"}}", uuid::Uuid::new_v4())),
            )
            .await;
            assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
            let (status, _) =
                tdh::send(app.clone(), exchange("{\"code\":\"a\\u0000b\"}".into())).await;
            assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
            let callback = axum::http::Request::builder()
                .uri(format!(
                    "/oidc/callback?code=c&state=ph-4676-{}",
                    uuid::Uuid::new_v4()
                ))
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, _) = tdh::send(app, callback).await;
            assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
            true
        });
        if !ran {
            return;
        }
        assert_eq!(
            counted.get(
                "ak_auth_failures_total",
                &[("surface", "sso"), ("reason", "invalid_token")]
            ),
            2
        );
        assert_eq!(counted.get("ak_auth_failures_total", &[]), 2);
    }

    #[tokio::test]
    async fn exchange_code_rejects_a_nul_in_code_before_the_query() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("ph-3713-{}", uuid::Uuid::new_v4()));
        let state = tdh::build_state(pool, dir.to_string_lossy().as_ref());
        let app = tdh::router_anon(super::router(), state);

        fn post(body: String) -> axum::http::Request<axum::body::Body> {
            axum::http::Request::builder()
                .method("POST")
                .uri("/exchange")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap()
        }

        let (status, body) = tdh::send(app.clone(), post("{\"code\":\"a\\u0000b\"}".into())).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "a NUL in `code` must be refused before the query (#3713), got {status} {}",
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

        // Control: the same request without the NUL reaches the query and
        // gets the unknown-code answer, unchanged.
        let unknown = format!("{{\"code\":\"ph-3713-{}\"}}", uuid::Uuid::new_v4());
        let (status, body) = tdh::send(app, post(unknown)).await;
        assert_eq!(
            status,
            axum::http::StatusCode::UNAUTHORIZED,
            "an unknown code without a NUL must keep its 401, got {status} {}",
            String::from_utf8_lossy(&body)
        );
    }

    // =======================================================================
    // DB-backed tests for sync_oidc_groups_to_local_groups (issue #1094).
    //
    // These opt into a real Postgres via test_db_helpers::try_pool(): when
    // DATABASE_URL is unset they no-op so `cargo test --lib` stays usable
    // without a database. The coverage CI job provisions Postgres and runs
    // migrations, so the group-reconciliation paths are exercised there.
    // =======================================================================

    /// #5484: `complete_federated_login` (the end of the OIDC callback and
    /// the SAML ACS) stops a TOTP-enrolled account at the TOTP step: no
    /// session cookies on the redirect, and `POST /exchange` answers with the
    /// challenge and no cookies. An account without TOTP gets its session as
    /// before.
    mod federated_totp_5484 {
        use super::super::{complete_federated_login, router, FederatedHandoff};
        use crate::api::handlers::sso_binding;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_service::AuthService;
        use axum::http::{Request, StatusCode};
        use std::sync::Arc;
        use uuid::Uuid;

        async fn seed(pool: &sqlx::PgPool, totp: bool) -> crate::models::user::User {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO users (id, username, email, auth_provider, external_id, \
                 is_admin, is_active, totp_enabled, totp_secret) \
                 VALUES ($1, $2, $3, 'oidc', $4, false, true, $5, $6)",
            )
            .bind(id)
            .bind(format!("fed-5484-{}", id.simple()))
            .bind(format!("fed-5484-{}@test.local", id.simple()))
            .bind(format!("sub-{}", id.simple()))
            .bind(totp)
            .bind(totp.then_some("JBSWY3DPEHPK3PXP"))
            .execute(pool)
            .await
            .expect("seed user");
            sqlx::query_as("SELECT * FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("load user")
        }

        #[tokio::test]
        async fn complete_federated_login_challenges_a_totp_account() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("fed-5484-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));

            // The browser that started the login (#5486).
            let (cookie_name, binding) =
                sso_binding::binding_cookie(&state.config.jwt_secret, "state-5484");
            let cookie = format!("{cookie_name}={binding}");

            let mut results = Vec::new();
            for totp in [false, true] {
                let user = seed(&pool, totp).await;
                let tokens = svc.generate_tokens(&user).expect("tokens");
                let resp = complete_federated_login(
                    &state,
                    &svc,
                    &user,
                    &tokens,
                    "oidc",
                    &binding,
                    FederatedHandoff::Callback {
                        client_is_https: false,
                    },
                )
                .await
                .expect("completion");
                let status = resp.status();
                let cookies = resp.headers().get_all("set-cookie").iter().count();
                let location = resp.headers()["location"].to_str().unwrap().to_string();
                let code = urlencoding::decode(location.strip_prefix("/callback?code=").unwrap())
                    .unwrap()
                    .into_owned();
                let (ex_status, ex_body, ex_headers) = tdh::send_with_headers(
                    router().with_state(state.clone()),
                    Request::builder()
                        .method("POST")
                        .uri("/exchange")
                        .header("content-type", "application/json")
                        .header("cookie", &cookie)
                        .body(axum::body::Body::from(
                            serde_json::json!({ "code": code }).to_string(),
                        ))
                        .unwrap(),
                )
                .await;
                let body: serde_json::Value = serde_json::from_slice(&ex_body).unwrap();
                let ex_cookies = ex_headers.get_all("set-cookie").iter().count();
                let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(user.id)
                    .execute(&pool)
                    .await;
                results.push((user.id, status, cookies, ex_status, ex_cookies, body));
            }

            let (_, status, cookies, ex_status, ex_cookies, body) = &results[0];
            assert_eq!(*status, StatusCode::TEMPORARY_REDIRECT, "control");
            assert!(*cookies > 0, "control sets session cookies");
            assert_eq!(*ex_status, StatusCode::OK);
            assert!(*ex_cookies > 0);
            assert!(body.get("totp_required").is_none(), "{body}");
            assert!(body["access_token"].as_str().is_some_and(|t| !t.is_empty()));

            let (user_id, status, cookies, ex_status, ex_cookies, body) = &results[1];
            assert_eq!(*status, StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(*cookies, 0, "no session before the second factor");
            assert_eq!(*ex_status, StatusCode::OK, "{body}");
            assert_eq!(*ex_cookies, 0);
            assert_eq!(body["totp_required"], true, "{body}");
            assert_eq!(body["access_token"], "");
            assert_eq!(body["refresh_token"], "");
            let claims = svc
                .validate_totp_pending_token(body["totp_token"].as_str().expect("totp_token"))
                .expect("pending token");
            assert_eq!(claims.sub, *user_id);
        }

        /// #5486: from the SAML ACS (a cross-site POST) neither outcome sets
        /// a session. A TOTP account is sent (303) straight to `/callback`;
        /// any other account to the same-site `/complete` step, which checks
        /// the binding cookie. Both codes are bound to the starting browser.
        #[tokio::test]
        async fn complete_federated_login_from_the_saml_acs_sets_no_session_5486() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("fed-5486-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
            let (cookie_name, binding) =
                sso_binding::binding_cookie(&state.config.jwt_secret, "request-5486");
            let cookie = format!("{cookie_name}={binding}");

            for (totp, prefix) in [
                (false, "/api/v1/auth/sso/complete?code="),
                (true, "/callback?code="),
            ] {
                let user = seed(&pool, totp).await;
                let tokens = svc.generate_tokens(&user).expect("tokens");
                let resp = complete_federated_login(
                    &state,
                    &svc,
                    &user,
                    &tokens,
                    "saml",
                    &binding,
                    FederatedHandoff::SamlComplete,
                )
                .await
                .expect("completion");
                let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(user.id)
                    .execute(&pool)
                    .await;
                assert_eq!(resp.status(), StatusCode::SEE_OTHER, "totp={totp}");
                assert_eq!(resp.headers().get_all("set-cookie").iter().count(), 0);
                let location = resp.headers()["location"].to_str().unwrap();
                let code = urlencoding::decode(
                    location
                        .strip_prefix(prefix)
                        .unwrap_or_else(|| panic!("totp={totp}: unexpected location {location}")),
                )
                .unwrap()
                .into_owned();

                let mut with_cookie = axum::http::HeaderMap::new();
                with_cookie.insert("cookie", cookie.parse().unwrap());
                assert!(sso_binding::require_exchange_binding(
                    &with_cookie,
                    &state.config.jwt_secret,
                    &code
                )
                .is_ok());
                assert!(sso_binding::require_exchange_binding(
                    &axum::http::HeaderMap::new(),
                    &state.config.jwt_secret,
                    &code
                )
                .is_err());
            }
        }

        /// #5486: a command-line login (`client=cli`) ends in the browser on a
        /// plain-text page with the exchange code, sets no cookies there, and
        /// the code is redeemable only with the client's binding cookie. Both
        /// the TOTP and the non-TOTP outcome.
        #[tokio::test]
        #[allow(clippy::disallowed_methods)] // streaming-invariant: test exempt — buffering a small text body in a test assertion is not an artifact path (#1608)
        async fn complete_federated_login_for_a_cli_login_only_shows_the_code_5486() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("fed-5486c-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
            let cli_state = format!("{}abc", sso_binding::CLI_OIDC_STATE_PREFIX);
            let (cookie_name, binding) =
                sso_binding::binding_cookie(&state.config.jwt_secret, &cli_state);
            let cookie = format!("{cookie_name}={binding}");

            for totp in [false, true] {
                let user = seed(&pool, totp).await;
                let tokens = svc.generate_tokens(&user).expect("tokens");
                let (status, body, headers) = {
                    let resp = complete_federated_login(
                        &state,
                        &svc,
                        &user,
                        &tokens,
                        "oidc",
                        &binding,
                        FederatedHandoff::Cli,
                    )
                    .await
                    .expect("completion");
                    let status = resp.status();
                    let headers = resp.headers().clone();
                    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                        .await
                        .expect("body");
                    (status, String::from_utf8(body.to_vec()).unwrap(), headers)
                };
                let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(user.id)
                    .execute(&pool)
                    .await;
                assert_eq!(status, StatusCode::OK, "totp={totp}");
                assert_eq!(headers.get_all("set-cookie").iter().count(), 0);
                assert!(headers.get("location").is_none());
                assert!(headers["content-type"]
                    .to_str()
                    .unwrap()
                    .starts_with("text/plain"));
                assert_eq!(headers["cache-control"], "no-store");
                assert_eq!(headers["referrer-policy"], "no-referrer");
                let code = body
                    .split_whitespace()
                    .find(|w| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit()))
                    .unwrap_or_else(|| panic!("the page shows the code: {body}"))
                    .to_string();

                let mut with_cookie = axum::http::HeaderMap::new();
                with_cookie.insert("cookie", cookie.parse().unwrap());
                assert!(sso_binding::require_exchange_binding(
                    &with_cookie,
                    &state.config.jwt_secret,
                    &code
                )
                .is_ok());
                assert!(sso_binding::require_exchange_binding(
                    &axum::http::HeaderMap::new(),
                    &state.config.jwt_secret,
                    &code
                )
                .is_err());
            }
        }

        /// #5486: `GET /complete` (the SAML same-site step) sets the session
        /// only in the browser holding the binding cookie, never consumes the
        /// code, and never sets a TOTP-pending code as a session.
        #[tokio::test]
        async fn sso_complete_sets_the_session_only_in_the_starting_browser_5486() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("fed-5486s-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let secret = state.config.jwt_secret.clone();
            let (cookie_name, binding) = sso_binding::binding_cookie(&secret, "_id-5486s");
            let cookie = format!("{cookie_name}={binding}");
            let (other_name, other) = sso_binding::binding_cookie(&secret, "_id-other");
            let other = format!("{other_name}={other}");

            let get = |uri: String, cookie: Option<String>| {
                let app = router().with_state(state.clone());
                async move {
                    let mut req = Request::builder().method("GET").uri(uri);
                    if let Some(c) = cookie {
                        req = req.header("cookie", c);
                    }
                    tdh::send_with_headers(app, req.body(axum::body::Body::empty()).unwrap()).await
                }
            };

            // A session code.
            let code = sso_binding::mint_exchange_code(&secret, &binding);
            crate::services::auth_config_service::AuthConfigService::store_exchange_code(
                &pool,
                &code,
                "access-5486",
                "refresh-5486",
            )
            .await
            .expect("store code");
            let uri = format!("/complete?code={code}");
            for presented in [None, Some(other.clone())] {
                let (status, _, headers) = get(uri.clone(), presented.clone()).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{presented:?}");
                assert!(headers.get("set-cookie").is_none());
            }
            let (status, _, headers) = get(uri.clone(), Some(cookie.clone())).await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(headers["location"], format!("/callback?code={code}"));
            assert!(headers
                .get_all("set-cookie")
                .iter()
                .any(|c| c.to_str().unwrap().starts_with("ak_access_token=")));
            // Not consumed: the web UI still redeems it at `/exchange`.
            let (status, _, _) = get(uri, Some(cookie.clone())).await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);

            // A TOTP-pending code (#5484): no session, just the hand-off.
            let pending = sso_binding::mint_exchange_code(&secret, &binding);
            crate::services::auth_config_service::AuthConfigService::store_exchange_code(
                &pool,
                &pending,
                "pending-token-5486",
                "",
            )
            .await
            .expect("store pending code");
            let (status, _, headers) =
                get(format!("/complete?code={pending}"), Some(cookie.clone())).await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(headers["location"], format!("/callback?code={pending}"));
            assert!(headers.get("set-cookie").is_none());

            // An unknown (but well-bound) code.
            let unknown = sso_binding::mint_exchange_code(&secret, &binding);
            let (status, _, _) = get(format!("/complete?code={unknown}"), Some(cookie)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            for c in [&code, &pending] {
                let _ = sqlx::query("DELETE FROM sso_exchange_codes WHERE code = $1")
                    .bind(c)
                    .execute(&pool)
                    .await;
            }
        }

        /// #5486: an unknown `client` on either login URL is refused before
        /// anything is looked up or created.
        #[tokio::test]
        async fn login_refuses_an_unknown_client_5486() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("fed-5486q-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let id = Uuid::new_v4();
            for uri in [
                format!("/oidc/{id}/login?client=mobile"),
                format!("/saml/{id}/login?client=mobile"),
            ] {
                let (status, _) = tdh::send(
                    router().with_state(state.clone()),
                    Request::builder()
                        .method("GET")
                        .uri(&uri)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            }
        }
    }

    mod sync_db {
        use super::super::{
            extract_oidc_groups, sync_federated_groups_to_local_groups,
            sync_oidc_groups_to_local_groups,
        };
        use crate::api::handlers::test_db_helpers as db_helpers;
        use sqlx::PgPool;
        use uuid::Uuid;

        /// Insert a user with the local auth_provider and a random username.
        async fn make_user(pool: &PgPool) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active)
                VALUES ($1, $2, $3, 'unused', 'oidc', false, true)
                "#,
            )
            .bind(id)
            .bind(format!("oidc-sync-{}", id.as_simple()))
            .bind(format!("oidc-sync-{}@test.local", id.as_simple()))
            .execute(pool)
            .await
            .expect("insert user");
            id
        }

        async fn group_id_by_name(pool: &PgPool, name: &str) -> Option<Uuid> {
            let row: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM groups WHERE name = $1")
                .bind(name)
                .fetch_optional(pool)
                .await
                .expect("group lookup");
            row.map(|(id,)| id)
        }

        async fn user_is_in_group(pool: &PgPool, user_id: Uuid, group_id: Uuid) -> bool {
            let row: Option<(Uuid,)> = sqlx::query_as(
                "SELECT group_id FROM user_group_members WHERE user_id = $1 AND group_id = $2",
            )
            .bind(user_id)
            .bind(group_id)
            .fetch_optional(pool)
            .await
            .expect("membership lookup");
            row.is_some()
        }

        async fn group_external_source(pool: &PgPool, group_id: Uuid) -> Option<String> {
            let row: Option<(Option<String>,)> =
                sqlx::query_as("SELECT external_source FROM groups WHERE id = $1")
                    .bind(group_id)
                    .fetch_optional(pool)
                    .await
                    .expect("group source lookup");
            row.and_then(|(s,)| s)
        }

        /// Random group name with a UUID suffix so parallel tests do not
        /// collide on the UNIQUE constraint.
        fn rand_group_name(prefix: &str) -> String {
            format!("{prefix}-{}", Uuid::new_v4().as_simple())
        }

        async fn cleanup_groups(pool: &PgPool, ids: &[Uuid]) {
            for id in ids {
                let _ = sqlx::query("DELETE FROM user_group_members WHERE group_id = $1")
                    .bind(id)
                    .execute(pool)
                    .await;
                let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
                    .bind(id)
                    .execute(pool)
                    .await;
            }
        }

        async fn cleanup_user(pool: &PgPool, user_id: Uuid) {
            let _ = sqlx::query("DELETE FROM user_group_members WHERE user_id = $1")
                .bind(user_id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(pool)
                .await;
        }

        #[tokio::test]
        async fn test_sync_creates_groups_and_membership() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let g1 = rand_group_name("eng");
            let g2 = rand_group_name("ops");

            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                &[g1.clone(), g2.clone()],
            )
            .await
            .expect("sync");

            let g1_id = group_id_by_name(&pool, &g1).await.expect("g1 created");
            let g2_id = group_id_by_name(&pool, &g2).await.expect("g2 created");
            assert!(user_is_in_group(&pool, user_id, g1_id).await);
            assert!(user_is_in_group(&pool, user_id, g2_id).await);
            // Auto-created groups must be tagged with external_source = 'oidc'.
            assert_eq!(
                group_external_source(&pool, g1_id).await.as_deref(),
                Some("oidc")
            );
            assert_eq!(
                group_external_source(&pool, g2_id).await.as_deref(),
                Some("oidc")
            );

            cleanup_groups(&pool, &[g1_id, g2_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        /// End-to-end proof for #2781: an OIDC id_token whose groups claim is
        /// a delimited *string* (not an array) must still create + attach
        /// admin-visible groups. Before the extract fix this list was empty
        /// and no groups were created; the group lookups below would fail.
        #[tokio::test]
        async fn test_string_groups_claim_creates_admin_visible_groups() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let g1 = rand_group_name("eng");
            let g2 = rand_group_name("ops");

            // Simulate an IdP that emits the groups claim as a single
            // comma-delimited string rather than a JSON array.
            let claims = serde_json::json!({ "groups": format!("{g1},{g2}") });
            let groups = extract_oidc_groups(&claims, &["groups"]);
            assert_eq!(groups, vec![g1.clone(), g2.clone()]);

            sync_oidc_groups_to_local_groups(&pool, user_id, provider_id, &groups)
                .await
                .expect("sync");

            // The Groups admin list selects straight from `groups` with no
            // external_source filter, so a created+tagged row is admin-visible.
            let g1_id = group_id_by_name(&pool, &g1).await.expect("g1 created");
            let g2_id = group_id_by_name(&pool, &g2).await.expect("g2 created");
            assert!(user_is_in_group(&pool, user_id, g1_id).await);
            assert!(user_is_in_group(&pool, user_id, g2_id).await);
            assert_eq!(
                group_external_source(&pool, g1_id).await.as_deref(),
                Some("oidc")
            );

            cleanup_groups(&pool, &[g1_id, g2_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        #[tokio::test]
        async fn test_sync_skips_empty_and_whitespace_group_names() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let real = rand_group_name("real");

            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                &[
                    String::new(),
                    "   ".to_string(),
                    "\t".to_string(),
                    real.clone(),
                ],
            )
            .await
            .expect("sync");

            // Only the real group should exist.
            let real_id = group_id_by_name(&pool, &real).await.expect("real group");
            assert!(user_is_in_group(&pool, user_id, real_id).await);
            // Empty/whitespace names must not have produced groups.
            assert!(group_id_by_name(&pool, "").await.is_none());
            assert!(group_id_by_name(&pool, "   ").await.is_none());

            cleanup_groups(&pool, &[real_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        /// #2759 contract (flipped from the pre-hardening behaviour, which
        /// asserted the federated user WAS attached): a name collision with
        /// an operator-managed group (NULL external_source) must NOT grant
        /// membership in that group, and the group itself must be left
        /// untouched.
        #[tokio::test]
        async fn test_sync_never_attaches_federated_user_to_operator_managed_group() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let name = rand_group_name("operator");

            // Pre-create an operator-managed group (NULL external_source).
            let preexisting_id = Uuid::new_v4();
            sqlx::query("INSERT INTO groups (id, name, description) VALUES ($1, $2, $3)")
                .bind(preexisting_id)
                .bind(&name)
                .bind("operator-managed")
                .execute(&pool)
                .await
                .expect("create operator group");

            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                std::slice::from_ref(&name),
            )
            .await
            .expect("sync must not fail on the collision — it skips the group");

            // No duplicate group appears (UNIQUE(name)), the operator group
            // keeps its id and NULL source, and — the point of #2759 — the
            // federated user is NOT a member of it.
            let found_id = group_id_by_name(&pool, &name).await.expect("found");
            assert_eq!(found_id, preexisting_id);
            assert!(group_external_source(&pool, found_id).await.is_none());
            assert!(
                !user_is_in_group(&pool, user_id, found_id).await,
                "federated sync must not grant membership in an \
                 operator-managed group of the same name"
            );

            cleanup_groups(&pool, &[found_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        /// #2759 via the #2468 LDAP path: an AD `cn` from a low-privilege OU
        /// (mapped cn-only by the LDAP group sync) colliding with a
        /// privileged operator-managed local group must not grant that
        /// group's membership — while legitimate ldap-namespaced groups in
        /// the SAME sync still create and attach normally.
        #[tokio::test]
        async fn test_ldap_cn_collision_with_privileged_operator_group_is_refused() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let privileged = rand_group_name("developers");
            let legit = rand_group_name("ldap-contractors");

            let privileged_id = Uuid::new_v4();
            sqlx::query("INSERT INTO groups (id, name, description) VALUES ($1, $2, $3)")
                .bind(privileged_id)
                .bind(&privileged)
                .bind("operator-managed privileged group")
                .execute(&pool)
                .await
                .expect("create privileged group");

            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "ldap",
                &[privileged.clone(), legit.clone()],
            )
            .await
            .expect("sync succeeds; colliding name is skipped, not fatal");

            assert!(
                !user_is_in_group(&pool, user_id, privileged_id).await,
                "AD cn collision must not grant the operator-managed \
                 privileged group"
            );
            // The legitimate group from the same sync still works end to end.
            let legit_id = group_id_by_name(&pool, &legit).await.expect("legit group");
            assert!(user_is_in_group(&pool, user_id, legit_id).await);
            assert_eq!(
                group_external_source(&pool, legit_id).await.as_deref(),
                Some("ldap")
            );

            cleanup_groups(&pool, &[privileged_id, legit_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        /// #2759 cross-namespace variant: a group owned by a DIFFERENT
        /// source (or provider) is just as off-limits as an operator-managed
        /// one — an LDAP sync must not attach to an OIDC-owned group of the
        /// same name.
        #[tokio::test]
        async fn test_sync_never_attaches_to_foreign_source_group() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let name = rand_group_name("cross-src");

            // Group owned by an OIDC provider (same provider UUID to prove
            // the source participates in the namespace, not just the id).
            let oidc_group_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO groups (id, name, external_source, external_provider_id) \
                 VALUES ($1, $2, 'oidc', $3)",
            )
            .bind(oidc_group_id)
            .bind(&name)
            .bind(provider_id)
            .execute(&pool)
            .await
            .expect("create oidc-owned group");

            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "ldap",
                std::slice::from_ref(&name),
            )
            .await
            .expect("sync succeeds; foreign-source collision is skipped");

            assert!(
                !user_is_in_group(&pool, user_id, oidc_group_id).await,
                "LDAP sync must not attach to an OIDC-owned group of the same name"
            );
            assert_eq!(
                group_external_source(&pool, oidc_group_id).await.as_deref(),
                Some("oidc"),
                "foreign group's ownership tags must be untouched"
            );

            cleanup_groups(&pool, &[oidc_group_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        #[tokio::test]
        async fn test_sync_prunes_removed_oidc_groups_but_not_operator_groups() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let oidc_name_a = rand_group_name("oidc-a");
            let oidc_name_b = rand_group_name("oidc-b");
            let operator_name = rand_group_name("op-stable");

            // First sync seeds both OIDC groups + adds the user.
            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                &[oidc_name_a.clone(), oidc_name_b.clone()],
            )
            .await
            .expect("first sync");

            let a_id = group_id_by_name(&pool, &oidc_name_a).await.unwrap();
            let b_id = group_id_by_name(&pool, &oidc_name_b).await.unwrap();

            // Add the user to an operator-managed group (NULL external_source).
            let op_id = Uuid::new_v4();
            sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $2)")
                .bind(op_id)
                .bind(&operator_name)
                .execute(&pool)
                .await
                .expect("create op group");
            sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
                .bind(user_id)
                .bind(op_id)
                .execute(&pool)
                .await
                .expect("op membership");

            // Second sync drops oidc_name_b from the claim list. Expect a_id
            // membership to survive, b_id membership to be pruned, and the
            // operator-managed group membership to remain untouched.
            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                std::slice::from_ref(&oidc_name_a),
            )
            .await
            .expect("second sync");

            assert!(user_is_in_group(&pool, user_id, a_id).await);
            assert!(!user_is_in_group(&pool, user_id, b_id).await);
            assert!(
                user_is_in_group(&pool, user_id, op_id).await,
                "operator-managed membership must survive pruning"
            );

            cleanup_groups(&pool, &[a_id, b_id, op_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        #[tokio::test]
        async fn test_sync_scoped_to_provider_id() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_a = Uuid::new_v4();
            let provider_b = Uuid::new_v4();
            let shared_name = rand_group_name("shared");
            let provider_a_only = rand_group_name("pa-only");

            // Sync against provider_a creates a group tagged with provider_a.
            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_a,
                &[shared_name.clone(), provider_a_only.clone()],
            )
            .await
            .expect("sync A");
            let pa_only_id = group_id_by_name(&pool, &provider_a_only).await.unwrap();
            let shared_id = group_id_by_name(&pool, &shared_name).await.unwrap();

            // Now sync against provider_b with an empty claim list. This must
            // NOT prune the provider_a-owned groups: the DELETE is scoped to
            // external_provider_id = provider_b.
            sync_oidc_groups_to_local_groups(&pool, user_id, provider_b, &[])
                .await
                .expect("sync B empty");

            assert!(
                user_is_in_group(&pool, user_id, pa_only_id).await,
                "provider_a-owned membership must not be touched by a provider_b sync"
            );
            assert!(user_is_in_group(&pool, user_id, shared_id).await);

            cleanup_groups(&pool, &[pa_only_id, shared_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        #[tokio::test]
        async fn test_sync_empty_claim_list_is_clean_noop_on_first_run() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();

            // No memberships exist; empty claim list must commit cleanly.
            sync_oidc_groups_to_local_groups(&pool, user_id, provider_id, &[])
                .await
                .expect("sync empty");

            cleanup_user(&pool, user_id).await;
        }

        #[tokio::test]
        async fn test_sync_is_idempotent() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let name = rand_group_name("idem");

            // Run the same sync twice. Second run must not error on the
            // ON CONFLICT DO NOTHING path and must leave the same state.
            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                std::slice::from_ref(&name),
            )
            .await
            .expect("sync 1");
            sync_oidc_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                std::slice::from_ref(&name),
            )
            .await
            .expect("sync 2 (idempotent)");

            let gid = group_id_by_name(&pool, &name).await.unwrap();
            assert!(user_is_in_group(&pool, user_id, gid).await);
            cleanup_groups(&pool, &[gid]).await;
            cleanup_user(&pool, user_id).await;
        }

        // ===================================================================
        // SAML variant (#2333) — same reconciler via the "saml" source
        // wrapper. Mirrors the #1094 OIDC suite above; the isolation test is
        // the one that pins the NEW contract: the prune must be scoped by
        // external_source, not just provider id.
        // ===================================================================

        #[tokio::test]
        async fn test_saml_sync_creates_groups_tagged_saml_and_membership() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let g1 = rand_group_name("saml-eng");
            let g2 = rand_group_name("saml-ops");

            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "saml",
                &[g1.clone(), g2.clone()],
            )
            .await
            .expect("saml sync");

            let g1_id = group_id_by_name(&pool, &g1).await.expect("g1 created");
            let g2_id = group_id_by_name(&pool, &g2).await.expect("g2 created");
            assert!(user_is_in_group(&pool, user_id, g1_id).await);
            assert!(user_is_in_group(&pool, user_id, g2_id).await);
            // Auto-created groups must be tagged with external_source = 'saml'.
            assert_eq!(
                group_external_source(&pool, g1_id).await.as_deref(),
                Some("saml")
            );
            assert_eq!(
                group_external_source(&pool, g2_id).await.as_deref(),
                Some("saml")
            );

            cleanup_groups(&pool, &[g1_id, g2_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        // ===================================================================
        // LDAP variant (#2468) — same reconciler via the "ldap" source from
        // the ldap_login handler. Groups resolved from AD memberOf / group
        // search are auto-created tagged external_source = 'ldap' and stale
        // ldap-managed memberships are pruned on the next login.
        // ===================================================================

        #[tokio::test]
        async fn test_ldap_sync_creates_groups_tagged_ldap_and_prunes() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let devops = rand_group_name("ldap-devops");
            let qa = rand_group_name("ldap-qa");

            // First login: user is in both AD groups.
            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "ldap",
                &[devops.clone(), qa.clone()],
            )
            .await
            .expect("first ldap sync");

            let devops_id = group_id_by_name(&pool, &devops).await.expect("devops");
            let qa_id = group_id_by_name(&pool, &qa).await.expect("qa");
            assert!(user_is_in_group(&pool, user_id, devops_id).await);
            assert!(user_is_in_group(&pool, user_id, qa_id).await);
            assert_eq!(
                group_external_source(&pool, devops_id).await.as_deref(),
                Some("ldap")
            );

            // Second login: dropped from qa in AD -> membership pruned,
            // devops survives.
            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "ldap",
                std::slice::from_ref(&devops),
            )
            .await
            .expect("second ldap sync");
            assert!(user_is_in_group(&pool, user_id, devops_id).await);
            assert!(!user_is_in_group(&pool, user_id, qa_id).await);

            cleanup_groups(&pool, &[devops_id, qa_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        #[tokio::test]
        async fn test_saml_sync_prunes_removed_groups() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let eng = rand_group_name("saml-keep");
            let ops = rand_group_name("saml-drop");

            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "saml",
                &[eng.clone(), ops.clone()],
            )
            .await
            .expect("first saml sync");
            let eng_id = group_id_by_name(&pool, &eng).await.unwrap();
            let ops_id = group_id_by_name(&pool, &ops).await.unwrap();

            // Second sync drops `ops`: its membership must be pruned while
            // `eng` survives.
            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "saml",
                std::slice::from_ref(&eng),
            )
            .await
            .expect("second saml sync");

            assert!(user_is_in_group(&pool, user_id, eng_id).await);
            assert!(
                !user_is_in_group(&pool, user_id, ops_id).await,
                "membership in a group absent from the latest assertion must be pruned"
            );

            cleanup_groups(&pool, &[eng_id, ops_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        /// The #2333 isolation contract: a SAML sync must never strip
        /// membership in operator-managed groups (NULL external_source) NOR
        /// in OIDC-managed groups — even when the OIDC group carries the
        /// SAME provider UUID. This is what the `source` scoping in the
        /// shared reconciler's DELETE buys over provider-id scoping alone.
        #[tokio::test]
        async fn test_saml_sync_isolated_from_operator_and_oidc_memberships() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let saml_name = rand_group_name("saml-owned");

            // Operator-managed group (NULL external_source).
            let op_id = Uuid::new_v4();
            sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $2)")
                .bind(op_id)
                .bind(rand_group_name("op-managed"))
                .execute(&pool)
                .await
                .expect("create operator group");

            // OIDC-managed group tagged with the SAME provider UUID.
            let oidc_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO groups (id, name, external_source, external_provider_id) \
                 VALUES ($1, $2, 'oidc', $3)",
            )
            .bind(oidc_id)
            .bind(rand_group_name("oidc-managed"))
            .bind(provider_id)
            .execute(&pool)
            .await
            .expect("create oidc group");

            for gid in [op_id, oidc_id] {
                sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
                    .bind(user_id)
                    .bind(gid)
                    .execute(&pool)
                    .await
                    .expect("seed membership");
            }

            // A SAML sync that names NEITHER group must leave both intact.
            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "saml",
                std::slice::from_ref(&saml_name),
            )
            .await
            .expect("saml sync");

            assert!(
                user_is_in_group(&pool, user_id, op_id).await,
                "operator-managed membership must survive a SAML sync"
            );
            assert!(
                user_is_in_group(&pool, user_id, oidc_id).await,
                "OIDC-managed membership (same provider UUID) must survive a SAML sync"
            );

            let saml_id = group_id_by_name(&pool, &saml_name).await.unwrap();
            cleanup_groups(&pool, &[saml_id, op_id, oidc_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        /// Symmetric isolation: an OIDC sync must not strip SAML-managed
        /// memberships either (the pre-#2333 prune would have, had it been
        /// provider-scoped only).
        #[tokio::test]
        async fn test_oidc_sync_isolated_from_saml_memberships() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let saml_name = rand_group_name("saml-side");

            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "saml",
                std::slice::from_ref(&saml_name),
            )
            .await
            .expect("saml sync");
            let saml_id = group_id_by_name(&pool, &saml_name).await.unwrap();

            // An OIDC sync with an empty claim list on the SAME provider UUID
            // must not prune the SAML-managed membership.
            sync_oidc_groups_to_local_groups(&pool, user_id, provider_id, &[])
                .await
                .expect("oidc sync");

            assert!(
                user_is_in_group(&pool, user_id, saml_id).await,
                "SAML-managed membership must survive an OIDC sync on the same provider"
            );

            cleanup_groups(&pool, &[saml_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        #[tokio::test]
        async fn test_saml_sync_skips_empty_and_whitespace_group_names() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let real = rand_group_name("saml-real");

            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "saml",
                &[
                    String::new(),
                    "   ".to_string(),
                    "\t".to_string(),
                    real.clone(),
                ],
            )
            .await
            .expect("saml sync");

            let real_id = group_id_by_name(&pool, &real).await.expect("real group");
            assert!(user_is_in_group(&pool, user_id, real_id).await);
            assert!(group_id_by_name(&pool, "").await.is_none());
            assert!(group_id_by_name(&pool, "   ").await.is_none());

            cleanup_groups(&pool, &[real_id]).await;
            cleanup_user(&pool, user_id).await;
        }

        /// #2835 regression: a single group name longer than `groups.name`
        /// (VARCHAR(255)) used to abort the whole sync transaction with
        /// "value too long for type character varying(255)", so NONE of the
        /// user's groups synced — the legitimate id_token ones included. The
        /// oversized name must now be skipped and everything else must land.
        #[tokio::test]
        async fn test_oversized_group_name_does_not_drop_the_users_other_groups() {
            let Some(pool) = db_helpers::try_pool().await else {
                return;
            };
            let user_id = make_user(&pool).await;
            let provider_id = Uuid::new_v4();
            let before = rand_group_name("oidc-before");
            let after = rand_group_name("oidc-after");
            // Provider-controlled and far past the column width. Placed BETWEEN
            // two good names so a transaction abort would be unmistakable: the
            // pre-fix code lost `before` (rolled back) as well as `after`.
            let oversized = "x".repeat(super::MAX_GROUP_NAME_CHARS + 50);

            sync_federated_groups_to_local_groups(
                &pool,
                user_id,
                provider_id,
                "oidc",
                &[before.clone(), oversized.clone(), after.clone()],
            )
            .await
            .expect("sync must succeed despite one unusable group name");

            let before_id = group_id_by_name(&pool, &before)
                .await
                .expect("the group claimed before the bad one must still sync");
            let after_id = group_id_by_name(&pool, &after)
                .await
                .expect("the group claimed after the bad one must still sync");
            assert!(user_is_in_group(&pool, user_id, before_id).await);
            assert!(user_is_in_group(&pool, user_id, after_id).await);
            // The oversized name is skipped outright — no truncated row either,
            // which would silently create a group under a different identity.
            assert!(group_id_by_name(&pool, &oversized).await.is_none());
            assert!(
                group_id_by_name(&pool, &oversized[..super::MAX_GROUP_NAME_CHARS])
                    .await
                    .is_none()
            );

            cleanup_groups(&pool, &[before_id, after_id]).await;
            cleanup_user(&pool, user_id).await;
        }
    }

    // -----------------------------------------------------------------------
    // build_saml_acs_url (migration 139 — per-provider opt-in to absolute
    // ACS URLs for IdPs that reject the historical relative form)
    // -----------------------------------------------------------------------

    /// Regression: when the per-provider flag is OFF (the default and the
    /// pre-138 behaviour), the SP MUST keep emitting the historical relative
    /// ACS path. Any divergence here changes the AuthnRequest wire format on
    /// every existing SAML deployment and would break IdPs that have stored
    /// the relative path as the registered ACS.
    #[test]
    fn test_build_saml_acs_url_relative_when_flag_off() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let url = build_saml_acs_url(false, Some("https://pkg.sup-any.com"), &id.to_string());
        assert_eq!(
            url,
            "/api/v1/auth/sso/saml/00000000-0000-0000-0000-000000000001/acs"
        );
    }

    /// Regression: with the flag OFF, the result is invariant under the
    /// trusted base. Pins the zero-behavioural-change guarantee so a future
    /// refactor cannot quietly start mixing the resolved host into the
    /// relative form.
    #[test]
    fn test_build_saml_acs_url_relative_ignores_trusted_base_when_flag_off() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        let url_a = build_saml_acs_url(false, Some("https://pkg.sup-any.com"), &id.to_string());
        let url_b = build_saml_acs_url(false, Some("http://localhost:8080"), &id.to_string());
        let url_c = build_saml_acs_url(false, None, &id.to_string());
        assert_eq!(url_a, url_b);
        assert_eq!(url_b, url_c);
        assert!(url_a.starts_with('/'));
    }

    /// With the flag ON, the ACS URL is rebased onto the trusted base.
    #[test]
    fn test_build_saml_acs_url_absolute_uses_trusted_base() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-000000000003").unwrap();
        let url = build_saml_acs_url(true, Some("https://pkg.sup-any.com"), &id.to_string());
        assert_eq!(
            url,
            "https://pkg.sup-any.com/api/v1/auth/sso/saml/00000000-0000-0000-0000-000000000003/acs"
        );
    }

    /// Trailing slashes on the trusted base are dropped so there is exactly
    /// one `/` between the origin and the API path.
    #[test]
    fn test_build_saml_acs_url_absolute_trims_trailing_slash() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-000000000004").unwrap();
        let url = build_saml_acs_url(true, Some("https://pkg.sup-any.com/"), &id.to_string());
        assert_eq!(
            url,
            "https://pkg.sup-any.com/api/v1/auth/sso/saml/00000000-0000-0000-0000-000000000004/acs"
        );
        let url2 = build_saml_acs_url(true, Some("https://pkg.sup-any.com///"), &id.to_string());
        assert_eq!(
            url2,
            "https://pkg.sup-any.com/api/v1/auth/sso/saml/00000000-0000-0000-0000-000000000004/acs"
        );
    }

    /// Reverse-proxy subpath deployments: the trusted base may end with a
    /// non-root path. The ACS path is appended verbatim with one boundary
    /// slash.
    #[test]
    fn test_build_saml_acs_url_absolute_handles_subpath_base() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-000000000005").unwrap();
        let url = build_saml_acs_url(true, Some("https://example.com/ak"), &id.to_string());
        assert_eq!(
            url,
            "https://example.com/ak/api/v1/auth/sso/saml/00000000-0000-0000-0000-000000000005/acs"
        );
    }

    /// Security: with the flag ON but no trusted base configured
    /// (`AK_EXTERNAL_URL` unset), the helper must fail closed to the
    /// relative form rather than reach for anything spoofable. The relative
    /// form matches the pre-138 baseline and cannot steer the IdP toward
    /// an attacker origin. Reported during PR #2040 red-team review.
    #[test]
    fn test_build_saml_acs_url_absolute_falls_back_to_relative_when_no_trusted_base() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-000000000006").unwrap();
        let url = build_saml_acs_url(true, None, &id.to_string());
        assert_eq!(
            url, "/api/v1/auth/sso/saml/00000000-0000-0000-0000-000000000006/acs",
            "flag ON + no trusted base MUST fall back to the relative form; \
             anything else lets an attacker-controllable request header be \
             interpolated into the signed AuthnRequest"
        );
    }

    /// RED-TEAM regression (#2096 review): `build_saml_acs_url` takes only the
    /// *trusted* base (resolved from `AK_EXTERNAL_URL` via
    /// `trusted_external_url()`). There is deliberately no request-header
    /// parameter, so a spoofed `Host` / `X-Forwarded-Host` simply is not an
    /// input and cannot change the emitted ACS. This pins that the emitted
    /// host is always the trusted one, on both flag states, and that an
    /// attacker-shaped string never appears unless it *is* the configured
    /// trusted base.
    #[test]
    fn test_build_saml_acs_url_uses_trusted_base_only_never_spoofable_host() {
        let id = Uuid::parse_str("00000000-0000-0000-0000-000000000009").unwrap();
        let trusted = "https://pkg.trusted.example";

        // Flag ON: the only host that can appear is the trusted base.
        let on = build_saml_acs_url(true, Some(trusted), &id.to_string());
        assert_eq!(
            on,
            "https://pkg.trusted.example/api/v1/auth/sso/saml/\
             00000000-0000-0000-0000-000000000009/acs"
        );
        assert!(!on.contains("attacker"));

        // Flag OFF: no host is emitted at all — a spoofed header has nothing
        // to attach to.
        let off = build_saml_acs_url(false, Some(trusted), &id.to_string());
        assert!(off.starts_with('/'));
        assert!(!off.contains("pkg.trusted.example"));
    }

    // -----------------------------------------------------------------------
    // OIDC legacy RSA-1024 fallback (migration 144)
    // -----------------------------------------------------------------------

    mod legacy_rsa {
        use super::*;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use rsa::pkcs1v15::SigningKey;
        use rsa::signature::SignatureEncoding;
        use rsa::signature::Signer;
        use rsa::traits::PublicKeyParts;
        use rsa::{RsaPrivateKey, RsaPublicKey};
        use serde_json::json;
        use std::sync::OnceLock;

        /// Generate a 1024-bit RSA key once and share it across legacy-fallback
        /// tests; keygen at this size dominates the test wall clock when done
        /// per-test (~150ms on a current laptop), so cache it.
        fn shared_1024_rsa_key() -> &'static RsaPrivateKey {
            static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
            KEY.get_or_init(|| {
                let mut rng = rsa::rand_core::OsRng;
                RsaPrivateKey::new(&mut rng, 1024).expect("1024-bit RSA keygen")
            })
        }

        fn shared_2048_rsa_key() -> &'static RsaPrivateKey {
            static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
            KEY.get_or_init(|| {
                let mut rng = rsa::rand_core::OsRng;
                RsaPrivateKey::new(&mut rng, 2048).expect("2048-bit RSA keygen")
            })
        }

        /// Encode the JWK form (`{"kty":"RSA","n":...,"e":...}`) of a public
        /// RSA key, with `n` and `e` as RFC 7518-compliant base64url.
        fn jwk_for(pubkey: &RsaPublicKey) -> serde_json::Value {
            let n = URL_SAFE_NO_PAD.encode(pubkey.n().to_bytes_be());
            let e = URL_SAFE_NO_PAD.encode(pubkey.e().to_bytes_be());
            json!({"kty": "RSA", "n": n, "e": e})
        }

        /// Build a JWT `header.payload.signature` triple signed by the given
        /// private key with the requested algorithm. Used to mint fixtures
        /// for the legacy fallback path; the production path never signs,
        /// only verifies.
        fn sign_jwt(
            priv_key: &RsaPrivateKey,
            alg: jsonwebtoken::Algorithm,
            payload: &serde_json::Value,
        ) -> String {
            let alg_str = match alg {
                jsonwebtoken::Algorithm::RS256 => "RS256",
                jsonwebtoken::Algorithm::RS384 => "RS384",
                jsonwebtoken::Algorithm::RS512 => "RS512",
                other => panic!("test fixture only signs RS256/384/512, got {other:?}"),
            };
            let header = json!({"alg": alg_str, "typ": "JWT"});
            let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
            let signing_input = format!("{h_b64}.{p_b64}");
            let sig_bytes = match alg {
                jsonwebtoken::Algorithm::RS256 => {
                    let sk = SigningKey::<sha2::Sha256>::new(priv_key.clone());
                    sk.sign(signing_input.as_bytes()).to_bytes()
                }
                jsonwebtoken::Algorithm::RS384 => {
                    let sk = SigningKey::<sha2::Sha384>::new(priv_key.clone());
                    sk.sign(signing_input.as_bytes()).to_bytes()
                }
                jsonwebtoken::Algorithm::RS512 => {
                    let sk = SigningKey::<sha2::Sha512>::new(priv_key.clone());
                    sk.sign(signing_input.as_bytes()).to_bytes()
                }
                _ => unreachable!(),
            };
            let s_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
            format!("{signing_input}.{s_b64}")
        }

        fn now_secs() -> i64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before UNIX epoch")
                .as_secs() as i64
        }

        fn well_formed_payload() -> serde_json::Value {
            let now = now_secs();
            json!({
                "iss": "https://idp.example.com",
                "aud": "client-abc",
                "sub": "user-1",
                "exp": now + 3600,
                "nbf": now - 60,
                "iat": now,
            })
        }

        // ------------------------------------------------------------------
        // rsa_modulus_bit_len
        // ------------------------------------------------------------------

        #[test]
        fn test_rsa_modulus_bit_len_reports_1024_for_1024_key() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let bits = super::super::rsa_modulus_bit_len(&jwk).unwrap();
            assert!(
                (1020..=1024).contains(&bits),
                "1024-bit key should report ~1024 bits, got {bits}"
            );
        }

        #[test]
        fn test_rsa_modulus_bit_len_reports_2048_for_2048_key() {
            let pk = shared_2048_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let bits = super::super::rsa_modulus_bit_len(&jwk).unwrap();
            assert!(
                (2044..=2048).contains(&bits),
                "2048-bit key should report ~2048 bits, got {bits}"
            );
        }

        #[test]
        fn test_rsa_modulus_bit_len_strips_leading_zero_byte() {
            // base64url-encode a 2048-bit modulus with one leading 0x00 byte
            // (some encoders include the BER sign byte). The bit length must
            // still report 2048, not 2056.
            let pk = shared_2048_rsa_key();
            let mut n_bytes = RsaPublicKey::from(pk).n().to_bytes_be();
            n_bytes.insert(0, 0u8);
            let e_bytes = RsaPublicKey::from(pk).e().to_bytes_be();
            let jwk = json!({
                "kty": "RSA",
                "n": URL_SAFE_NO_PAD.encode(&n_bytes),
                "e": URL_SAFE_NO_PAD.encode(&e_bytes),
            });
            let bits = super::super::rsa_modulus_bit_len(&jwk).unwrap();
            assert!(
                (2044..=2048).contains(&bits),
                "leading-zero-padded 2048-bit key should still report ~2048 bits, got {bits}"
            );
        }

        #[test]
        fn test_rsa_modulus_bit_len_non_rsa_returns_none() {
            let ec_jwk = json!({"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA"});
            assert!(super::super::rsa_modulus_bit_len(&ec_jwk).is_none());
        }

        #[test]
        fn test_rsa_modulus_bit_len_missing_n_returns_none() {
            let bad = json!({"kty": "RSA", "e": "AQAB"});
            assert!(super::super::rsa_modulus_bit_len(&bad).is_none());
        }

        // ------------------------------------------------------------------
        // select_jwk
        // ------------------------------------------------------------------

        #[test]
        fn test_select_jwk_by_kid_returns_matching() {
            let keys = vec![
                json!({"kty": "RSA", "kid": "A", "n": "x", "e": "y"}),
                json!({"kty": "RSA", "kid": "B", "n": "x", "e": "y"}),
            ];
            let jwk = super::super::select_jwk(&keys, Some("B"), None).unwrap();
            assert_eq!(jwk["kid"].as_str(), Some("B"));
        }

        #[test]
        fn test_select_jwk_kid_no_match_returns_auth_error() {
            let keys = vec![json!({"kty": "RSA", "kid": "A", "n": "x", "e": "y"})];
            let err = super::super::select_jwk(&keys, Some("Z"), None).unwrap_err();
            assert!(matches!(err, AppError::Authentication(_)));
        }

        #[test]
        fn test_select_jwk_no_kid_picks_first_usable() {
            let keys = vec![
                json!({"kty": "oct", "k": "secret"}),
                json!({"kty": "RSA", "n": "x", "e": "y"}),
            ];
            let jwk = super::super::select_jwk(&keys, None, None).unwrap();
            assert_eq!(jwk["kty"].as_str(), Some("RSA"));
        }

        /// Without a list the first usable key is taken even when a later
        /// one is published for the header's algorithm, as before #6810
        #[test]
        fn test_select_jwk_no_list_keeps_the_first_usable_6810() {
            let keys = vec![
                json!({"kty": "RSA", "n": "a", "e": "y"}),
                json!({"kty": "RSA", "alg": "RS256", "n": "b", "e": "y"}),
            ];
            let jwk = super::super::select_jwk(&keys, None, None).unwrap();
            assert_eq!(jwk["n"], json!("a"));
            let jwk = super::super::select_jwk(&keys, None, Some(jsonwebtoken::Algorithm::RS256))
                .unwrap();
            assert_eq!(jwk["n"], json!("b"));
        }

        /// The same key listed twice under one kid, for RS256 then PS256: a
        /// PS256 token under a list gets the PS256 entry
        #[test]
        fn test_select_jwk_kid_prefers_the_header_alg_6810() {
            let keys = vec![
                json!({"kty": "RSA", "kid": "k", "alg": "RS256", "n": "a", "e": "y"}),
                json!({"kty": "RSA", "kid": "k", "alg": "PS256", "n": "a", "e": "y"}),
                json!({"kty": "RSA", "kid": "other", "alg": "PS256", "n": "b", "e": "y"}),
            ];
            let pick = |prefer| super::super::select_jwk(&keys, Some("k"), prefer).unwrap();
            let jwk = pick(Some(jsonwebtoken::Algorithm::PS256));
            assert_eq!(
                (jwk["kid"].clone(), jwk["alg"].clone()),
                (json!("k"), json!("PS256"))
            );
            assert_eq!(pick(None)["alg"], json!("RS256"));
            assert_eq!(
                pick(Some(jsonwebtoken::Algorithm::ES256))["alg"],
                json!("RS256")
            );
        }

        #[test]
        fn test_select_jwk_no_kid_prefers_the_header_alg_6810() {
            let keys = vec![
                json!({"kty": "RSA", "alg": "RS256", "n": "a", "e": "y"}),
                json!({"kty": "RSA", "alg": "PS384", "n": "b", "e": "y"}),
                json!({"kty": "RSA", "n": "c", "e": "y"}),
            ];
            let pick = |alg| super::super::select_jwk(&keys, None, Some(alg)).unwrap()["n"].clone();
            assert_eq!(pick(jsonwebtoken::Algorithm::PS384), json!("b"));
            assert_eq!(pick(jsonwebtoken::Algorithm::RS256), json!("a"));
            assert_eq!(pick(jsonwebtoken::Algorithm::ES384), json!("a"));
        }

        #[test]
        fn test_select_jwk_no_usable_returns_error() {
            let keys = vec![json!({"kty": "oct", "k": "secret"})];
            assert!(super::super::select_jwk(&keys, None, None).is_err());
        }

        // ------------------------------------------------------------------
        // verify_id_token_with_legacy_rsa: the core fallback path. These
        // tests pin every required behaviour: alg whitelist, signature
        // verification, audience / issuer / expiry validation.
        // ------------------------------------------------------------------

        #[test]
        fn test_legacy_rsa_accepts_rs256_with_1024_bit_key() {
            let pk = shared_1024_rsa_key();
            let pubkey = RsaPublicKey::from(pk);
            let jwk = jwk_for(&pubkey);
            let payload = well_formed_payload();
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, &payload);
            let result = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::RS256,
                "client-abc",
                "https://idp.example.com",
            );
            let claims = result.expect("RS256 + 1024-bit RSA must verify when flag is on");
            assert_eq!(claims["sub"].as_str(), Some("user-1"));
        }

        #[test]
        fn test_legacy_rsa_accepts_rs384_with_1024_bit_key() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let payload = well_formed_payload();
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS384, &payload);
            let claims = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::RS384,
                "client-abc",
                "https://idp.example.com",
            )
            .expect("RS384 + 1024-bit RSA must verify");
            assert_eq!(claims["sub"].as_str(), Some("user-1"));
        }

        #[test]
        fn test_legacy_rsa_accepts_rs512_with_1024_bit_key() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let payload = well_formed_payload();
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS512, &payload);
            let claims = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::RS512,
                "client-abc",
                "https://idp.example.com",
            )
            .expect("RS512 + 1024-bit RSA must verify");
            assert_eq!(claims["sub"].as_str(), Some("user-1"));
        }

        #[test]
        fn test_legacy_rsa_rejects_es256_even_with_flag_on() {
            // The legacy path is RSA-PKCS#1-v1.5 only. EC must not engage it.
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, &well_formed_payload());
            let err = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::ES256,
                "client-abc",
                "https://idp.example.com",
            )
            .unwrap_err();
            match err {
                AppError::Authentication(m) => assert!(m.contains("RS256 / RS384 / RS512")),
                other => panic!("expected Authentication, got {other:?}"),
            }
        }

        #[test]
        fn test_legacy_rsa_rejects_ps256_even_with_flag_on() {
            // PSS padding is not relaxed by the legacy compat flag.
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, &well_formed_payload());
            let err = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::PS256,
                "client-abc",
                "https://idp.example.com",
            )
            .unwrap_err();
            assert!(matches!(err, AppError::Authentication(_)));
        }

        #[test]
        fn test_legacy_rsa_rejects_tampered_signature() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, &well_formed_payload());
            // Flip a bit in the signature segment.
            let mut parts: Vec<&str> = token.split('.').collect();
            let bad_sig = parts[2].chars().rev().collect::<String>();
            parts[2] = &bad_sig;
            let bad_token = parts.join(".");
            let err = super::super::verify_id_token_with_legacy_rsa(
                &bad_token,
                &jwk,
                jsonwebtoken::Algorithm::RS256,
                "client-abc",
                "https://idp.example.com",
            )
            .unwrap_err();
            assert!(matches!(err, AppError::Authentication(_)));
        }

        #[test]
        fn test_legacy_rsa_rejects_wrong_audience() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, &well_formed_payload());
            let err = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::RS256,
                "different-client",
                "https://idp.example.com",
            )
            .unwrap_err();
            assert!(matches!(err, AppError::Authentication(_)));
        }

        #[test]
        fn test_legacy_rsa_rejects_wrong_issuer() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, &well_formed_payload());
            let err = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::RS256,
                "client-abc",
                "https://other-idp.example.com",
            )
            .unwrap_err();
            assert!(matches!(err, AppError::Authentication(_)));
        }

        #[test]
        fn test_legacy_rsa_rejects_expired_token() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let expired_payload = json!({
                "iss": "https://idp.example.com",
                "aud": "client-abc",
                "sub": "user-1",
                "exp": 1_500_000_000_i64, // well in the past
                "iat": 1_499_999_000_i64,
            });
            let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, &expired_payload);
            let err = super::super::verify_id_token_with_legacy_rsa(
                &token,
                &jwk,
                jsonwebtoken::Algorithm::RS256,
                "client-abc",
                "https://idp.example.com",
            )
            .unwrap_err();
            assert!(matches!(err, AppError::Authentication(_)));
        }

        /// #5482: the strict (>= 2048-bit) path requires `iss` and `aud`
        /// rather than comparing them only when present.
        #[test]
        fn test_strict_id_token_requires_iss_and_aud_5482() {
            let pk = shared_2048_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let verify = |payload: &serde_json::Value| {
                let token = sign_jwt(pk, jsonwebtoken::Algorithm::RS256, payload);
                super::super::verify_id_token_strict(
                    &token,
                    &jwk,
                    jsonwebtoken::Algorithm::RS256,
                    "client-abc",
                    "https://idp.example.com",
                )
            };
            let mut no_aud = well_formed_payload();
            no_aud.as_object_mut().unwrap().remove("aud");
            let mut null_aud = well_formed_payload();
            null_aud["aud"] = json!(null);
            let mut numeric_aud = well_formed_payload();
            numeric_aud["aud"] = json!(42);
            let mut no_iss = well_formed_payload();
            no_iss.as_object_mut().unwrap().remove("iss");
            for (case, payload) in [
                ("no aud", no_aud),
                ("aud: null", null_aud),
                ("aud: 42", numeric_aud),
                ("no iss", no_iss),
            ] {
                let err = verify(&payload).expect_err(case);
                assert!(
                    matches!(&err, AppError::Authentication(m) if m.contains("Missing required claim")),
                    "{case}: {err:?}"
                );
            }
            let claims = verify(&well_formed_payload()).expect("well-formed token verifies");
            assert_eq!(claims["sub"].as_str(), Some("user-1"));
        }

        /// #5482: a blank `sub` is not a federated identity.
        #[test]
        fn test_oidc_subject_rejects_blank_or_missing_sub_5482() {
            for claims in [
                json!({"sub": ""}),
                json!({"sub": "   "}),
                json!({"sub": 7}),
                json!({}),
            ] {
                let err = super::super::oidc_subject(&claims).expect_err("blank sub");
                assert!(matches!(err, AppError::Authentication(_)), "{claims}");
            }
            assert_eq!(
                super::super::oidc_subject(&json!({"sub": "guid-1"})).unwrap(),
                "guid-1"
            );
        }

        #[test]
        fn test_require_enabled_provider_5482() {
            assert!(super::super::require_enabled_provider(true, "OIDC").is_ok());
            assert!(matches!(
                super::super::require_enabled_provider(false, "SAML"),
                Err(AppError::NotFound(_))
            ));
        }

        #[test]
        fn test_legacy_rsa_rejects_malformed_token() {
            let pk = shared_1024_rsa_key();
            let jwk = jwk_for(&RsaPublicKey::from(pk));
            let err = super::super::verify_id_token_with_legacy_rsa(
                "not.a.valid.jwt.segments",
                &jwk,
                jsonwebtoken::Algorithm::RS256,
                "client-abc",
                "https://idp.example.com",
            )
            .unwrap_err();
            assert!(matches!(err, AppError::Authentication(_)));
        }
    }

    /// #6810: `validate_id_token` and the OIDC callback against a stubbed
    /// IdP, refusing tokens outside the provider's `allowed_signing_algs`.
    mod signing_algs_6810 {
        use super::super::{
            oidc_callback_inner, validate_id_token, FederatedHandoff, IdTokenError, OidcBaseUrl,
            SigningAlgRefusal,
        };
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::error::AppError;
        use crate::services::auth_config_service::{AuthConfigService, CreateOidcConfigRequest};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use jsonwebtoken::Algorithm::{RS256, RS384};
        use rsa::pkcs8::EncodePrivateKey;
        use rsa::traits::PublicKeyParts;
        use serde_json::{json, Value};
        use std::sync::OnceLock;
        use uuid::Uuid;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const CLIENT_ID: &str = "client-6810";
        const KID: &str = "kid-6810";

        fn key() -> &'static rsa::RsaPrivateKey {
            static KEY: OnceLock<rsa::RsaPrivateKey> = OnceLock::new();
            KEY.get_or_init(|| {
                rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).expect("rsa keygen")
            })
        }

        /// The JWKS publishing [`key`] under [`KID`], with this `alg`.
        fn jwks(alg: &str) -> Value {
            let public = key().to_public_key();
            json!({ "keys": [{
                "kty": "RSA",
                "use": "sig",
                "kid": KID,
                "alg": alg,
                "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
            }]})
        }

        fn sign(alg: jsonwebtoken::Algorithm, issuer: &str, nonce: &str) -> String {
            let pem = key()
                .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                .expect("pkcs8 pem");
            let encoding = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
            let mut header = jsonwebtoken::Header::new(alg);
            header.kid = Some(KID.into());
            let now = chrono::Utc::now().timestamp();
            let claims = json!({
                "iss": issuer,
                "aud": CLIENT_ID,
                "sub": "sub-6810",
                "exp": now + 3600,
                "iat": now,
                "nonce": nonce,
            });
            jsonwebtoken::encode(&header, &claims, &encoding).expect("sign id token")
        }

        async fn mount_jwks(server: &MockServer, at: &str, alg: &str, calls: u64) {
            Mock::given(method("GET"))
                .and(path(at))
                .respond_with(ResponseTemplate::new(200).set_body_json(jwks(alg)))
                .expect(calls)
                .mount(server)
                .await;
        }

        /// The stub IdP and the base URL the code under test reaches it at.
        async fn idp() -> (MockServer, tdh::SsrfTestAllowlistGuard, String) {
            let (server, guard) = tdh::non_loopback_mock_server().await;
            let uri = server.uri();
            (server, guard, uri)
        }

        async fn validate(
            uri: &str,
            jwks_path: &str,
            token: &str,
            allowed: Option<&[jsonwebtoken::Algorithm]>,
        ) -> Result<Value, IdTokenError> {
            let discovery = json!({ "jwks_uri": format!("{uri}{jwks_path}") });
            validate_id_token(
                &crate::services::http_client::sso_client(),
                token,
                &discovery,
                CLIENT_ID,
                uri,
                Some("nonce-6810"),
                false,
                allowed,
            )
            .await
        }

        fn refusal(result: Result<Value, IdTokenError>) -> SigningAlgRefusal {
            match result {
                Err(IdTokenError::SigningAlg(r)) => r,
                Err(IdTokenError::Invalid(e)) => panic!("expected a signing alg refusal, got {e}"),
                Ok(claims) => panic!("expected a signing alg refusal, got claims {claims}"),
            }
        }

        /// A header alg outside the list is refused before the JWKS is
        /// fetched, one inside it verifies.
        #[tokio::test]
        async fn validate_id_token_refuses_a_header_alg_outside_the_list() {
            let (server, _guard, uri) = idp().await;
            mount_jwks(&server, "/never", "RS256", 0).await;
            mount_jwks(&server, "/jwks", "RS384", 1).await;
            let only_rs384: &[_] = &[RS384];

            let token = sign(RS256, &uri, "nonce-6810");
            let r = refusal(validate(&uri, "/never", &token, Some(only_rs384)).await);
            assert_eq!(r, SigningAlgRefusal::NotAllowed(RS256));
            assert_eq!(r.alg(), Some(RS256));
            assert_eq!(r.reason(), "signing_alg_not_allowed");

            let token = sign(RS384, &uri, "nonce-6810");
            let claims = validate(&uri, "/jwks", &token, Some(only_rs384))
                .await
                .unwrap_or_else(|_| panic!("RS384 inside [RS384] must verify"));
            assert_eq!(claims["sub"], "sub-6810");
            server.verify().await;
        }

        /// The key the header selects is published for RS256: an RS384 token
        /// on it is refused when a list is set, and verifies without one.
        #[tokio::test]
        async fn validate_id_token_refuses_a_key_published_for_another_alg() {
            let (server, _guard, uri) = idp().await;
            mount_jwks(&server, "/jwks", "RS256", 2).await;
            let token = sign(RS384, &uri, "nonce-6810");

            let r = refusal(validate(&uri, "/jwks", &token, Some(&[RS384])).await);
            assert_eq!(r, SigningAlgRefusal::KeyAlgMismatch(RS384));
            assert_eq!(r.alg(), Some(RS384));
            assert_eq!(r.reason(), "signing_key_alg_mismatch");

            let claims = validate(&uri, "/jwks", &token, None)
                .await
                .unwrap_or_else(|_| panic!("no list keeps the previous behaviour"));
            assert_eq!(claims["sub"], "sub-6810");
            server.verify().await;
        }

        /// A header alg `jsonwebtoken` does not know is refused as outside
        /// the list when one is set, before the JWKS is fetched, and stays an
        /// invalid header without one
        #[tokio::test]
        async fn validate_id_token_refuses_an_unknown_header_alg_under_a_list() {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use base64::Engine;
            let (server, _guard, uri) = idp().await;
            mount_jwks(&server, "/never", "RS256", 0).await;
            for alg in ["ES512", "none"] {
                let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#));
                let body = URL_SAFE_NO_PAD.encode(r#"{"sub":"sub-6810"}"#);
                let token = format!("{header}.{body}.c2ln");

                let r = refusal(validate(&uri, "/never", &token, Some(&[RS384])).await);
                assert_eq!(r, SigningAlgRefusal::UnknownAlg, "{alg}");
                assert_eq!(r.alg(), None);
                assert_eq!(r.reason(), "signing_alg_not_allowed");

                match validate(&uri, "/never", &token, None).await {
                    Err(IdTokenError::Invalid(AppError::Authentication(msg))) => {
                        assert!(msg.contains("header"), "{alg}: {msg}")
                    }
                    Err(IdTokenError::Invalid(e)) => panic!("{alg}: unexpected error {e}"),
                    Err(IdTokenError::SigningAlg(r)) => panic!("{alg}: unexpected refusal {r:?}"),
                    Ok(_) => panic!("{alg}: must not verify"),
                }
            }
            server.verify().await;
        }

        /// Any other failure stays an ordinary error, not a refusal.
        #[tokio::test]
        async fn validate_id_token_keeps_other_failures_invalid() {
            let token = sign(RS256, "https://idp.example.com", "nonce-6810");
            let result = validate_id_token(
                &crate::services::http_client::sso_client(),
                &token,
                &json!({}),
                CLIENT_ID,
                "https://idp.example.com",
                None,
                false,
                Some(&[RS256]),
            )
            .await;
            match result {
                Err(IdTokenError::Invalid(AppError::Internal(msg))) => {
                    assert!(msg.contains("jwks_uri"), "{msg}")
                }
                Err(IdTokenError::Invalid(e)) => panic!("unexpected error {e}"),
                Err(IdTokenError::SigningAlg(r)) => panic!("unexpected refusal {r:?}"),
                Ok(_) => panic!("a discovery without jwks_uri must fail"),
            }
        }

        fn has_sso_key() -> bool {
            std::env::var("SSO_ENCRYPTION_KEY").is_ok() || std::env::var("JWT_SECRET").is_ok()
        }

        async fn create_provider(pool: &sqlx::PgPool, issuer: &str, attr: Value) -> Uuid {
            AuthConfigService::create_oidc(
                pool,
                CreateOidcConfigRequest {
                    name: format!("oidc-6810-{}", Uuid::new_v4().simple()),
                    issuer_url: issuer.into(),
                    client_id: CLIENT_ID.into(),
                    client_secret: "secret-6810".into(),
                    scopes: None,
                    attribute_mapping: Some(attr),
                    is_enabled: Some(true),
                    auto_create_users: Some(true),
                    pkce_enabled: Some(false),
                    map_groups_to_groups: None,
                    admin_group: None,
                    allow_legacy_rsa_keys: None,
                },
            )
            .await
            .expect("create oidc provider")
            .id
        }

        async fn callback(state: &crate::api::SharedState, provider_id: Uuid) -> AppError {
            oidc_callback_inner(
                state.clone(),
                provider_id,
                "code-6810".into(),
                Some("nonce-6810".into()),
                None,
                OidcBaseUrl("https://ak.example.test".into()),
                "binding-6810".into(),
                FederatedHandoff::Callback {
                    client_is_https: true,
                },
            )
            .await
            .expect_err("the callback must refuse")
        }

        async fn mount_token_once(server: &MockServer, id_token: String) {
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "at-6810",
                    "token_type": "Bearer",
                    "id_token": id_token,
                })))
                .up_to_n_times(1)
                .expect(1)
                .mount(server)
                .await;
        }

        async fn login_failed_rows(pool: &sqlx::PgPool, provider_id: Uuid) -> i64 {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_log \
                 WHERE action = 'LOGIN_FAILED' AND details->>'provider_id' = $1 \
                 AND details->>'provider' = 'oidc'",
            )
            .bind(provider_id.to_string())
            .fetch_one(pool)
            .await
            .expect("count audit_log")
        }

        async fn refusal_audit_reason(pool: &sqlx::PgPool, provider_id: Uuid) -> Option<String> {
            for _ in 0..50 {
                let reason: Option<String> = sqlx::query_scalar(
                    "SELECT details->>'reason' FROM audit_log \
                     WHERE action = 'LOGIN_FAILED' AND details->>'provider_id' = $1 \
                     AND details->>'provider' = 'oidc'",
                )
                .bind(provider_id.to_string())
                .fetch_optional(pool)
                .await
                .expect("query audit_log");
                if reason.is_some() {
                    return reason;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            None
        }

        /// The callback refuses an RS256 token from a provider limited to
        /// RS384 with a 401 and a LOGIN_FAILED row naming the provider. A
        /// failure that is not about the algorithm (a nonce mismatch on an
        /// RS384 token) is a 401 without that row.
        #[tokio::test]
        async fn oidc_callback_refuses_and_audits_an_alg_outside_the_list() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            if !has_sso_key() {
                return;
            }
            let (server, _guard, issuer) = idp().await;
            Mock::given(method("GET"))
                .and(path("/.well-known/openid-configuration"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "jwks_uri": format!("{issuer}/jwks"),
                })))
                .mount(&server)
                .await;
            mount_jwks(&server, "/jwks", "RS384", 1).await;
            let provider_id =
                create_provider(&pool, &issuer, json!({ "allowed_signing_algs": ["RS384"] })).await;
            let dir = std::env::temp_dir().join(format!("sso-6810-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());

            // The nonce mismatch goes first, so its row, if it wrote one,
            // is in place by the time the refusal's row is
            mount_token_once(&server, sign(RS384, &issuer, "another-nonce")).await;
            let invalid = callback(&state, provider_id).await;

            mount_token_once(&server, sign(RS256, &issuer, "nonce-6810")).await;
            let refused = callback(&state, provider_id).await;
            let reason = refusal_audit_reason(&pool, provider_id).await;
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let rows = login_failed_rows(&pool, provider_id).await;

            let _ = AuthConfigService::delete_oidc(&pool, provider_id).await;
            assert!(
                matches!(&refused, AppError::Authentication(m) if m.contains("signing algorithm")),
                "{refused}"
            );
            assert_eq!(reason.as_deref(), Some("signing_alg_not_allowed"));
            assert_eq!(rows, 1, "only the alg refusal writes a LOGIN_FAILED row");
            assert!(
                matches!(&invalid, AppError::Authentication(m) if m.contains("nonce")),
                "{invalid}"
            );
            server.verify().await;
        }

        /// A stored `allowed_signing_algs` that no longer parses refuses the
        /// sign-in before anything is fetched from the IdP, instead of
        /// dropping the restriction.
        #[tokio::test]
        async fn oidc_callback_refuses_an_unparsable_stored_setting() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            if !has_sso_key() {
                return;
            }
            let provider_id =
                create_provider(&pool, "https://issuer.test.invalid", json!({})).await;
            sqlx::query("UPDATE oidc_configs SET attribute_mapping = $2 WHERE id = $1")
                .bind(provider_id)
                .bind(json!({ "allowed_signing_algs": ["HS256"] }))
                .execute(&pool)
                .await
                .expect("store an unparsable setting");
            let dir = std::env::temp_dir().join(format!("sso-6810-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());

            let err = callback(&state, provider_id).await;
            let _ = AuthConfigService::delete_oidc(&pool, provider_id).await;
            assert!(
                matches!(&err, AppError::Internal(m) if m.contains("allowed_signing_algs")),
                "{err}"
            );
        }
    }

    // =======================================================================
    // SAML ACS signature checks through the public routes
    // (GHSA-f7q7-mc6v-49rg, GHSA-xrrx-v8ph-qf6h). GET /saml/:id/login creates
    // the pending AuthnRequest and the binding cookie; POST /saml/:id/acs
    // takes the Response.
    // =======================================================================
    mod saml_acs_signature {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_config_service::{AuthConfigService, CreateSamlConfigRequest};
        use crate::services::saml_service::test_signing::{
            sign_with_key, signature_template, test_idp,
        };
        use axum::http::{Request, StatusCode};
        use base64::engine::general_purpose::STANDARD;

        const IDP: &str = "https://idp.acs-signature.example.com";
        const NS: &str = r#"xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#;
        const SUCCESS: &str = r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#;

        /// Sign the first signature template in `template` with the IdP key,
        /// without any XML declaration in front.
        fn idp_sign(template: &str) -> String {
            let signed = sign_with_key(&test_idp().key_pem, template);
            match signed.find("<samlp:Response") {
                Some(i) => signed[i..].to_string(),
                None => signed,
            }
        }

        /// An assertion for `name_id` in the Admins group, answering
        /// `request_id` at `acs`, with an optional signature template after
        /// its Issuer.
        fn assertion(
            id: &str,
            name_id: &str,
            request_id: &str,
            acs: &str,
            signature: &str,
        ) -> String {
            format!(
                r#"<saml:Assertion ID="{id}" Version="2.0" IssueInstant="2026-12-18T00:00:00Z"><saml:Issuer>{IDP}</saml:Issuer>{signature}<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{request_id}" Recipient="{acs}" NotOnOrAfter="{until}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-12-31T23:59:59Z"><saml:AudienceRestriction><saml:Audience>artifact-keeper</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement SessionIndex="_session"/><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{name_id}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>Admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#,
                until = minutes_from_now(5)
            )
        }

        /// A SAML time `minutes` from now.
        fn minutes_from_now(minutes: i64) -> String {
            (chrono::Utc::now() + chrono::Duration::minutes(minutes))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        }

        /// The relative ACS URL of provider `id` (AK_EXTERNAL_URL unset).
        fn acs_of(id: Uuid) -> String {
            format!("/api/v1/auth/sso/saml/{id}/acs")
        }

        /// An IdP error Response (Responder / NoPassive, no assertion) for
        /// `request_id`, signed at Response level on its own.
        fn signed_error_response(request_id: &str, destination: &str) -> String {
            idp_sign(&format!(
                r#"<samlp:Response {NS} ID="_errresp" InResponseTo="{request_id}" Destination="{destination}" Version="2.0" IssueInstant="2026-12-18T00:00:00Z"><saml:Issuer>{IDP}</saml:Issuer>{sig}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:NoPassive"/></samlp:StatusCode></samlp:Status></samlp:Response>"#,
                sig = signature_template("_errresp")
            ))
        }

        fn nested_document(layout: &str, inner: &str, assertion: &str) -> String {
            match layout {
                "first-child" => format!(
                    r#"<samlp:Response {NS} ID="_outer" Version="2.0">{inner}<saml:Issuer>{IDP}</saml:Issuer>{SUCCESS}{assertion}</samlp:Response>"#
                ),
                "extensions" => format!(
                    r#"<samlp:Response {NS} Version="2.0"><saml:Issuer>{IDP}</saml:Issuer><samlp:Extensions>{inner}</samlp:Extensions>{SUCCESS}{assertion}</samlp:Response>"#
                ),
                _ => format!(
                    r#"<x:Wrapper xmlns:x="urn:example:wrapper" {NS}>{inner}<saml:Issuer>{IDP}</saml:Issuer>{SUCCESS}{assertion}</x:Wrapper>"#
                ),
            }
        }

        async fn create_provider(pool: &sqlx::PgPool, require_signed_assertions: bool) -> Uuid {
            AuthConfigService::create_saml(
                pool,
                CreateSamlConfigRequest {
                    name: format!("acs-signature-{}", Uuid::new_v4().as_simple()),
                    slug: None,
                    entity_id: IDP.to_string(),
                    sso_url: format!("{IDP}/sso"),
                    slo_url: None,
                    certificate: test_idp().cert_pem.clone(),
                    name_id_format: None,
                    attribute_mapping: None,
                    sp_entity_id: Some("artifact-keeper".to_string()),
                    sign_requests: Some(false),
                    require_signed_assertions: Some(require_signed_assertions),
                    admin_group: Some("Admins".to_string()),
                    is_enabled: Some(true),
                    use_absolute_acs_url: Some(false),
                    map_groups_to_groups: Some(false),
                },
            )
            .await
            .expect("create provider")
            .id
        }

        /// GET /saml/:id/login: returns the pending AuthnRequest id.
        async fn start_login(state: &SharedState, pool: &sqlx::PgPool, id: Uuid) -> String {
            let (status, _, _) = tdh::send_with_headers(
                router().with_state(state.clone()),
                Request::builder()
                    .method("GET")
                    .uri(format!("/saml/{id}/login"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT, "login");
            sqlx::query_scalar("SELECT state FROM sso_sessions WHERE provider_id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("pending request id")
        }

        /// POST /saml/:id/acs with `xml` as the SAMLResponse.
        async fn post_acs(state: &SharedState, id: Uuid, xml: &str) -> (StatusCode, String) {
            let body = format!(
                "SAMLResponse={}",
                urlencoding::encode(&STANDARD.encode(xml.as_bytes()))
            );
            let (status, body, _) = tdh::send_with_headers(
                router().with_state(state.clone()),
                Request::builder()
                    .method("POST")
                    .uri(format!("/saml/{id}/acs"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
            .await;
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        async fn saml_user(pool: &sqlx::PgPool, name_id: &str) -> Option<bool> {
            sqlx::query_scalar(
                "SELECT is_admin FROM users WHERE external_id = $1 AND auth_provider = 'saml'",
            )
            .bind(name_id)
            .fetch_optional(pool)
            .await
            .expect("user lookup")
        }

        async fn clean_up(pool: &sqlx::PgPool, id: Uuid, name_id: &str) {
            let _ = sqlx::query("DELETE FROM users WHERE external_id = $1")
                .bind(name_id)
                .execute(pool)
                .await;
            let _ = AuthConfigService::delete_saml(pool, id).await;
        }

        #[tokio::test]
        async fn nested_signed_error_response_does_not_log_in_through_saml_acs_route() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("acs-signature-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());

            for layout in ["first-child", "extensions", "non-response-root"] {
                for flag in [true, false] {
                    let id = create_provider(&pool, flag).await;
                    let request_id = start_login(&state, &pool, id).await;
                    let name_id =
                        format!("forged-admin-{}@example.com", Uuid::new_v4().as_simple());
                    let inner = signed_error_response(&request_id, &acs_of(id));
                    let forged = assertion("_forged", &name_id, &request_id, &acs_of(id), "");
                    let xml = nested_document(layout, &inner, &forged);
                    let (status, body) = post_acs(&state, id, &xml).await;
                    let user = saml_user(&pool, &name_id).await;
                    clean_up(&pool, id, &name_id).await;
                    assert_eq!(
                        status,
                        StatusCode::UNAUTHORIZED,
                        "{layout}, require_signed_assertions={flag}: {body}"
                    );
                    assert!(
                        body.contains("structure is not accepted"),
                        "{layout}, require_signed_assertions={flag}: {body}"
                    );
                    assert_eq!(user, None, "{layout}, require_signed_assertions={flag}");
                }
            }
        }

        /// The GHSA-f7q7-mc6v-49rg configuration: `require_signed_assertions`
        /// off. An unsigned Response is refused and creates no user; the same
        /// Response with its assertion signed then signs in, so the refused
        /// post did not use up the pending request.
        #[tokio::test]
        async fn unsigned_response_refused_at_acs_when_signed_assertions_not_required() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("acs-signature-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let id = create_provider(&pool, false).await;
            let request_id = start_login(&state, &pool, id).await;
            let name_id = format!("acs-unsigned-{}@example.com", Uuid::new_v4().as_simple());
            let assertion_id = format!("_assert{}", Uuid::new_v4().as_simple());
            let response = |signature: &str| {
                format!(
                    r#"<samlp:Response {NS} ID="_resp1" InResponseTo="{request_id}" Version="2.0"><saml:Issuer>{IDP}</saml:Issuer>{SUCCESS}{}</samlp:Response>"#,
                    assertion(&assertion_id, &name_id, &request_id, &acs_of(id), signature)
                )
            };

            let (unsigned_status, unsigned_body) = post_acs(&state, id, &response("")).await;
            let user_after_unsigned = saml_user(&pool, &name_id).await;
            let (signed_status, signed_body) = post_acs(
                &state,
                id,
                &idp_sign(&response(&signature_template(&assertion_id))),
            )
            .await;
            let user_after_signed = saml_user(&pool, &name_id).await;
            clean_up(&pool, id, &name_id).await;

            assert_eq!(unsigned_status, StatusCode::UNAUTHORIZED, "{unsigned_body}");
            assert!(unsigned_body.contains("Signature"), "{unsigned_body}");
            assert_eq!(
                user_after_unsigned, None,
                "no user from an unsigned Response"
            );
            assert!(
                signed_status.is_redirection(),
                "{signed_status}: {signed_body}"
            );
            assert_eq!(user_after_signed, Some(true), "signed Response signs in");
        }

        // ===================================================================
        // GHSA-rppm-2gv9-j7rr: a captured, IdP-signed assertion wrapped in a
        // new Response for another pending request, through the real routes:
        // GET /saml/:id/login, POST /saml/:id/acs, GET /complete.
        // ===================================================================

        /// The IdP's Response to request `request_id` at `acs`, signed at
        /// assertion level only (the ADFS and Entra ID default).
        fn assertion_signed_response(request_id: &str, acs: &str, name_id: &str) -> String {
            let assertion_id = format!("_victim{}", Uuid::new_v4().as_simple());
            idp_sign(&format!(
                r#"<samlp:Response {NS} ID="_victimresp" InResponseTo="{request_id}" Destination="{acs}" Version="2.0" IssueInstant="{now}"><saml:Issuer>{IDP}</saml:Issuer>{SUCCESS}{}</samlp:Response>"#,
                assertion(
                    &assertion_id,
                    name_id,
                    request_id,
                    acs,
                    &signature_template(&assertion_id)
                ),
                now = minutes_from_now(0)
            ))
        }

        /// The signed assertion, cut byte for byte out of `xml`.
        fn cut_assertion(xml: &str) -> String {
            let start = xml.find("<saml:Assertion ").expect("assertion start");
            let end =
                xml.find("</saml:Assertion>").expect("assertion end") + "</saml:Assertion>".len();
            xml[start..end].to_string()
        }

        /// A new, unsigned Response for `request_id` around `assertion`.
        fn rewrap(assertion: &str, request_id: &str, acs: &str) -> String {
            format!(
                r#"<samlp:Response {NS} ID="_rewrapped" InResponseTo="{request_id}" Destination="{acs}" Version="2.0" IssueInstant="{now}"><saml:Issuer>{IDP}</saml:Issuer>{SUCCESS}{assertion}</samlp:Response>"#,
                now = minutes_from_now(0)
            )
        }

        /// GET /saml/:id/login: (pending request id, binding cookie).
        async fn login_with_cookie(
            state: &SharedState,
            pool: &sqlx::PgPool,
            id: Uuid,
        ) -> (String, String) {
            let (status, _, headers) = tdh::send_with_headers(
                router().with_state(state.clone()),
                Request::builder()
                    .method("GET")
                    .uri(format!("/saml/{id}/login"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::TEMPORARY_REDIRECT, "login");
            let cookie = headers
                .get_all("set-cookie")
                .iter()
                .map(|c| c.to_str().unwrap().to_string())
                .find(|c| c.starts_with(sso_binding::BINDING_COOKIE_PREFIX))
                .expect("binding cookie")
                .split(';')
                .next()
                .unwrap()
                .to_string();
            let request_id: String = sqlx::query_scalar(
                "SELECT state FROM sso_sessions WHERE provider_id = $1 \
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("pending request id");
            (request_id, cookie)
        }

        /// POST /saml/:id/acs, then, if it redirects, GET /complete with
        /// `cookie`. Returns the ACS status and body and the user id in the
        /// `ak_access_token` the completion set, if any.
        async fn acs_and_complete(
            state: &SharedState,
            id: Uuid,
            xml: &str,
            cookie: &str,
        ) -> (StatusCode, String, Option<String>) {
            let body = format!(
                "SAMLResponse={}",
                urlencoding::encode(&STANDARD.encode(xml.as_bytes()))
            );
            let (status, body, headers) = tdh::send_with_headers(
                router().with_state(state.clone()),
                Request::builder()
                    .method("POST")
                    .uri(format!("/saml/{id}/acs"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
            .await;
            let location = headers
                .get("location")
                .map(|l| l.to_str().unwrap().to_string());
            let mut subject = None;
            if let Some(rest) = location
                .as_deref()
                .and_then(|l| l.strip_prefix("/api/v1/auth/sso"))
            {
                let (_, _, completion) = tdh::send_with_headers(
                    router().with_state(state.clone()),
                    Request::builder()
                        .method("GET")
                        .uri(rest)
                        .header("cookie", cookie)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await;
                subject = completion
                    .get_all("set-cookie")
                    .iter()
                    .filter_map(|c| c.to_str().ok()?.strip_prefix("ak_access_token="))
                    .filter_map(|v| v.split(';').next()?.split('.').nth(1))
                    .filter_map(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
                    .filter_map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .find_map(|claims| claims["sub"].as_str().map(str::to_string));
            }
            (status, String::from_utf8_lossy(&body).into_owned(), subject)
        }

        async fn saml_user_id(pool: &sqlx::PgPool, name_id: &str) -> Option<String> {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM users WHERE external_id = $1 AND auth_provider = 'saml'",
            )
            .bind(name_id)
            .fetch_optional(pool)
            .await
            .expect("user lookup")
            .map(|u| u.to_string())
        }

        /// The victim's genuine sign-in works (when it happens); the
        /// attacker's own login with the victim's signed assertion re-wrapped
        /// for it is refused at the ACS, so no session for the victim reaches
        /// the attacker's browser.
        #[tokio::test]
        async fn rewrapped_signed_assertion_does_not_log_in_through_saml_routes() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("acs-replay-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let id = create_provider(&pool, true).await;
            let mut insecure = Vec::new();

            for with_victim_login in [true, false] {
                let victim = format!("victim-{}@example.com", Uuid::new_v4().as_simple());
                let (v, victim_cookie) = login_with_cookie(&state, &pool, id).await;
                let victim_xml = assertion_signed_response(&v, &acs_of(id), &victim);
                if with_victim_login {
                    let (status, body, subject) =
                        acs_and_complete(&state, id, &victim_xml, &victim_cookie).await;
                    assert_eq!(status, StatusCode::SEE_OTHER, "victim's own login: {body}");
                    let victim_id = saml_user_id(&pool, &victim).await;
                    assert!(subject.is_some() && subject == victim_id, "victim session");
                }

                let (r, attacker_cookie) = login_with_cookie(&state, &pool, id).await;
                let replay = rewrap(&cut_assertion(&victim_xml), &r, &acs_of(id));
                let (status, body, subject) =
                    acs_and_complete(&state, id, &replay, &attacker_cookie).await;
                let victim_id = saml_user_id(&pool, &victim).await;
                if status != StatusCode::UNAUTHORIZED || (subject.is_some() && subject == victim_id)
                {
                    insecure.push(format!(
                        "with_victim_login={with_victim_login}: acs {status} {body}, \
                         attacker session for the victim: {}",
                        subject.is_some() && subject == victim_id
                    ));
                } else if !body.contains("not bound to this sign-in") {
                    insecure.push(format!(
                        "with_victim_login={with_victim_login}: refused for another reason: {body}"
                    ));
                }
                let _ = sqlx::query("DELETE FROM users WHERE external_id = $1")
                    .bind(&victim)
                    .execute(&pool)
                    .await;
            }
            let _ = AuthConfigService::delete_saml(&pool, id).await;
            assert!(insecure.is_empty(), "{insecure:#?}");
        }

        /// A login started at configuration A, answered at configuration B's
        /// ACS with a Response B's IdP signed for A's request, is refused and
        /// leaves A's pending request in place.
        #[tokio::test]
        async fn pending_request_of_another_saml_config_is_not_consumed() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let dir = std::env::temp_dir().join(format!("acs-replay-{}", Uuid::new_v4()));
            let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
            let (a, b) = (
                create_provider(&pool, true).await,
                create_provider(&pool, true).await,
            );
            let name_id = format!("cross-{}@example.com", Uuid::new_v4().as_simple());

            let (r_a, cookie_a) = login_with_cookie(&state, &pool, a).await;
            let xml = assertion_signed_response(&r_a, &acs_of(b), &name_id);
            let (status, body, subject) = acs_and_complete(&state, b, &xml, &cookie_a).await;
            let still_pending: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM sso_sessions WHERE state = $1")
                    .bind(&r_a)
                    .fetch_one(&pool)
                    .await
                    .expect("count");
            let user = saml_user_id(&pool, &name_id).await;
            clean_up(&pool, a, &name_id).await;
            let _ = AuthConfigService::delete_saml(&pool, b).await;

            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "A's request accepted at B's ACS (session {subject:?}): {body}"
            );
            assert!(body.contains("started at another provider"), "{body}");
            assert_eq!(still_pending, 1, "A's pending request was used up");
            assert_eq!(user, None);
        }
    }
}
