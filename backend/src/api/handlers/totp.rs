//! TOTP two-factor authentication handlers.

use std::sync::Arc;

use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Secret, TOTP};
use utoipa::{OpenApi, ToSchema};

use crate::api::extractors::request_scheme_is_https;
use crate::api::handlers::auth::set_signed_in_cookies;
use crate::api::middleware::auth::{AuthExtension, InteractiveSession};
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::audit_service::{
    audit_fire_and_forget, sessions_invalidated_audit_entry, totp_audit_entry, AuditAction,
    AuditEntry, ResourceType,
};
use crate::services::auth_service::{invalidate_other_sessions, AuthService, TotpAttempt};
use crate::services::totp_policy;

/// Seconds per TOTP time step.
const TOTP_STEP_SECS: u64 = 30;
/// Steps either side of the current one that a code may come from.
const TOTP_SKEW: u8 = 1;

/// Build a TOTP instance from raw secret bytes and a username label.
fn build_totp(secret_bytes: Vec<u8>, username: String) -> Result<TOTP> {
    TOTP::new(
        Algorithm::SHA1,
        6,
        TOTP_SKEW,
        TOTP_STEP_SECS,
        secret_bytes,
        Some("ArtifactKeeper".to_string()),
        username,
    )
    .map_err(|e| AppError::Internal(format!("TOTP error: {}", e)))
}

/// The time step (unix seconds / [`TOTP_STEP_SECS`]) at which `code` is
/// valid, within the same window `check_current` accepts, or `None`.
///
/// `check_current` says only whether a code is valid; knowing its step lets
/// the account accept each code once ([`AuthService::claim_totp_step`],
/// GHSA-xr4h-42j7-f7g9 review T-151). The comparison does not stop at the
/// first differing byte.
fn matching_step(totp: &TOTP, code: &str) -> Result<Option<i64>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| AppError::Internal(format!("clock error: {e}")))?
        .as_secs();
    let current = now / TOTP_STEP_SECS;
    let skew = u64::from(TOTP_SKEW);
    let mut matched = None;
    for step in current.saturating_sub(skew)..=current + skew {
        let expected = totp.generate(step * TOTP_STEP_SECS);
        let same = expected.len() == code.len()
            && expected
                .bytes()
                .zip(code.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        if same && matched.is_none() {
            matched = Some(step);
        }
    }
    Ok(matched.map(|step| i64::try_from(step).unwrap_or(i64::MAX)))
}

/// Normalize a user-supplied backup code into the canonical form that is
/// bcrypt-matched: strip dashes and upper-case. Pure and unit-testable.
fn normalize_backup_code(code: &str) -> String {
    code.replace('-', "").to_uppercase()
}

/// True when this slot is a live (not-yet-consumed) backup-code hash. An empty
/// string marks an already-consumed slot and is skipped. Pure helper so the
/// skip logic is unit-testable without running bcrypt.
fn is_live_backup_slot(hash: &str) -> bool {
    !hash.is_empty()
}

/// Find the index of the first non-empty backup-code hash that matches
/// `clean_code` (normalization already applied by the caller via
/// [`normalize_backup_code`]).
///
/// First-match-wins over the slots, preserving the consume-exactly-once
/// invariant (#1822). Each candidate bcrypt verify runs through
/// [`AuthService::verify_password`] so it is offloaded with
/// `spawn_blocking` and bounded by the process-wide auth-concurrency
/// semaphore — exactly like password login — instead of blocking a tokio
/// worker inline. An empty hash marks an already-consumed slot and is skipped.
async fn find_backup_code_index(hashed_codes: &[String], clean_code: &str) -> Option<usize> {
    for (idx, hash) in hashed_codes.iter().enumerate() {
        if !is_live_backup_slot(hash) {
            continue;
        }
        // bcrypt::verify reads the cost from the stored hash, so both legacy
        // cost-10 and newer DEFAULT_COST backup-code hashes verify here.
        if AuthService::verify_password(clean_code, hash)
            .await
            .unwrap_or(false)
        {
            return Some(idx);
        }
    }
    None
}

/// Decode a base32-encoded secret string into raw bytes.
fn decode_secret(encoded: &str) -> Result<Vec<u8>> {
    Secret::Encoded(encoded.to_string())
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("Secret error: {}", e)))
}

/// Generate a fresh TOTP secret for `user_id`, store it unverified, and return
/// the enrollment material.
///
/// Never replaces the secret of an account that has TOTP enabled: the UPDATE
/// is guarded on `totp_enabled = false`, so a concurrent enable cannot be
/// overwritten either. Re-enrolment goes through `/disable` first, which
/// requires a current code, and the password of an account that has one.
///
/// Shared by the authenticated `/setup` route and the policy-driven
/// `/enroll/setup` route (#2805) so both provision an identical secret with an
/// identical `otpauth://` label — a second implementation would be a place for
/// the two flows to drift (different issuer, different digit count) and produce
/// codes one endpoint accepts and the other rejects.
async fn provision_totp_secret(
    db: &sqlx::PgPool,
    user_id: uuid::Uuid,
) -> Result<TotpSetupResponse> {
    let secret = Secret::generate_secret();
    let secret_base32 = secret.to_encoded().to_string();

    // Get username for the TOTP label
    let user = sqlx::query!("SELECT username FROM users WHERE id = $1", user_id)
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let secret_bytes = secret
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("Secret error: {}", e)))?;
    let totp = build_totp(secret_bytes, user.username)?;
    let qr_code_url = totp.get_url();

    // Store the secret (not yet enabled)
    let stored = sqlx::query!(
        "UPDATE users SET totp_secret = $2 WHERE id = $1 AND totp_enabled = false",
        user_id,
        secret_base32
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if stored.rows_affected() == 0 {
        return Err(totp_already_enabled());
    }

    Ok(TotpSetupResponse {
        secret: secret_base32,
        qr_code_url,
    })
}

/// The refusal for setup or enable on an account whose TOTP is already on.
fn totp_already_enabled() -> AppError {
    AppError::Conflict(
        "TOTP is already enabled for this account. Disable it first (with a current code, \
         and the password if the account has one) to enrol a new authenticator."
            .to_string(),
    )
}

/// What a caller sees once an account has used up its second-factor
/// attempts (GHSA-xr4h-42j7-f7g9).
pub(crate) const TOTP_LOCKED_MESSAGE: &str =
    "Too many invalid two-factor codes for this account. Try again later.";

/// Spend one second-factor attempt for `user_id` before its code is checked,
/// or refuse when the account has none left (GHSA-xr4h-42j7-f7g9).
///
/// A correct password login hands out a fresh pending token each time, and
/// that is limited only per (username, client IP), so without this an
/// attacker holding the password could guess codes from many addresses. The
/// budget is spent only by someone who already has the password or, on
/// `/disable`, a session (and the password too, if the account has one), so it
/// cannot be used to lock out a stranger's account. The refusal is audited as a
/// failed login.
async fn reserve_totp_attempt_or_refuse(
    state: &SharedState,
    auth_service: &AuthService,
    user_id: uuid::Uuid,
    method: &str,
) -> Result<()> {
    if auth_service.reserve_totp_attempt(user_id).await? == TotpAttempt::Reserved {
        return Ok(());
    }
    tracing::warn!(
        target: "security",
        user_id = %user_id,
        method,
        "refused a second-factor code: the account's attempts are used up"
    );
    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::new(AuditAction::LoginFailed, ResourceType::User)
            .with_request_client_ip()
            .user(user_id)
            .resource(user_id)
            .details_typed(crate::services::audit_export::details::AuthDetails {
                username: None,
                path: None,
                method: Some(method.to_owned()),
                reason: Some("totp_locked".to_owned()),
                provider: None,
                auth_method: None,
            }),
    )
    .await;
    Err(AppError::Authentication(TOTP_LOCKED_MESSAGE.to_string()))
}

/// Check `code` against the secret stored for `user_id` by
/// [`provision_totp_secret`]. Shared by `/enable` and `/enroll/complete`.
/// Refuses an account that already has TOTP enabled: a provisioned secret is
/// only ever pending on an account without it.
async fn check_provisioned_totp_code(
    db: &sqlx::PgPool,
    user_id: uuid::Uuid,
    code: &str,
) -> Result<()> {
    let user = sqlx::query!(
        "SELECT totp_secret, totp_enabled, username FROM users WHERE id = $1",
        user_id
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if user.totp_enabled {
        return Err(totp_already_enabled());
    }

    let secret_str = user.totp_secret.ok_or_else(|| {
        AppError::Validation("TOTP not set up. Call /auth/totp/setup first.".to_string())
    })?;

    let totp = build_totp(decode_secret(&secret_str)?, user.username)?;
    if !totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP check error: {}", e)))?
    {
        return Err(AppError::Authentication("Invalid TOTP code".to_string()));
    }
    Ok(())
}

/// Mint 10 one-time backup codes, returning `(plaintext, hashed_json)`.
///
/// Hashing runs through `AuthService::hash_password` so the 10 bcrypt hashes are
/// offloaded off the tokio worker and bounded by the auth-concurrency semaphore,
/// instead of running inline and starving the runtime.
async fn mint_backup_codes() -> Result<(Vec<String>, String)> {
    // Scoped so the rng drops before any `.await` -- the rng is not Send.
    let backup_codes: Vec<String> = {
        use rand::RngExt;
        let mut rng = rand::rng();
        (0..10)
            .map(|_| {
                let code: String = (0..8)
                    .map(|_| {
                        let idx = rng.random_range(0..36u32);
                        if idx < 10 {
                            (b'0' + idx as u8) as char
                        } else {
                            (b'A' + (idx - 10) as u8) as char
                        }
                    })
                    .collect();
                format!("{}-{}", &code[..4], &code[4..])
            })
            .collect()
    };
    let mut hashed_codes: Vec<String> = Vec::with_capacity(backup_codes.len());
    for code in &backup_codes {
        let clean = code.replace('-', "");
        hashed_codes.push(AuthService::hash_password(&clean).await?);
    }
    let hashed_json = serde_json::to_string(&hashed_codes)
        .map_err(|e| AppError::Internal(format!("JSON error: {}", e)))?;
    Ok((backup_codes, hashed_json))
}

/// Flip `users` into the TOTP-enabled state with the given backup codes and
/// credential-change watermark. Guarded on `totp_enabled = false` so two
/// racing enables cannot both mint backup codes.
///
/// Refused when `password_changed_at` is no longer the value the caller read
/// before it checked the code. Hashing the backup codes takes long enough for a
/// password reset to land in between, and an authenticator that rests on the
/// old password must not end up on the account (GHSA-6xq2-hhr6-v5wg).
async fn mark_totp_enabled(
    db: &sqlx::PgPool,
    user_id: uuid::Uuid,
    hashed_json: &str,
    verified_ts: DateTime<Utc>,
    password_changed_at: DateTime<Utc>,
) -> Result<()> {
    let updated = sqlx::query(
        "UPDATE users SET totp_enabled = true, totp_backup_codes = $2, totp_verified_at = $3 \
         WHERE id = $1 AND totp_enabled = false AND password_changed_at = $4",
    )
    .bind(user_id)
    .bind(hashed_json)
    .bind(verified_ts)
    .bind(password_changed_at)
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .rows_affected();
    if updated == 0 {
        // Either another enable was first, or the password changed meanwhile.
        let enabled: Option<bool> =
            sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        if enabled == Some(true) {
            return Err(totp_already_enabled());
        }
        return Err(AppError::Authentication(
            "Token invalidated by credential change".to_string(),
        ));
    }
    Ok(())
}

/// Public TOTP routes (no auth required -- uses totp_token)
///
/// `/enroll/*` are public for the same reason `/verify` is: the caller has
/// proven its password but has no session yet, and under a `required_*` policy
/// (#2805) it cannot get one until it enrols. Both carry a signed, short-lived,
/// type-scoped ticket in the request body instead.
pub fn public_router() -> Router<SharedState> {
    Router::new()
        .route("/verify", post(verify_totp))
        .route("/enroll/setup", post(enroll_setup))
        .route("/enroll/complete", post(enroll_complete))
}

/// Protected TOTP routes (requires auth)
pub fn protected_router() -> Router<SharedState> {
    Router::new()
        .route("/setup", post(setup_totp))
        .route("/enable", post(enable_totp))
}

/// `POST /disable` (requires auth). Separate so it can carry the per-user
/// password-change limiter: it checks the account password, so a stolen
/// session could otherwise guess it at the API rate (GHSA-xr4h-42j7-f7g9
/// review, T-152).
pub fn disable_router() -> Router<SharedState> {
    Router::new().route("/disable", post(disable_totp))
}

// --- Setup ---

#[derive(Debug, Serialize, ToSchema)]
pub struct TotpSetupResponse {
    pub secret: String,
    pub qr_code_url: String,
}

/// Generate a new TOTP secret and QR code URL for the authenticated user.
///
/// Accepts only an interactive sign-in session, and only while TOTP is not
/// enabled on the account.
#[utoipa::path(
    post,
    path = "/setup",
    context_path = "/api/v1/auth/totp",
    tag = "auth",
    responses(
        (status = 200, description = "TOTP setup details with secret and QR code URL", body = TotpSetupResponse),
        (status = 401, description = "Unauthorized", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Not an interactive sign-in session (API token or other credential)", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "TOTP is already enabled for this account", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn setup_totp(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    session: Option<Extension<InteractiveSession>>,
) -> Result<Json<TotpSetupResponse>> {
    auth.require_interactive_session(session.is_some(), "TOTP setup")?;
    Ok(Json(provision_totp_secret(&state.db, auth.user_id).await?))
}

// --- Enable ---

#[derive(Debug, Deserialize, ToSchema)]
pub struct TotpCodeRequest {
    pub code: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TotpEnableResponse {
    pub backup_codes: Vec<String>,
}

/// Enable TOTP by verifying the initial code and generating backup codes.
///
/// Accepts only an interactive sign-in session, and only while TOTP is not
/// enabled on the account.
#[utoipa::path(
    post,
    path = "/enable",
    context_path = "/api/v1/auth/totp",
    tag = "auth",
    request_body = TotpCodeRequest,
    responses(
        (status = 200, description = "TOTP enabled with backup codes", body = TotpEnableResponse),
        (status = 401, description = "Unauthorized or invalid TOTP code", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Not an interactive sign-in session (API token or other credential)", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "TOTP is already enabled for this account", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn enable_totp(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    session: Option<Extension<InteractiveSession>>,
    Json(payload): Json<TotpCodeRequest>,
) -> Result<Json<TotpEnableResponse>> {
    auth.require_interactive_session(session.is_some(), "Enabling TOTP")?;
    let password_changed_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT password_changed_at FROM users WHERE id = $1")
            .bind(auth.user_id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    check_provisioned_totp_code(&state.db, auth.user_id, &payload.code).await?;
    let (backup_codes, hashed_json) = mint_backup_codes().await?;

    // Enable TOTP. We bump `totp_verified_at` to a value that invalidates
    // every JWT issued strictly before the calling session's `iat` while
    // letting the calling token itself survive (#1370). The DB-backed check
    // at `is_token_invalidated_replica_safe` uses strict `<` so a token
    // whose `iat` equals the watermark passes; pre-fix this UPDATE used
    // `NOW()`, which on a fast test path always exceeded the caller's `iat`
    // and locked the caller out of their own session right after enable.
    //
    // When the caller didn't use a JWT (no `iat`), fall back to `NOW()` so
    // the original #1146 semantic still holds for any other JWT sessions
    // this user has.
    let caller_iat_ms = auth.caller_iat_ms();
    let verified_ts: DateTime<Utc> = match caller_iat_ms {
        Some(iat_ms) => DateTime::<Utc>::from_timestamp_millis(iat_ms).ok_or_else(|| {
            AppError::Internal(format!(
                "Invalid caller iat_ms for totp_verified_at: {iat_ms}"
            ))
        })?,
        None => Utc::now(),
    };
    mark_totp_enabled(
        &state.db,
        auth.user_id,
        &hashed_json,
        verified_ts,
        password_changed_at,
    )
    .await?;

    // Enabling 2FA is a credential change: invalidate every JWT issued before
    // this point so existing sessions cannot keep operating under the old
    // (TOTP-not-required) policy. The calling session is exempted so the
    // user is not signed out by their own action (#1370); every other
    // session is still killed.
    //
    // Refresh tokens are revoked via the DB on every replica below so the
    // OAuth refresh-grant cannot mint a fresh access token from a stale
    // refresh JWT — that's the original #1146 threat.
    invalidate_other_sessions(auth.user_id, caller_iat_ms);

    // Refresh-token family revocation (#1146 / #1370): a refresh JWT issued
    // before TOTP was enabled stays valid until natural expiry. Mark every
    // active row in `refresh_token_jti` for this user as revoked so the
    // DB-backed replay check rejects them on every replica.
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
    if let Err(e) = auth_service
        .revoke_all_refresh_token_families(auth.user_id)
        .await
    {
        // Best-effort: a failure here is logged but does not block enable.
        // The in-memory watermark and DB `totp_verified_at` already block
        // refresh-grant on this replica; the explicit family revocation
        // covers the cross-replica fan-out window.
        tracing::warn!(
            user_id = %auth.user_id,
            error = %e,
            "Failed to revoke refresh-token families after TOTP enable",
        );
    }

    // Audit the credential-posture change and the mass session invalidation
    // it triggered (#386). Fire-and-forget and placed AFTER the state change
    // has committed so an audit-table outage can never fail the enable.
    audit_fire_and_forget(
        state.db.clone(),
        totp_audit_entry(AuditAction::TotpEnabled, auth.user_id),
    )
    .await;
    audit_fire_and_forget(
        state.db.clone(),
        sessions_invalidated_audit_entry(auth.user_id, auth.user_id, "totp_enable"),
    )
    .await;

    Ok(Json(TotpEnableResponse { backup_codes }))
}

// --- Verify (during login) ---

#[derive(Debug, Deserialize, ToSchema)]
pub struct TotpVerifyRequest {
    pub totp_token: String,
    pub code: String,
}

/// Verify TOTP code during login (exchanges totp_token + code for full auth tokens)
#[utoipa::path(
    post,
    path = "/verify",
    context_path = "/api/v1/auth/totp",
    tag = "auth",
    request_body = TotpVerifyRequest,
    responses(
        (status = 200, description = "TOTP verified, authentication tokens returned", body = super::auth::LoginResponse),
        (status = 401, description = "Invalid TOTP code or token", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn verify_totp(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<TotpVerifyRequest>,
) -> Result<Response> {
    let client_is_https = request_scheme_is_https(&headers);
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));

    // Validate the pending token, then atomically consume its `jti` so it is
    // single-use. This caps a stolen/replayed pending token to one verify
    // attempt -- defeating brute force of the 6-digit code (#1820) and
    // serializing concurrent backup-code verifies (#1822).
    let claims = auth_service.validate_totp_pending_token(&payload.totp_token)?;
    auth_service.consume_totp_pending_jti(&claims).await?;

    // Fetch user
    let user_row = sqlx::query!(
        "SELECT totp_secret, totp_enabled, totp_backup_codes, username FROM users WHERE id = $1 AND is_active = true",
        claims.sub
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::Authentication("User not found".to_string()))?;

    if !user_row.totp_enabled {
        // A 2FA login attempt against a user without TOTP enabled is a failed
        // login; record it (#386). Fire-and-forget, non-gating.
        audit_fire_and_forget(
            state.db.clone(),
            AuditEntry::new(AuditAction::LoginFailed, ResourceType::User)
                .with_request_client_ip()
                .user(claims.sub)
                .resource(claims.sub)
                .details_typed(
                    crate::services::audit_export::details::AuthDetails::failed_login(
                        None,
                        Some("totp_not_enabled"),
                    ),
                ),
        )
        .await;
        return Err(AppError::Authentication(
            "TOTP not enabled for this user".to_string(),
        ));
    }

    let secret_str = user_row
        .totp_secret
        .ok_or_else(|| AppError::Authentication("TOTP not configured".to_string()))?;

    let totp = build_totp(decode_secret(&secret_str)?, user_row.username.clone())?;

    // Counted before the code is checked, so parallel verifies cannot exceed
    // the account's budget, and a locked account checks nothing: neither the
    // TOTP code nor a backup code (GHSA-xr4h-42j7-f7g9).
    reserve_totp_attempt_or_refuse(&state, &auth_service, claims.sub, "totp").await?;

    // A valid code is accepted once: claiming its time step also gives the
    // account its attempts back. A code whose step the account has already
    // used is refused as a wrong code, without trying it as a backup code.
    let code_step = matching_step(&totp, &payload.code)?;
    if let Some(step) = code_step {
        if !auth_service.claim_totp_step(claims.sub, step).await? {
            tracing::warn!(
                target: "security",
                user_id = %claims.sub,
                "refused a TOTP code already accepted for this account"
            );
            audit_fire_and_forget(
                state.db.clone(),
                AuditEntry::new(AuditAction::LoginFailed, ResourceType::User)
                    .with_request_client_ip()
                    .user(claims.sub)
                    .resource(claims.sub)
                    .details_typed(crate::services::audit_export::details::AuthDetails {
                        username: None,
                        path: None,
                        method: Some("totp".to_owned()),
                        reason: Some("totp_code_reused".to_owned()),
                        provider: None,
                        auth_method: None,
                    }),
            )
            .await;
            return Err(AppError::Authentication("Invalid TOTP code".to_string()));
        }
    }

    // Track which factor authenticated so the success audit event can label
    // the login method (#386): a primary TOTP code vs a one-time backup code.
    let mut used_backup_code = false;

    if code_step.is_none() {
        // Try backup codes. Consumption must be atomic: a previous read of
        // `user_row.totp_backup_codes` is a stale snapshot, and concurrent
        // verifiers sharing it would each pass bcrypt and clobber each other's
        // UPDATE (last-write-wins), letting one code authenticate many
        // sessions (TOCTOU, #1822). Re-read under `SELECT ... FOR UPDATE`
        // inside a transaction so concurrent verifiers serialize on the row
        // and only the first observes the code as unused.
        let clean_code = normalize_backup_code(&payload.code);

        let mut tx = state
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let locked_json: Option<String> =
            sqlx::query_scalar("SELECT totp_backup_codes FROM users WHERE id = $1 FOR UPDATE")
                .bind(claims.sub)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

        let backup_used = match locked_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
        {
            Some(hashed_codes) => match find_backup_code_index(&hashed_codes, &clean_code).await {
                Some(idx) => {
                    let mut codes = hashed_codes;
                    codes[idx] = String::new();
                    let updated_json = serde_json::to_string(&codes)
                        .map_err(|e| AppError::Internal(format!("JSON error: {}", e)))?;
                    sqlx::query("UPDATE users SET totp_backup_codes = $2 WHERE id = $1")
                        .bind(claims.sub)
                        .bind(updated_json)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| AppError::Database(e.to_string()))?;
                    // The success gives the account its attempts back, in the
                    // same transaction as the spent code.
                    sqlx::query(crate::services::auth_service::CLEAR_TOTP_FAILURES_SQL)
                        .bind(claims.sub)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| AppError::Database(e.to_string()))?;
                    true
                }
                None => false,
            },
            None => false,
        };

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        if !backup_used {
            // Neither the primary TOTP code nor a backup code matched: this is
            // a failed 2FA login and MUST be audited (#386). Fire-and-forget,
            // non-gating, emitted before returning the error.
            audit_fire_and_forget(
                state.db.clone(),
                AuditEntry::new(AuditAction::LoginFailed, ResourceType::User)
                    .with_request_client_ip()
                    .user(claims.sub)
                    .resource(claims.sub)
                    .details_typed(crate::services::audit_export::details::AuthDetails {
                        username: None,
                        path: None,
                        method: Some("totp".to_owned()),
                        reason: Some("invalid_totp_code".to_owned()),
                        provider: None,
                        auth_method: None,
                    }),
            )
            .await;
            return Err(AppError::Authentication("Invalid TOTP code".to_string()));
        }
        used_backup_code = true;
    }

    // The attempts are already back: `claim_totp_step` reset them with the
    // TOTP code, and the backup-code transaction with the backup code.

    // TOTP verified -- now fetch full user and generate real tokens
    let method_label = if used_backup_code {
        "totp_backup_code"
    } else {
        "totp"
    };
    let (user, tokens) =
        issue_session_after_totp(&state, &auth_service, &claims, method_label).await?;

    let body = super::auth::LoginResponse {
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token.clone(),
        expires_in: tokens.expires_in,
        token_type: "Bearer".to_string(),
        must_change_password: user.must_change_password,
        totp_required: None,
        totp_enrollment_required: None,
        totp_token: None,
    };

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

/// Issue the real session that follows a satisfied second factor.
///
/// Shared by `/verify` (code or backup code accepted) and `/enroll/complete`
/// (enrollment finished under the policy, #2805). Keeping one implementation
/// matters for more than tidiness: the refresh-`jti` persistence below is what
/// backs the RFC 6819 replay check, and a second copy of this tail that forgot
/// it would silently mint 2FA sessions whose refresh tokens are infinitely
/// replayable — exactly the regression #1819 fixed.
async fn issue_session_after_totp(
    state: &SharedState,
    auth_service: &AuthService,
    ticket: &crate::services::auth_service::Claims,
    method_label: &str,
) -> Result<(
    crate::models::user::User,
    crate::services::auth_service::TokenPair,
)> {
    use crate::models::user::{AuthProvider, User};
    let user_id = ticket.sub;
    let user = sqlx::query_as!(
        User,
        r#"
        SELECT
            id, username, email, password_hash, display_name,
            auth_provider as "auth_provider: AuthProvider",
            external_id, is_admin, is_active, is_service_account, must_change_password,
            totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
            failed_login_attempts, locked_until, last_failed_login_at,
            password_changed_at, last_login_at, created_at, updated_at
        FROM users
        WHERE id = $1 AND is_active = true
        "#,
        user_id
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    // The ticket stands for the password it was issued on.
    AuthService::reject_if_password_changed_since(&user, ticket)?;

    // Update last login. Throttled to at most once per 5 minutes per user:
    // last_login_at is display-only, and package managers re-auth per request,
    // so unconditional writes cause needless WAL churn (#2107).
    sqlx::query!(
        "UPDATE users SET last_login_at = NOW() \
         WHERE id = $1 \
           AND (last_login_at IS NULL OR last_login_at < NOW() - INTERVAL '5 minutes')",
        user_id
    )
    .execute(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let tokens = auth_service.generate_session_tokens(&user)?;
    // Persist the refresh `jti` exactly like the password login path
    // (authenticate -> persist_session_refresh_jti). Without this the
    // RFC 6819 reuse/replay check has no backing row for 2FA sessions, so
    // stolen refresh tokens of 2FA users are infinitely replayable and the
    // token family is never revoked (#1819).
    auth_service
        .persist_session_refresh_jti(&tokens, &user)
        .await?;

    // A completed second factor IS a login: record it so 2FA users' logins are
    // no longer invisible in the audit trail (#386). Fire-and-forget,
    // non-gating, placed after the refresh jti is durably persisted.
    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::new(AuditAction::Login, ResourceType::User)
            .with_request_client_ip()
            .user(user.id)
            .resource(user.id)
            .details(serde_json::json!({
                "username": user.username,
                "method": method_label,
            })),
    )
    .await;

    Ok((user, tokens))
}

// --- Forced enrollment (2FA policy, #2805) ---

/// Resolve an enrollment ticket to the user it was minted for, re-checking that
/// enrollment is still the right thing to do.
///
/// The re-check is not paranoia. A ticket lives 10 minutes, and in that window
/// the user may have enrolled from another device or an administrator may have
/// relaxed the policy. Re-reading means the ticket can never be used to enrol a
/// *second* secret over an already-active one (which would silently invalidate
/// the authenticator the user just registered), and can never be used against an
/// account that has since been deactivated.
///
/// The ticket stands for the password it was issued on, so it is also refused
/// once that password changed. Returns the `password_changed_at` it was checked
/// against, for the write that completes the enrollment.
async fn resolve_enrollment_ticket(
    auth_service: &AuthService,
    ticket: &str,
) -> Result<(crate::services::auth_service::Claims, DateTime<Utc>)> {
    let claims = auth_service.validate_totp_enrollment_token(ticket)?;
    let user = auth_service.load_active_user(claims.sub).await?;
    AuthService::reject_if_password_changed_since(&user, &claims)?;

    if user.totp_enabled {
        // Already enrolled: the correct next step is the ordinary challenge, not
        // a second enrollment. Say so rather than clobbering the live secret.
        return Err(AppError::Validation(
            "TOTP is already enabled for this account. Sign in again and enter a code.".to_string(),
        ));
    }
    Ok((claims, user.password_changed_at))
}

/// Request body carrying an enrollment ticket issued by `POST /auth/login`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TotpEnrollSetupRequest {
    /// The `totp_token` returned alongside `totp_enrollment_required: true`.
    pub totp_token: String,
}

/// Request body completing forced enrollment.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TotpEnrollCompleteRequest {
    /// The `totp_token` returned alongside `totp_enrollment_required: true`.
    pub totp_token: String,
    /// The current 6-digit code from the authenticator that scanned the secret.
    pub code: String,
}

/// Successful forced enrollment: a real session *plus* the backup codes.
///
/// The session is returned here, in the same response that completes
/// enrollment, so a user subject to the policy is never left holding a valid
/// password and no way in.
#[derive(Debug, Serialize, ToSchema)]
pub struct TotpEnrollCompleteResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub token_type: String,
    pub must_change_password: bool,
    /// One-time recovery codes. Shown exactly once — they are stored hashed.
    pub backup_codes: Vec<String>,
}

/// Begin policy-required TOTP enrollment using a login-issued enrollment ticket.
#[utoipa::path(
    post,
    path = "/enroll/setup",
    context_path = "/api/v1/auth/totp",
    tag = "auth",
    request_body = TotpEnrollSetupRequest,
    responses(
        (status = 200, description = "TOTP secret and QR code URL for enrollment", body = TotpSetupResponse),
        (status = 400, description = "TOTP is already enabled for this account", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Invalid or expired enrollment ticket", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "TOTP was enabled for this account while the request ran", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn enroll_setup(
    State(state): State<SharedState>,
    Json(payload): Json<TotpEnrollSetupRequest>,
) -> Result<Json<TotpSetupResponse>> {
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
    // Deliberately does NOT consume the ticket's `jti`: a user who mistypes the
    // secret, or whose authenticator app is reinstalled mid-flow, must be able
    // to ask for a fresh QR code without starting the login over. Only
    // `/enroll/complete` consumes it, so the ticket still yields exactly one
    // session.
    let (claims, _) = resolve_enrollment_ticket(&auth_service, &payload.totp_token).await?;
    Ok(Json(provision_totp_secret(&state.db, claims.sub).await?))
}

/// Complete policy-required TOTP enrollment and receive a session.
#[utoipa::path(
    post,
    path = "/enroll/complete",
    context_path = "/api/v1/auth/totp",
    tag = "auth",
    request_body = TotpEnrollCompleteRequest,
    responses(
        (status = 200, description = "TOTP enrolled; session and backup codes returned", body = TotpEnrollCompleteResponse),
        (status = 400, description = "TOTP is already enabled, or /enroll/setup was not called first", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Invalid code, or invalid/expired/already-used enrollment ticket", body = crate::api::openapi::ErrorResponse),
    )
)]
pub async fn enroll_complete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<TotpEnrollCompleteRequest>,
) -> Result<Response> {
    let client_is_https = request_scheme_is_https(&headers);
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
    let (claims, password_changed_at) =
        resolve_enrollment_ticket(&auth_service, &payload.totp_token).await?;

    // Single-use, claimed BEFORE the code is checked — the same ordering
    // `/verify` uses (#1820). Otherwise one stolen ticket could be replayed to
    // brute-force the 6-digit code of a secret the attacker just provisioned.
    auth_service.consume_totp_pending_jti(&claims).await?;

    if let Err(e) = check_provisioned_totp_code(&state.db, claims.sub, &payload.code).await {
        audit_fire_and_forget(
            state.db.clone(),
            AuditEntry::new(AuditAction::LoginFailed, ResourceType::User)
                .with_request_client_ip()
                .user(claims.sub)
                .resource(claims.sub)
                .details_typed(crate::services::audit_export::details::AuthDetails {
                    username: None,
                    path: None,
                    method: Some("totp_enroll".to_owned()),
                    reason: Some("invalid_totp_code".to_owned()),
                    provider: None,
                    auth_method: None,
                }),
        )
        .await;
        return Err(e);
    }

    let (backup_codes, hashed_json) = mint_backup_codes().await?;
    // `Utc::now()` (not a caller `iat`, as `/enable` uses): there is no caller
    // session to preserve here — the whole point is that none was issued — and
    // any JWT predating enrollment was minted before the account satisfied the
    // policy, so invalidating all of them is correct.
    mark_totp_enabled(
        &state.db,
        claims.sub,
        &hashed_json,
        Utc::now(),
        password_changed_at,
    )
    .await?;
    invalidate_other_sessions(claims.sub, None);
    if let Err(e) = auth_service
        .revoke_all_refresh_token_families(claims.sub)
        .await
    {
        tracing::warn!(
            user_id = %claims.sub,
            error = %e,
            "Failed to revoke refresh-token families after forced TOTP enrollment",
        );
    }

    let (user, tokens) =
        issue_session_after_totp(&state, &auth_service, &claims, "totp_enrollment").await?;

    audit_fire_and_forget(
        state.db.clone(),
        totp_audit_entry(AuditAction::TotpEnabled, claims.sub),
    )
    .await;

    let body = TotpEnrollCompleteResponse {
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token.clone(),
        expires_in: tokens.expires_in,
        token_type: "Bearer".to_string(),
        must_change_password: user.must_change_password,
        backup_codes,
    };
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

// --- Disable ---

#[derive(Debug, Deserialize, ToSchema)]
pub struct TotpDisableRequest {
    /// The account password. Required for every account that has one; ignored
    /// for an account without a local password (SSO), which may leave it out.
    #[serde(default)]
    pub password: String,
    pub code: String,
}

/// Take `user_id` out of TOTP: secret, backup codes, the last accepted step
/// (so a code of a secret enrolled later in the same 30 seconds is not refused
/// as a replay) and the second-factor attempt count.
///
/// Shared by `/disable` and the administrator's reset. The caller has decided
/// that it may happen, and invalidates the sessions.
pub(crate) async fn clear_totp(conn: &mut sqlx::PgConnection, user_id: uuid::Uuid) -> Result<()> {
    sqlx::query!(
        "UPDATE users SET totp_secret = NULL, totp_enabled = false, totp_backup_codes = NULL, totp_verified_at = NULL WHERE id = $1",
        user_id
    )
    .execute(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query(crate::services::auth_service::CLEAR_TOTP_FAILURES_SQL)
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// Disable TOTP for the authenticated user (requires an interactive sign-in
/// session, a current TOTP code, and the password if the account has one)
#[utoipa::path(
    post,
    path = "/disable",
    context_path = "/api/v1/auth/totp",
    tag = "auth",
    request_body = TotpDisableRequest,
    responses(
        (status = 200, description = "TOTP disabled successfully"),
        (status = 401, description = "Invalid password or TOTP code", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Not an interactive sign-in session (API token or other credential)", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "The 2FA enforcement policy requires TOTP for this account", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn disable_totp(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    session: Option<Extension<InteractiveSession>>,
    Json(payload): Json<TotpDisableRequest>,
) -> Result<()> {
    auth.require_interactive_session(session.is_some(), "Disabling TOTP")?;
    // Verify password
    let user = sqlx::query!(
        r#"SELECT password_hash, totp_secret, totp_enabled, username, is_admin, is_service_account,
                  auth_provider as "auth_provider: crate::models::user::AuthProvider"
           FROM users WHERE id = $1"#,
        auth.user_id
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    // #2805: refuse while the enforcement policy covers this account. Without
    // this, a user under `required_for_*` could turn 2FA off and keep operating
    // on the current session until it expires — enforcement that only bites at
    // the next login is not enforcement. This creates no new lockout: disabling
    // already requires a valid current code, so anyone who can reach this point
    // can also still sign in.
    let (policy, _) = totp_policy::effective_policy(&state.db, state.config.totp_policy).await;
    if totp_policy::policy_requires_totp(
        policy,
        totp_policy::TotpSubject {
            auth_provider: user.auth_provider,
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            totp_enabled: user.totp_enabled,
        },
    ) {
        return Err(AppError::Conflict(format!(
            "Two-factor authentication is required for this account by the system policy \
             ({}). It cannot be disabled.",
            policy.as_str()
        )));
    }

    // GHSA-m2w5-qfxc-483x: a session holder must not get unlimited password
    // guesses here. The route sits behind the per-user password-change
    // limiter, and a wrong password counts toward the account lockout. A
    // password lockout does not refuse the route: like `/auth/login`, which
    // lets the correct password through a lock so a stranger's wrong
    // passwords cannot keep the owner out, the owner's correct password still
    // works here; the limiter and the count bound the guesses.
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));

    // Verify through the capped + spawn_blocking auth path so this bcrypt
    // verify is offloaded and load-shed-bounded exactly like password login,
    // rather than blocking a tokio worker inline.
    //
    // An account without a local password (SSO) has none to give, so there the
    // session and the current code decide (#7669). Everything after this, the
    // attempt budget and the replay check included, is the same for both.
    if let Some(password_hash) = &user.password_hash {
        if !AuthService::verify_password(&payload.password, password_hash).await? {
            auth_service.record_failed_password(auth.user_id).await?;
            return Err(AppError::Authentication("Invalid password".to_string()));
        }
    }

    // Verify TOTP code
    if !user.totp_enabled {
        return Err(AppError::Validation("TOTP is not enabled".to_string()));
    }

    let secret_str = user
        .totp_secret
        .ok_or_else(|| AppError::Authentication("TOTP not configured".to_string()))?;

    let totp = build_totp(decode_secret(&secret_str)?, user.username)?;

    // The same per-account budget as `/verify` (GHSA-xr4h-42j7-f7g9): a
    // session holder must not get unlimited guesses at the code that turns
    // 2FA off.
    reserve_totp_attempt_or_refuse(&state, &auth_service, auth.user_id, "totp_disable").await?;

    // Accepted once, as at `/verify`; the claim also resets the attempts.
    let accepted = match matching_step(&totp, &payload.code)? {
        Some(step) => auth_service.claim_totp_step(auth.user_id, step).await?,
        None => false,
    };
    if !accepted {
        return Err(AppError::Authentication("Invalid TOTP code".to_string()));
    }

    // Disable TOTP. `totp_verified_at` is cleared (NULL) so the DB-backed
    // credential-change watermark falls back to `password_changed_at` which
    // doesn't change here. To still invalidate other JWT sessions that were
    // issued under the TOTP-required policy, we set the in-memory watermark
    // explicitly via `invalidate_user_tokens_except_caller` below (#1370).
    //
    // In the same transaction: reset the password lockout counters, as a
    // successful login does (the password, if the account has one, and the
    // code were just verified).
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    clear_totp(&mut tx, auth.user_id).await?;
    sqlx::query(
        "UPDATE users SET failed_login_attempts = 0, \
         locked_until = NULL, last_failed_login_at = NULL WHERE id = $1",
    )
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    // Symmetric with `enable_totp`: removing 2FA is a credential change too.
    // Invalidate prior tokens issued under the stricter (TOTP-required)
    // policy while exempting the calling session so the user is not signed
    // out by their own disable action (#1370).
    invalidate_other_sessions(auth.user_id, auth.caller_iat_ms());

    // Refresh-token family revocation (#1146 / #1370): kill every refresh
    // JWT for this user across replicas so the OAuth refresh-grant cannot
    // mint a new access token from a stale refresh JWT minted under the
    // TOTP-required policy. Best-effort; logged on failure.
    let auth_service = AuthService::new(state.db.clone(), Arc::new(state.config.clone()));
    if let Err(e) = auth_service
        .revoke_all_refresh_token_families(auth.user_id)
        .await
    {
        tracing::warn!(
            user_id = %auth.user_id,
            error = %e,
            "Failed to revoke refresh-token families after TOTP disable",
        );
    }

    // Audit the credential-posture change and the mass session invalidation
    // it triggered (#386). Fire-and-forget, POST-commit, non-gating.
    audit_fire_and_forget(
        state.db.clone(),
        totp_audit_entry(AuditAction::TotpDisabled, auth.user_id),
    )
    .await;
    audit_fire_and_forget(
        state.db.clone(),
        sessions_invalidated_audit_entry(auth.user_id, auth.user_id, "totp_disable"),
    )
    .await;

    Ok(())
}

#[derive(OpenApi)]
#[openapi(
    paths(
        setup_totp,
        enable_totp,
        verify_totp,
        disable_totp,
        enroll_setup,
        enroll_complete,
    ),
    components(schemas(
        TotpSetupResponse,
        TotpCodeRequest,
        TotpEnableResponse,
        TotpVerifyRequest,
        TotpDisableRequest,
        TotpEnrollSetupRequest,
        TotpEnrollCompleteRequest,
        TotpEnrollCompleteResponse,
    ))
)]
pub struct TotpApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // TotpSetupResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_totp_setup_response_serialize() {
        let resp = TotpSetupResponse {
            secret: "JBSWY3DPEHPK3PXP".to_string(),
            qr_code_url:
                "otpauth://totp/ArtifactKeeper:admin?secret=JBSWY3DPEHPK3PXP&issuer=ArtifactKeeper"
                    .to_string(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["secret"], "JBSWY3DPEHPK3PXP");
        assert!(json["qr_code_url"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://"));
    }

    #[test]
    fn test_totp_setup_response_serialize_empty() {
        let resp = TotpSetupResponse {
            secret: "".to_string(),
            qr_code_url: "".to_string(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["secret"], "");
        assert_eq!(json["qr_code_url"], "");
    }

    // -----------------------------------------------------------------------
    // TotpCodeRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_totp_code_request() {
        let json = r#"{"code": "123456"}"#;
        let req: TotpCodeRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.code, "123456");
    }

    #[test]
    fn test_totp_code_request_empty_code() {
        let json = r#"{"code": ""}"#;
        let req: TotpCodeRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.code, "");
    }

    #[test]
    fn test_totp_code_request_missing_field() {
        let json = r#"{}"#;
        let result = serde_json::from_str::<TotpCodeRequest>(json);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // TotpEnableResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_totp_enable_response_serialize() {
        let resp = TotpEnableResponse {
            backup_codes: vec!["ABCD-1234".to_string(), "EFGH-5678".to_string()],
        };
        let json = serde_json::to_value(&resp).unwrap();
        let codes = json["backup_codes"].as_array().unwrap();
        assert_eq!(codes.len(), 2);
        assert_eq!(codes[0], "ABCD-1234");
        assert_eq!(codes[1], "EFGH-5678");
    }

    #[test]
    fn test_totp_enable_response_serialize_empty() {
        let resp = TotpEnableResponse {
            backup_codes: vec![],
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json["backup_codes"].as_array().unwrap().is_empty());
    }

    // -----------------------------------------------------------------------
    // TotpVerifyRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_totp_verify_request() {
        let json = r#"{"totp_token": "pending_abc123", "code": "654321"}"#;
        let req: TotpVerifyRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.totp_token, "pending_abc123");
        assert_eq!(req.code, "654321");
    }

    #[test]
    fn test_totp_verify_request_missing_code() {
        let json = r#"{"totp_token": "tok"}"#;
        let result = serde_json::from_str::<TotpVerifyRequest>(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_totp_verify_request_missing_token() {
        let json = r#"{"code": "123456"}"#;
        let result = serde_json::from_str::<TotpVerifyRequest>(json);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // TotpDisableRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_totp_disable_request() {
        let json = r#"{"password": "mypassword", "code": "123456"}"#;
        let req: TotpDisableRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.password, "mypassword");
        assert_eq!(req.code, "123456");
    }

    #[test]
    fn test_totp_disable_request_missing_password() {
        // An SSO account has no password to send (#7669). For an account with
        // one, the empty password is a wrong password.
        let json = r#"{"code": "123456"}"#;
        let req: TotpDisableRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.password, "");
    }

    #[test]
    fn test_totp_disable_request_missing_code() {
        let json = r#"{"password": "pass"}"#;
        let result = serde_json::from_str::<TotpDisableRequest>(json);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // build_totp helper
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_totp_success() {
        // Use a known valid secret (20 bytes for SHA1)
        let secret_bytes = vec![0u8; 20];
        let result = build_totp(secret_bytes, "testuser".to_string());
        assert!(result.is_ok());
    }

    #[test]
    fn test_build_totp_generates_6_digit_codes() {
        let secret_bytes = vec![
            0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef, 0x48, 0x65, 0x6c, 0x6c,
            0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef,
        ];
        let totp = build_totp(secret_bytes, "user@example.com".to_string()).unwrap();
        // Generate a code at a specific time
        let code = totp.generate(1_000_000_000);
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_build_totp_uses_correct_issuer() {
        let secret_bytes = vec![0u8; 20];
        let totp = build_totp(secret_bytes, "admin".to_string()).unwrap();
        let url = totp.get_url();
        assert!(url.contains("ArtifactKeeper"));
        assert!(url.contains("admin"));
    }

    #[test]
    fn test_build_totp_url_format() {
        let secret_bytes = vec![0u8; 20];
        let totp = build_totp(secret_bytes, "testuser".to_string()).unwrap();
        let url = totp.get_url();
        assert!(url.starts_with("otpauth://totp/"));
    }

    // -----------------------------------------------------------------------
    // decode_secret helper
    // -----------------------------------------------------------------------

    #[test]
    fn test_decode_secret_valid() {
        // JBSWY3DPEHPK3PXP is base32 for "Hello!\xde\xad\xbe\xef"
        let result = decode_secret("JBSWY3DPEHPK3PXP");
        assert!(result.is_ok());
        let bytes = result.unwrap();
        assert!(!bytes.is_empty());
    }

    #[test]
    fn test_decode_secret_round_trip() {
        // Generate a secret and decode it back
        let secret = Secret::generate_secret();
        let encoded = secret.to_encoded().to_string();
        let result = decode_secret(&encoded);
        assert!(result.is_ok());
    }

    #[test]
    fn test_decode_secret_invalid() {
        // "!!!invalid!!!" is not valid base32
        let result = decode_secret("!!!invalid!!!");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Backup code cleanup logic (from verify_totp)
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_code_clean_format() {
        assert_eq!(normalize_backup_code("ABCD-1234"), "ABCD1234");
    }

    #[test]
    fn test_backup_code_clean_already_clean() {
        assert_eq!(normalize_backup_code("ABCD1234"), "ABCD1234");
    }

    #[test]
    fn test_backup_code_clean_lowercase() {
        assert_eq!(normalize_backup_code("abcd-1234"), "ABCD1234");
    }

    #[test]
    fn test_is_live_backup_slot() {
        assert!(is_live_backup_slot("$2b$10$somehash"));
        assert!(!is_live_backup_slot(""));
    }

    // -----------------------------------------------------------------------
    // find_backup_code_index — first-match-wins over live slots, skips
    // consumed (empty) slots, and matches regardless of stored bcrypt cost
    // (verify reads the cost from the hash, so legacy cost-10 and newer
    // DEFAULT_COST hashes both verify).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_find_backup_code_index_matches_first_live_slot() {
        let clean = "1YUU4B8U";
        let hashed = vec![
            String::new(),                          // already consumed
            bcrypt::hash(clean, 4).expect("hash"),  // the match
            bcrypt::hash(clean, 4).expect("hash2"), // duplicate, must not win
        ];
        assert_eq!(find_backup_code_index(&hashed, clean).await, Some(1));
    }

    #[tokio::test]
    async fn test_find_backup_code_index_no_match() {
        let hashed = vec![bcrypt::hash("OTHERCODE", 4).expect("hash")];
        assert_eq!(find_backup_code_index(&hashed, "1YUU4B8U").await, None);
    }

    #[tokio::test]
    async fn test_find_backup_code_index_skips_empty() {
        let clean = "ABCD1234";
        let hashed = vec![String::new(), String::new()];
        assert_eq!(find_backup_code_index(&hashed, clean).await, None);
    }

    #[tokio::test]
    async fn test_find_backup_code_index_legacy_cost10_still_verifies() {
        // A pre-existing cost-10 hash (the old enable_totp default) must keep
        // verifying after the fix routes hashing through DEFAULT_COST.
        let clean = "C0ST10VR";
        let legacy = bcrypt::hash(clean, 10).expect("legacy cost-10 hash");
        let hashed = vec![legacy];
        assert_eq!(find_backup_code_index(&hashed, clean).await, Some(0));
    }

    /// #6730: a backup code stored as PBKDF2 (as a FIPS build will write it)
    /// verifies in every build, and a malformed PBKDF2 slot is skipped like
    /// any other non-matching slot (`unwrap_or(false)`), not a hard failure.
    #[tokio::test]
    async fn test_find_backup_code_index_verifies_pbkdf2_slots_6730() {
        use crate::services::password_pbkdf2::{phc_for_tests, Digest, MIN_ITERATIONS};
        let clean = "PBKDF2OK";
        let sha256 = phc_for_tests(Digest::Sha256, MIN_ITERATIONS, &[3u8; 16], clean);
        let sha512 = phc_for_tests(Digest::Sha512, MIN_ITERATIONS, &[4u8; 16], clean);
        let malformed = sha256.replace("$i=1000$", "$i=999$");
        let other = phc_for_tests(Digest::Sha512, MIN_ITERATIONS, &[5u8; 16], "OTHERCDE");

        let hashed = vec![
            String::new(),
            malformed.clone(),
            other.clone(),
            sha512.clone(),
            sha256.clone(),
        ];
        assert_eq!(find_backup_code_index(&hashed, clean).await, Some(3));
        assert_eq!(find_backup_code_index(&[sha256], clean).await, Some(0));
        assert_eq!(
            find_backup_code_index(&[malformed, other], clean).await,
            None
        );
        assert_eq!(find_backup_code_index(&[sha512], "PBKDF2NO").await, None);
    }

    // -----------------------------------------------------------------------
    // Backup codes JSON serialization/deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_codes_json_roundtrip() {
        let codes = vec!["hash1".to_string(), "hash2".to_string(), "".to_string()];
        let json = serde_json::to_string(&codes).unwrap();
        let parsed: Vec<String> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], "hash1");
        assert_eq!(parsed[2], "");
    }

    #[test]
    fn test_backup_codes_marking_used() {
        let hashed_codes = vec![
            "hash_a".to_string(),
            "hash_b".to_string(),
            "hash_c".to_string(),
        ];
        let mut codes = hashed_codes.clone();
        // Mark the second code as used
        codes[1] = String::new();
        assert_eq!(codes[0], "hash_a");
        assert_eq!(codes[1], "");
        assert_eq!(codes[2], "hash_c");
    }

    #[test]
    fn test_backup_codes_skip_empty_hashes() {
        let hashed_codes = ["".to_string(), "valid_hash".to_string(), "".to_string()];
        let non_empty: Vec<_> = hashed_codes.iter().filter(|h| !h.is_empty()).collect();
        assert_eq!(non_empty.len(), 1);
        assert_eq!(*non_empty[0], "valid_hash");
    }

    // -----------------------------------------------------------------------
    // Golden data written by v1.12.4 (#6729): read through the same private
    // helpers the login path uses.
    // -----------------------------------------------------------------------

    fn golden_1_12_4() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../test_fixtures/crypto-golden-1.12.4/fixtures.json"
        ))
        .expect("fixtures.json parses")
    }

    /// A seed 1.12.4 stored (base32, `users.totp_secret`) produces the same
    /// codes at the same instants, so enrolled authenticators keep working.
    #[test]
    fn totp_seeds_from_1_12_4_produce_the_same_codes() {
        let doc = golden_1_12_4();
        let seeds = doc["totp_seeds"].as_array().expect("totp_seeds");
        assert!(!seeds.is_empty());
        for seed in seeds {
            let secret = decode_secret(seed["secret_base32"].as_str().expect("secret"))
                .expect("stored seed decodes");
            let totp = build_totp(secret, seed["username"].as_str().expect("user").to_string())
                .expect("TOTP builds");
            for code in seed["codes"].as_array().expect("codes") {
                let unix = code["unix"].as_u64().expect("unix");
                let expected = code["code"].as_str().expect("code");
                assert_eq!(totp.generate(unix), expected);
                assert!(totp.check(expected, unix));
            }
        }
    }

    /// Backup-code hashes 1.12.4 stored (DEFAULT_COST and the legacy cost 10)
    /// still match the code the user types, dashes and case as typed.
    #[tokio::test]
    async fn totp_backup_code_hashes_from_1_12_4_verify() {
        let doc = golden_1_12_4();
        let rows = doc["totp_backup_codes"]
            .as_array()
            .expect("totp_backup_codes");
        let hashes: Vec<String> = rows
            .iter()
            .map(|r| r["hash"].as_str().expect("hash").to_string())
            .collect();
        assert!(hashes.iter().any(|h| h.starts_with("$2b$12$")));
        assert!(hashes.iter().any(|h| h.starts_with("$2b$10$")));
        for (idx, row) in rows.iter().enumerate() {
            let typed = row["code"].as_str().expect("code").to_lowercase();
            let clean = normalize_backup_code(&typed);
            assert_eq!(find_backup_code_index(&hashes, &clean).await, Some(idx));
        }
        assert_eq!(find_backup_code_index(&hashes, "NOTACODE").await, None);
    }
}

// ---------------------------------------------------------------------------
// TOTP enable/disable must invalidate tokens issued before the change so
// stale refresh tokens cannot bypass the new (or old) factor via
// refresh-grant. DB-backed because the bug is observable only after
// `is_token_invalidated` is consulted with a real user row in place.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod totp_token_invalidation_regression_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::auth_service::is_token_invalidated;
    use chrono::Utc;
    use uuid::Uuid;

    /// Pre-fix `enable_totp` UPDATEd `users.totp_enabled = true` but did not
    /// bump the credential-invalidation timestamp. A refresh token issued
    /// *before* TOTP was enabled stayed valid until natural expiry, letting
    /// the bearer swap it for a fresh access token via the refresh-grant
    /// path — bypassing the new factor. This test pins the invalidation
    /// call.
    #[tokio::test]
    async fn enable_totp_invalidates_pre_change_user_tokens() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;

        let secret = totp_rs::Secret::generate_secret();
        let secret_b32 = secret.to_encoded().to_string();
        let secret_bytes = secret.to_bytes().expect("secret bytes");
        sqlx::query("UPDATE users SET totp_secret = $1 WHERE id = $2")
            .bind(&secret_b32)
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("set totp_secret");

        let storage_dir =
            std::env::temp_dir().join(format!("totp-invalidate-enable-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");
        let state = tdh::build_state(pool.clone(), storage_dir.to_str().unwrap());
        let totp = build_totp(secret_bytes, format!("test-{user_id}")).expect("build totp");
        let code = totp.generate_current().expect("generate code");

        let auth = AuthExtension {
            user_id,
            username: format!("test-{user_id}"),
            email: format!("test-{user_id}@example.test"),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            // Session JWT caller issued now: only tokens older than it are
            // invalidated. Non-JWT callers are refused by the session gate.
            iat_ms: Some(Utc::now().timestamp_millis()),
        };

        // Token issued one minute before the change (millisecond issued-at,
        // matching `Claims::effective_iat_ms`) — should fail
        // is_token_invalidated after enable_totp runs.
        let pre_change_iat = Utc::now().timestamp_millis() - 60_000;
        assert!(
            !is_token_invalidated(user_id, pre_change_iat),
            "fresh user must not be pre-invalidated"
        );

        let result = enable_totp(
            State(state),
            Extension(auth),
            Some(Extension(InteractiveSession)),
            Json(TotpCodeRequest { code }),
        )
        .await;

        // Cleanup BEFORE assertions so DB stays clean even on failure.
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert!(
            result.is_ok(),
            "enable_totp must succeed: {:?}",
            result.err()
        );
        assert!(
            is_token_invalidated(user_id, pre_change_iat),
            "enable_totp must invalidate tokens issued before this point"
        );
    }

    /// Companion regression for the #1370 carve-out: when `enable_totp` is
    /// called with a `TokenIat` matching a recent token, the calling token
    /// itself must NOT be invalidated, while older tokens still are.
    ///
    /// Pre-#1370 the handler unconditionally bumped the in-memory watermark
    /// to `NOW()` and `totp_verified_at` to `NOW()`, so a release-gate run
    /// that re-used the just-issued login token to disable TOTP saw a 401
    /// on every subsequent request.
    #[tokio::test]
    async fn enable_totp_exempts_caller_iat_from_invalidation() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;

        let secret = totp_rs::Secret::generate_secret();
        let secret_b32 = secret.to_encoded().to_string();
        let secret_bytes = secret.to_bytes().expect("secret bytes");
        sqlx::query("UPDATE users SET totp_secret = $1 WHERE id = $2")
            .bind(&secret_b32)
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("set totp_secret");

        let storage_dir =
            std::env::temp_dir().join(format!("totp-exempt-enable-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");
        let state = tdh::build_state(pool.clone(), storage_dir.to_str().unwrap());
        let totp = build_totp(secret_bytes, format!("test-{user_id}")).expect("build totp");
        let code = totp.generate_current().expect("generate code");

        // The caller's token was issued "now" (millisecond `iat_ms`, as the
        // middleware now supplies via `Claims::effective_iat_ms`); tokens
        // issued before now must be killed; the caller's own token must
        // survive. An older token from the SAME second (caller - 1 ms) must
        // also be caught now that the watermark is millisecond-precise.
        let caller_iat_ms = Utc::now().timestamp_millis();
        let pre_caller_iat_ms = caller_iat_ms - 60_000;
        let older_same_second_ms = caller_iat_ms - 1;

        // The calling JWT's issued-at now travels on `AuthExtension::iat_ms`
        // (folded from the former separate `TokenIat` extension, #1394).
        let auth = AuthExtension {
            user_id,
            username: format!("test-{user_id}"),
            email: format!("test-{user_id}@example.test"),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: Some(caller_iat_ms),
        };

        let result = enable_totp(
            State(state),
            Extension(auth),
            Some(Extension(InteractiveSession)),
            Json(TotpCodeRequest { code }),
        )
        .await;

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert!(
            result.is_ok(),
            "enable_totp must succeed: {:?}",
            result.err()
        );
        assert!(
            !is_token_invalidated(user_id, caller_iat_ms),
            "calling token (iat == watermark anchor) must NOT be invalidated"
        );
        assert!(
            is_token_invalidated(user_id, pre_caller_iat_ms),
            "tokens issued strictly before the caller's iat must be invalidated"
        );
        assert!(
            is_token_invalidated(user_id, older_same_second_ms),
            "an older token from the SAME second must now be invalidated (ms precision)"
        );
    }

    /// Symmetric check for `disable_totp`. Removing 2FA is also a credential
    /// change and must invalidate tokens issued under the stricter (TOTP-
    /// required) policy.
    #[tokio::test]
    async fn disable_totp_invalidates_pre_change_user_tokens() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;

        // disable_totp wants the user to have totp_enabled=true, a real
        // password_hash to bcrypt-verify against, and a totp_secret. Set all
        // three directly.
        let pwd_hash = bcrypt::hash("real-test-password", 4).expect("bcrypt hash");
        let secret = totp_rs::Secret::generate_secret();
        let secret_b32 = secret.to_encoded().to_string();
        let secret_bytes = secret.to_bytes().expect("secret bytes");
        sqlx::query(
            "UPDATE users SET totp_secret = $1, totp_enabled = true, password_hash = $2 \
             WHERE id = $3",
        )
        .bind(&secret_b32)
        .bind(&pwd_hash)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("set totp+password");

        let storage_dir =
            std::env::temp_dir().join(format!("totp-invalidate-disable-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");
        let state = tdh::build_state(pool.clone(), storage_dir.to_str().unwrap());
        let totp = build_totp(secret_bytes, format!("test-{user_id}")).expect("build totp");
        let code = totp.generate_current().expect("generate code");

        let auth = AuthExtension {
            user_id,
            username: format!("test-{user_id}"),
            email: format!("test-{user_id}@example.test"),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: Some(Utc::now().timestamp_millis()),
        };

        let pre_change_iat = Utc::now().timestamp_millis() - 60_000;
        // Note: enable_totp already invalidates by other tests' side effects
        // potentially, but `tdh::create_user` returns a fresh Uuid, so this
        // user_id has never been invalidated before.
        assert!(!is_token_invalidated(user_id, pre_change_iat));

        // Sessions issued before the change must be invalidated, as in #1146.
        let result = disable_totp(
            State(state),
            Extension(auth),
            Some(Extension(InteractiveSession)),
            Json(TotpDisableRequest {
                password: "real-test-password".to_string(),
                code,
            }),
        )
        .await;

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert!(
            result.is_ok(),
            "disable_totp must succeed: {:?}",
            result.err()
        );
        assert!(
            is_token_invalidated(user_id, pre_change_iat),
            "disable_totp must invalidate tokens issued before this point"
        );
    }

    /// #1370 regression: `disable_totp` called with the calling session's
    /// `TokenIat` must return 2xx, exempt the caller from invalidation, and
    /// leave `users.totp_enabled = false` so a subsequent `/auth/me` call
    /// reports the correct state.
    ///
    /// This is the unit-level companion of the release-gate assertion
    /// `auth-totp-disable / Disable succeeds with correct password and TOTP
    /// code` + `User profile shows totp_enabled = false after disable`.
    #[tokio::test]
    async fn disable_totp_returns_ok_and_clears_totp_enabled_for_caller() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;

        let pwd_hash = bcrypt::hash("real-test-password", 4).expect("bcrypt hash");
        let secret = totp_rs::Secret::generate_secret();
        let secret_b32 = secret.to_encoded().to_string();
        let secret_bytes = secret.to_bytes().expect("secret bytes");
        sqlx::query(
            "UPDATE users SET totp_secret = $1, totp_enabled = true, password_hash = $2 \
             WHERE id = $3",
        )
        .bind(&secret_b32)
        .bind(&pwd_hash)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("set totp+password");

        let storage_dir =
            std::env::temp_dir().join(format!("totp-exempt-disable-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");
        let state = tdh::build_state(pool.clone(), storage_dir.to_str().unwrap());
        let totp = build_totp(secret_bytes, format!("test-{user_id}")).expect("build totp");
        let code = totp.generate_current().expect("generate code");

        let caller_iat_ms = Utc::now().timestamp_millis();
        let pre_caller_iat_ms = caller_iat_ms - 60_000;
        let older_same_second_ms = caller_iat_ms - 1;

        // The calling JWT's issued-at now travels on `AuthExtension::iat_ms`
        // (folded from the former separate `TokenIat` extension, #1394).
        let auth = AuthExtension {
            user_id,
            username: format!("test-{user_id}"),
            email: format!("test-{user_id}@example.test"),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: Some(caller_iat_ms),
        };

        let result = disable_totp(
            State(state),
            Extension(auth),
            Some(Extension(InteractiveSession)),
            Json(TotpDisableRequest {
                password: "real-test-password".to_string(),
                code,
            }),
        )
        .await;

        // Read post-disable state BEFORE cleanup so the assertion can
        // exercise what `/auth/me` would observe.
        let totp_enabled_after: Option<bool> =
            sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .ok();

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert!(
            result.is_ok(),
            "disable_totp must return Ok with correct creds + caller iat: {:?}",
            result.err()
        );
        assert_eq!(
            totp_enabled_after,
            Some(false),
            "users.totp_enabled must be false after disable (drives /auth/me response)"
        );
        assert!(
            !is_token_invalidated(user_id, caller_iat_ms),
            "calling token must survive its own disable (#1370)"
        );
        assert!(
            is_token_invalidated(user_id, pre_caller_iat_ms),
            "older tokens must still be invalidated by disable"
        );
        assert!(
            is_token_invalidated(user_id, older_same_second_ms),
            "an older token from the SAME second must now be invalidated (ms precision)"
        );
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod totp_verify_hardening_tests {
    //! Regression coverage for the round-3 2FA hardening:
    //!  * #1819 — `verify_totp` must persist the refresh `jti` so RFC 6819
    //!    replay detection works for 2FA sessions.
    //!  * #1820 — the `totp_pending` token must be single-use (a second
    //!    `/verify` with the same token is rejected).
    //!  * #1822 — backup-code consumption must serialize so one code cannot
    //!    authenticate concurrent sessions.
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::models::user::User;
    use uuid::Uuid;

    /// Enrol a fresh user in TOTP with the given backup-code hashes and return
    /// everything a `verify_totp` call needs: the handler state, a TOTP secret
    /// for generating live codes, and a freshly minted single-use pending
    /// token signed with the same key the handler validates against.
    async fn setup_totp_user(
        pool: &sqlx::PgPool,
        backup_hashes: &[String],
    ) -> (User, SharedState, Vec<u8>, String, std::path::PathBuf) {
        let fx = tdh::create_totp_user(pool, backup_hashes).await;
        let auth_service = AuthService::new(pool.clone(), Arc::new(fx.state.config.clone()));
        let pending = auth_service
            .generate_totp_pending_token(&fx.user)
            .expect("pending token");
        (fx.user, fx.state, fx.secret_bytes, pending, fx.storage_dir)
    }

    async fn cleanup(pool: &sqlx::PgPool, user_id: Uuid, dir: &std::path::Path) {
        let _ = sqlx::query("DELETE FROM totp_pending_jti WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #1819 + #1820: a TOTP code verify persists the refresh `jti`, and the
    /// pending token cannot be reused for a second verify.
    #[tokio::test]
    async fn verify_persists_refresh_jti_and_pending_token_is_single_use() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, state, secret_bytes, pending, dir) = setup_totp_user(&pool, &[]).await;
        let user_id = user.id;
        let totp = build_totp(secret_bytes, format!("test-{user_id}")).expect("build totp");
        let code = totp.generate_current().expect("code");

        let first = verify_totp(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: pending.clone(),
                code: code.clone(),
            }),
        )
        .await;

        // Replay the SAME pending token (a fresh valid code, to isolate the
        // single-use property from code validity).
        let code2 = totp.generate_current().expect("code");
        let replay = verify_totp(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: pending,
                code: code2,
            }),
        )
        .await;

        let jti_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM refresh_token_jti WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .expect("count jti");

        cleanup(&pool, user_id, &dir).await;

        assert!(
            first.is_ok(),
            "first verify must succeed: {:?}",
            first.err()
        );
        assert_eq!(
            jti_rows, 1,
            "verify_totp must persist exactly one refresh_token_jti row (#1819)"
        );
        assert!(
            replay.is_err(),
            "reusing a consumed pending token must be rejected (#1820)"
        );
    }

    /// A ticket issued before a password reset ends in no session.
    #[tokio::test]
    async fn verify_refuses_a_ticket_from_before_a_password_change() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, state, secret_bytes, pending, dir) = setup_totp_user(&pool, &[]).await;
        let user_id = user.id;
        // Past the clock-skew tolerance of the comparison.
        sqlx::query(
            "UPDATE users SET password_changed_at = NOW() + INTERVAL '10 seconds' WHERE id = $1",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("change the password");
        let totp = build_totp(secret_bytes, format!("test-{user_id}")).expect("build totp");
        let result = verify_totp(
            State(state),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: pending,
                code: totp.generate_current().expect("code"),
            }),
        )
        .await;
        let sessions: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM refresh_token_jti WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .expect("count jti");
        cleanup(&pool, user_id, &dir).await;

        assert!(matches!(result, Err(AppError::Authentication(_))));
        assert_eq!(sessions, 0);
    }

    /// #6505: TOTP verify issues a browser session, so like every other
    /// completed sign-in it removes an OIDC logout hint an earlier sign-in in
    /// this browser left behind.
    #[tokio::test]
    async fn verify_removes_an_earlier_oidc_logout_hint_6505() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user, state, secret_bytes, pending, dir) = setup_totp_user(&pool, &[]).await;
        let user_id = user.id;
        let totp = build_totp(secret_bytes, format!("test-{user_id}")).expect("build totp");
        let code = totp.generate_current().expect("code");
        let response = verify_totp(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: pending,
                code,
            }),
        )
        .await;
        cleanup(&pool, user_id, &dir).await;

        let response = response.expect("verify succeeds");
        let cookies: Vec<String> = response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(
            cookies.iter().any(|c| c.starts_with("ak_access_token=")),
            "{cookies:?}"
        );
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("ak_oidc_logout_hint=;") && c.contains("Max-Age=0")),
            "verify must remove the earlier OIDC logout hint: {cookies:?}"
        );
    }

    /// #1822: the same backup code presented by concurrent verifies must
    /// authenticate at most once. The single-use pending token already caps a
    /// single login to one verify, so each concurrent attempt uses its own
    /// freshly minted pending token (the realistic worst case) — the
    /// `FOR UPDATE` row lock is what must serialize consumption.
    #[tokio::test]
    async fn backup_code_consumed_at_most_once_under_concurrency() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let backup_plain = "1YUU4B8U";
        let hash = bcrypt::hash(backup_plain, 4).expect("hash");
        let (user, state, _secret, _pending, dir) = setup_totp_user(&pool, &[hash]).await;
        let user_id = user.id;

        // Mint one valid pending token per concurrent request (single-use
        // tokens mean an attacker would re-login to feed the race).
        let cfg = Arc::new(state.config.clone());
        let svc = AuthService::new(pool.clone(), cfg);

        let mut handles = Vec::new();
        for _ in 0..16 {
            let token = svc.generate_totp_pending_token(&user).expect("pending");
            let st = state.clone();
            handles.push(tokio::spawn(async move {
                verify_totp(
                    State(st),
                    HeaderMap::new(),
                    Json(TotpVerifyRequest {
                        totp_token: token,
                        code: "1YUU-4B8U".to_string(),
                    }),
                )
                .await
                .is_ok()
            }));
        }
        let mut successes = 0;
        for h in handles {
            if h.await.unwrap_or(false) {
                successes += 1;
            }
        }

        let remaining: Option<String> =
            sqlx::query_scalar("SELECT totp_backup_codes FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .ok()
                .flatten();

        cleanup(&pool, user_id, &dir).await;

        assert_eq!(
            successes, 1,
            "a single backup code must authenticate exactly one concurrent verify (#1822)"
        );
        let codes: Vec<String> =
            serde_json::from_str(&remaining.unwrap_or_default()).unwrap_or_default();
        assert!(
            codes.iter().all(|c| c.is_empty()),
            "the consumed backup-code slot must be cleared"
        );
    }

    /// #6730: `verify_totp` accepts a backup code whose stored hash is PBKDF2,
    /// consumes exactly that slot, and leaves the other slots untouched.
    #[tokio::test]
    async fn backup_code_stored_as_pbkdf2_verifies_and_is_consumed_6730() {
        use crate::services::password_pbkdf2::{phc_for_tests, Digest, MIN_ITERATIONS};
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let other = phc_for_tests(Digest::Sha256, MIN_ITERATIONS, &[1u8; 16], "ZZZZ9999");
        let mine = phc_for_tests(Digest::Sha512, MIN_ITERATIONS, &[2u8; 16], "7KQ2M4PX");
        let (user, state, _secret, pending, dir) =
            setup_totp_user(&pool, &[other.clone(), mine]).await;
        let user_id = user.id;

        let wrong = verify_totp(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: pending,
                code: "7KQ2-M4PY".to_string(),
            }),
        )
        .await;
        let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        let pending = svc.generate_totp_pending_token(&user).expect("pending");
        let ok = verify_totp(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: pending,
                code: "7kq2-m4px".to_string(),
            }),
        )
        .await;

        let remaining: Option<String> =
            sqlx::query_scalar("SELECT totp_backup_codes FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .ok()
                .flatten();
        cleanup(&pool, user_id, &dir).await;

        assert!(wrong.is_err(), "a wrong backup code must be rejected");
        assert!(ok.is_ok(), "PBKDF2 backup code must verify: {:?}", ok.err());
        let codes: Vec<String> =
            serde_json::from_str(&remaining.unwrap_or_default()).unwrap_or_default();
        assert_eq!(
            codes,
            vec![other, String::new()],
            "only the used slot is cleared"
        );
    }
}

/// DB-backed tests for the auth-event audit trail added in #386 (#1617
/// Phase 1): TOTP enable, disable and login-verify must each emit the right
/// audit rows, while a failed 2FA verify emits `LOGIN_FAILED`. Each test
/// no-ops when `DATABASE_URL` is unset (`tdh::try_pool`).
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod totp_audit_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    /// An interactive session principal: the TOTP management routes refuse
    /// anything else.
    fn session_auth(user_id: uuid::Uuid, username: &str) -> AuthExtension {
        AuthExtension {
            iat_ms: Some(Utc::now().timestamp_millis()),
            ..tdh::make_auth(user_id, username)
        }
    }

    /// Pick a 6-digit code guaranteed to differ from the live TOTP code so the
    /// verify path takes the failure branch deterministically.
    fn wrong_code(current: &str) -> String {
        if current == "000000" {
            "111111".to_string()
        } else {
            "000000".to_string()
        }
    }

    #[tokio::test]
    async fn enable_totp_emits_totp_enabled_and_sessions_invalidated() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = tdh::create_totp_user(&pool, &[]).await;
        let user_id = fx.user.id;
        // The fixture enrols the user; enable only runs on a provisioned,
        // not yet enabled secret.
        sqlx::query("UPDATE users SET totp_enabled = false WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("provisioned, not enabled");
        let auth = session_auth(user_id, &fx.user.username);
        let totp = build_totp(fx.secret_bytes.clone(), fx.user.username.clone()).expect("totp");
        let code = totp.generate_current().expect("code");

        let res = enable_totp(
            State(fx.state.clone()),
            Extension(auth),
            Some(Extension(InteractiveSession)),
            Json(TotpCodeRequest { code }),
        )
        .await;

        // #2522: audit writes are fire-and-forget (spawned) — poll for each.
        let enabled = tdh::audit_count_eventually(&pool, user_id, "TOTP_ENABLED", 1).await;
        let invalidated =
            tdh::audit_count_eventually(&pool, user_id, "SESSIONS_INVALIDATED", 1).await;
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);

        assert!(res.is_ok(), "enable_totp failed: {:?}", res.err());
        assert_eq!(enabled, 1, "enable_totp MUST write one TOTP_ENABLED row");
        assert_eq!(
            invalidated, 1,
            "enable_totp MUST write one SESSIONS_INVALIDATED row"
        );
    }

    #[tokio::test]
    async fn disable_totp_emits_totp_disabled_and_sessions_invalidated() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = tdh::create_totp_user(&pool, &[]).await;
        let user_id = fx.user.id;
        let password = "Disable!2026pw";
        let hash = bcrypt::hash(password, 4).expect("hash password");
        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(&hash)
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("seed password hash");
        let auth = session_auth(user_id, &fx.user.username);
        let totp = build_totp(fx.secret_bytes.clone(), fx.user.username.clone()).expect("totp");
        let code = totp.generate_current().expect("code");

        let res = disable_totp(
            State(fx.state.clone()),
            Extension(auth),
            Some(Extension(InteractiveSession)),
            Json(TotpDisableRequest {
                password: password.to_string(),
                code,
            }),
        )
        .await;

        // #2522: audit writes are fire-and-forget (spawned) — poll for each.
        let disabled = tdh::audit_count_eventually(&pool, user_id, "TOTP_DISABLED", 1).await;
        let invalidated =
            tdh::audit_count_eventually(&pool, user_id, "SESSIONS_INVALIDATED", 1).await;
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);

        assert!(res.is_ok(), "disable_totp failed: {:?}", res.err());
        assert_eq!(disabled, 1, "disable_totp MUST write one TOTP_DISABLED row");
        assert_eq!(
            invalidated, 1,
            "disable_totp MUST write one SESSIONS_INVALIDATED row"
        );
    }

    #[tokio::test]
    async fn verify_totp_success_emits_login_and_wrong_code_emits_login_failed() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = tdh::create_totp_user(&pool, &[]).await;
        let user_id = fx.user.id;
        let svc = AuthService::new(pool.clone(), Arc::new(fx.state.config.clone()));
        let totp = build_totp(fx.secret_bytes.clone(), fx.user.username.clone()).expect("totp");

        // Wrong-code attempt -> LOGIN_FAILED (fresh single-use pending token).
        let bad_pending = svc.generate_totp_pending_token(&fx.user).expect("pending");
        let current = totp.generate_current().expect("code");
        let bad = verify_totp(
            State(fx.state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: bad_pending,
                code: wrong_code(&current),
            }),
        )
        .await;

        // Successful verify -> LOGIN (a second fresh pending token + live code).
        let ok_pending = svc.generate_totp_pending_token(&fx.user).expect("pending");
        let code = totp.generate_current().expect("code");
        let ok = verify_totp(
            State(fx.state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: ok_pending,
                code,
            }),
        )
        .await;

        // #2522: audit writes are fire-and-forget (spawned) — poll for each.
        let logins = tdh::audit_count_eventually(&pool, user_id, "LOGIN", 1).await;
        let failed = tdh::audit_count_eventually(&pool, user_id, "LOGIN_FAILED", 1).await;
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);

        assert!(bad.is_err(), "wrong TOTP code must be rejected");
        assert!(
            ok.is_ok(),
            "verify with live code must succeed: {:?}",
            ok.err()
        );
        assert_eq!(logins, 1, "successful TOTP verify MUST write one LOGIN row");
        assert_eq!(
            failed, 1,
            "a wrong-code TOTP verify MUST write one LOGIN_FAILED row"
        );
    }

    #[tokio::test]
    async fn verify_totp_on_non_2fa_user_emits_login_failed() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = tdh::create_totp_user(&pool, &[]).await;
        let user_id = fx.user.id;
        // Flip the DB row so the handler takes the "TOTP not enabled" branch.
        sqlx::query("UPDATE users SET totp_enabled = false WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("clear totp_enabled");
        let svc = AuthService::new(pool.clone(), Arc::new(fx.state.config.clone()));
        let pending = svc.generate_totp_pending_token(&fx.user).expect("pending");

        let res = verify_totp(
            State(fx.state.clone()),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: pending,
                code: "000000".to_string(),
            }),
        )
        .await;

        // #2522: audit writes are fire-and-forget (spawned) — poll for it.
        let failed = tdh::audit_count_eventually(&pool, user_id, "LOGIN_FAILED", 1).await;
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);

        assert!(
            res.is_err(),
            "verify against a non-2FA user must be rejected"
        );
        assert_eq!(
            failed, 1,
            "a TOTP verify against a user without 2FA MUST write one LOGIN_FAILED row"
        );
    }

    use axum::http::StatusCode;

    // -----------------------------------------------------------------------
    // #2805 — forced TOTP enrollment. These exercise the policy-driven flow
    // end to end against Postgres; they no-op cleanly when DATABASE_URL is
    // unset, and CI provisions Postgres before `cargo test --lib`.
    // -----------------------------------------------------------------------

    /// Seed an active local user with NO TOTP, plus a state, and mint a real
    /// enrollment ticket for them. Mirrors what `POST /auth/login` hands back
    /// under a `required_*` policy.
    async fn enrollment_fixture(
        pool: &sqlx::PgPool,
    ) -> (uuid::Uuid, SharedState, String, std::path::PathBuf) {
        let fx = tdh::create_totp_user(pool, &[]).await;
        // Undo the fixture's enrollment: the point here is a user who has NOT
        // enrolled yet.
        sqlx::query(
            "UPDATE users SET totp_enabled = false, totp_secret = NULL, \
             totp_backup_codes = NULL WHERE id = $1",
        )
        .bind(fx.user.id)
        .execute(pool)
        .await
        .expect("clear totp");

        let svc = AuthService::new(pool.clone(), Arc::new(fx.state.config.clone()));
        let mut user = fx.user.clone();
        user.totp_enabled = false;
        user.totp_secret = None;
        let ticket = svc
            .generate_totp_enrollment_token(&user)
            .expect("enrollment ticket");
        (fx.user.id, fx.state, ticket, fx.storage_dir)
    }

    /// The whole point of the design: a user the policy covers can go from
    /// "correct password, no session" to "session" without any other
    /// credential, inside one login. If this breaks, enabling the policy locks
    /// people out.
    #[tokio::test]
    async fn enroll_setup_then_complete_issues_a_session_and_backup_codes() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, state, ticket, storage_dir) = enrollment_fixture(&pool).await;

        let setup = enroll_setup(
            State(state.clone()),
            Json(TotpEnrollSetupRequest {
                totp_token: ticket.clone(),
            }),
        )
        .await
        .expect("enroll setup");
        assert!(setup.0.qr_code_url.starts_with("otpauth://"));

        let secret_bytes = decode_secret(&setup.0.secret).expect("decode secret");
        let code = build_totp(secret_bytes, format!("test-{user_id}"))
            .expect("totp")
            .generate_current()
            .expect("code");

        let res = enroll_complete(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpEnrollCompleteRequest {
                totp_token: ticket.clone(),
                code: code.clone(),
            }),
        )
        .await;

        let enabled: Option<bool> =
            sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&pool)
                .await
                .expect("read totp_enabled");

        // A used ticket must not work a second time.
        let replay = enroll_complete(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpEnrollCompleteRequest {
                totp_token: ticket,
                code,
            }),
        )
        .await;

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        let response = res.expect("enroll complete must succeed");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .get_all(axum::http::header::SET_COOKIE)
                .iter()
                .count()
                > 0,
            "completing enrollment must set the session cookies a login would"
        );
        assert_eq!(enabled, Some(true), "TOTP must be enabled after enrollment");
        assert!(
            replay.is_err(),
            "an enrollment ticket must yield exactly one session"
        );
    }

    /// Token-type separation: an enrollment ticket must never be redeemable at
    /// `/verify`, which would hand out a session to someone who has proven no
    /// second factor at all.
    #[tokio::test]
    async fn enrollment_ticket_is_rejected_by_verify() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, state, ticket, storage_dir) = enrollment_fixture(&pool).await;

        let res = verify_totp(
            State(state),
            HeaderMap::new(),
            Json(TotpVerifyRequest {
                totp_token: ticket,
                code: "000000".to_string(),
            }),
        )
        .await;

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
        assert!(res.is_err(), "an enroll ticket must not satisfy /verify");
    }

    /// And the converse: a `totp_pending` verification ticket must not drive
    /// enrollment.
    #[tokio::test]
    async fn pending_ticket_is_rejected_by_enroll_setup() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = tdh::create_totp_user(&pool, &[]).await;
        let svc = AuthService::new(pool.clone(), Arc::new(fx.state.config.clone()));
        let pending = svc
            .generate_totp_pending_token(&fx.user)
            .expect("pending token");

        let res = enroll_setup(
            State(fx.state.clone()),
            Json(TotpEnrollSetupRequest {
                totp_token: pending,
            }),
        )
        .await;

        tdh::cleanup_user(&pool, fx.user.id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);
        assert!(res.is_err(), "a pending ticket must not drive enrollment");
    }

    /// A ticket must not clobber a secret the user has since enrolled from
    /// another device.
    #[tokio::test]
    async fn enroll_setup_refuses_when_totp_is_already_enabled() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, state, ticket, storage_dir) = enrollment_fixture(&pool).await;
        sqlx::query("UPDATE users SET totp_enabled = true WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("re-enable");

        let res = enroll_setup(
            State(state),
            Json(TotpEnrollSetupRequest { totp_token: ticket }),
        )
        .await;

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
        assert!(res.is_err(), "must not re-provision over a live secret");
    }

    /// `/enroll/setup` may be called repeatedly (reinstalled authenticator,
    /// mistyped secret) — only `/enroll/complete` consumes the ticket.
    #[tokio::test]
    async fn enroll_setup_may_be_repeated_with_the_same_ticket() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, state, ticket, storage_dir) = enrollment_fixture(&pool).await;

        let first = enroll_setup(
            State(state.clone()),
            Json(TotpEnrollSetupRequest {
                totp_token: ticket.clone(),
            }),
        )
        .await;
        let second = enroll_setup(
            State(state),
            Json(TotpEnrollSetupRequest { totp_token: ticket }),
        )
        .await;

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
        assert!(first.is_ok() && second.is_ok(), "setup must be repeatable");
    }

    /// A ticket from before a password change is refused by both enrollment
    /// routes before it changes the account, its sessions or itself.
    #[tokio::test]
    async fn enrollment_ticket_from_before_a_password_change_changes_nothing() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, state, ticket, storage_dir) = enrollment_fixture(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        let setup = |ticket: String| {
            enroll_setup(
                State(state.clone()),
                Json(TotpEnrollSetupRequest { totp_token: ticket }),
            )
        };
        // Control: the ticket works before the change.
        let secret = setup(ticket.clone()).await.expect("fresh ticket").0.secret;

        // Past the clock-skew tolerance of the comparison.
        sqlx::query(
            "UPDATE users SET password_changed_at = NOW() + INTERVAL '10 seconds' WHERE id = $1",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("change the password");
        let user = svc.load_active_user(user_id).await.expect("user");
        let session = svc.generate_tokens(&user).expect("mint");
        svc.persist_refresh_jti_from_pair(&session, user_id)
            .await
            .expect("a session of the owner");

        let again = setup(ticket.clone()).await;
        let code = build_totp(
            decode_secret(&secret).expect("decode secret"),
            format!("test-{user_id}"),
        )
        .expect("totp")
        .generate_current()
        .expect("code");
        let complete = enroll_complete(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpEnrollCompleteRequest {
                totp_token: ticket,
                code,
            }),
        )
        .await;

        let after = svc.load_active_user(user_id).await.expect("user");
        let (live, used): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM refresh_token_jti \
                     WHERE user_id = $1 AND revoked_at IS NULL), \
                    (SELECT COUNT(*) FROM totp_pending_jti WHERE user_id = $1)",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("count");
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert!(matches!(again, Err(AppError::Authentication(_))));
        assert!(matches!(complete, Err(AppError::Authentication(_))));
        assert!(!after.totp_enabled, "no authenticator was enrolled");
        assert_eq!(after.totp_secret, Some(secret), "the secret is unchanged");
        assert_eq!((live, used), (1, 0), "live sessions, used tickets");
    }

    /// GHSA-6xq2-hhr6-v5wg: a password change that commits after the ticket and
    /// the code were checked still stops the enrollment. The change holds the
    /// user row, so the enrollment reads the old value and then waits to write.
    #[tokio::test]
    async fn enrollment_refuses_a_password_change_that_lands_while_it_runs() {
        let Some(pool) = crate::testing::try_pool_with(6).await else {
            return;
        };
        let (user_id, state, ticket, storage_dir) = enrollment_fixture(&pool).await;
        let setup = enroll_setup(
            State(state.clone()),
            Json(TotpEnrollSetupRequest {
                totp_token: ticket.clone(),
            }),
        )
        .await
        .expect("enroll setup");
        let code = build_totp(
            decode_secret(&setup.0.secret).expect("decode secret"),
            format!("test-{user_id}"),
        )
        .expect("totp")
        .generate_current()
        .expect("code");

        let mut change = pool.begin().await.expect("begin");
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *change)
            .await
            .expect("backend pid");
        sqlx::query("UPDATE users SET password_changed_at = NOW() WHERE id = $1")
            .bind(user_id)
            .execute(&mut *change)
            .await
            .expect("change the password");
        let enrollment = tokio::spawn(enroll_complete(
            State(state.clone()),
            HeaderMap::new(),
            Json(TotpEnrollCompleteRequest {
                totp_token: ticket,
                code,
            }),
        ));
        // Ten bcrypt hashes come first, so allow a minute.
        let mut waits = false;
        for _ in 0..600 {
            waits = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(holder)
            .fetch_one(&pool)
            .await
            .expect("read lock waits");
            if waits || enrollment.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        change.commit().await.expect("commit the change");
        let result = enrollment.await.expect("enrollment task").map(|_| ());
        let enabled: bool = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("read totp_enabled");
        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);

        assert!(waits, "the enrollment should wait for the user row");
        assert!(matches!(result, Err(AppError::Authentication(_))));
        assert!(!enabled, "the old password's authenticator was enrolled");
    }

    /// Enforcement that only bites at the next login is not enforcement: a user
    /// the policy covers must not be able to turn 2FA off on the current
    /// session.
    #[tokio::test]
    async fn disable_totp_is_refused_while_the_policy_requires_it() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = tdh::create_totp_user(&pool, &[]).await;
        let pwd_hash = bcrypt::hash("real-test-password", 4).expect("bcrypt hash");
        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(&pwd_hash)
            .bind(fx.user.id)
            .execute(&pool)
            .await
            .expect("set password");

        // Pin the policy through config so the test does not race another
        // test mutating the shared `system_settings` row.
        let storage = fx.storage_dir.to_str().unwrap().to_string();
        let state = tdh::build_state_with(pool.clone(), &storage, |cfg| {
            cfg.totp_policy = Some(totp_policy::TotpPolicy::RequiredForAll);
        });

        let code = build_totp(fx.secret_bytes.clone(), fx.user.username.clone())
            .expect("totp")
            .generate_current()
            .expect("code");

        let auth = AuthExtension {
            user_id: fx.user.id,
            username: fx.user.username.clone(),
            email: fx.user.email.clone(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: Some(chrono::Utc::now().timestamp_millis()),
        };
        let res = disable_totp(
            State(state),
            Extension(auth),
            Some(Extension(InteractiveSession)),
            Json(TotpDisableRequest {
                password: "real-test-password".to_string(),
                code,
            }),
        )
        .await;

        let still_enabled: Option<bool> =
            sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
                .bind(fx.user.id)
                .fetch_optional(&pool)
                .await
                .expect("read totp_enabled");

        tdh::cleanup_user(&pool, fx.user.id).await;
        let _ = std::fs::remove_dir_all(&fx.storage_dir);

        let err = res.expect_err("disable must be refused under a required policy");
        assert!(
            matches!(err, AppError::Conflict(_)),
            "expected a 409 Conflict, got {err:?}"
        );
        assert_eq!(still_enabled, Some(true), "TOTP must remain enabled");
    }
}

/// GHSA-6fww-xrgr-9gpp: the TOTP management routes accept only an interactive
/// sign-in session, and setup never replaces the secret of an account that
/// has TOTP enabled. Router-level: every request goes through
/// `create_router`, so the `/api/v1/auth/totp` mount and its middleware are
/// the production ones.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod totp_management_credential_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::models::user::User;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use uuid::Uuid;

    const PASSWORD: &str = "Totp!Credential2026";

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        user_id: Uuid,
        username: String,
        storage_dir: std::path::PathBuf,
        /// The owner's secret, already enabled.
        original_secret: String,
    }

    impl Rig {
        /// A user who already has TOTP enabled with `original_secret`, and a
        /// known password.
        async fn new() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (user_id, username) = tdh::create_user(&pool).await;
            let secret = Secret::generate_secret().to_encoded().to_string();
            let pwd_hash = bcrypt::hash(PASSWORD, 4).expect("bcrypt hash");
            sqlx::query(
                "UPDATE users SET totp_secret = $2, totp_enabled = true, password_hash = $3, \
                 totp_backup_codes = '[]', totp_verified_at = NOW() - INTERVAL '1 hour' \
                 WHERE id = $1",
            )
            .bind(user_id)
            .bind(&secret)
            .bind(&pwd_hash)
            .execute(&pool)
            .await
            .expect("enable TOTP for the owner");
            let storage_dir = std::env::temp_dir().join(format!("totp-cred-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&storage_dir).expect("storage dir");
            let state = tdh::build_state(pool.clone(), storage_dir.to_str().unwrap());
            Some(Self {
                pool,
                state,
                user_id,
                username,
                storage_dir,
                original_secret: secret,
            })
        }

        /// The same user with TOTP off and no secret.
        async fn without_totp() -> Option<Self> {
            let rig = Self::new().await?;
            sqlx::query(
                "UPDATE users SET totp_secret = NULL, totp_enabled = false, \
                 totp_backup_codes = NULL, totp_verified_at = NULL WHERE id = $1",
            )
            .bind(rig.user_id)
            .execute(&rig.pool)
            .await
            .expect("reset totp");
            Some(rig)
        }

        fn auth_service(&self) -> AuthService {
            AuthService::new(self.pool.clone(), Arc::new(self.state.config.clone()))
        }

        async fn user(&self) -> User {
            sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
                .bind(self.user_id)
                .fetch_one(&self.pool)
                .await
                .expect("load user")
        }

        /// An interactive JWT session for the user, minted now, as the login,
        /// TOTP and SSO paths mint it.
        async fn session(&self) -> String {
            self.auth_service()
                .generate_session_tokens(&self.user().await)
                .expect("jwt")
                .access_token
        }

        /// Assert `jwt` carries no scope ceiling and no session claim, so a
        /// refusal of it is the session check and not the scope check.
        fn assert_unscoped_exchange(&self, jwt: &str) {
            let claims = self
                .auth_service()
                .validate_access_token(jwt)
                .expect("exchanged jwt validates");
            assert_eq!(claims.scopes, None, "exchange minted an unscoped jwt");
            assert!(!claims.session, "an exchange must not mint a session");
        }

        /// Send `req` through the production router.
        async fn send(&self, req: Request<Body>) -> (StatusCode, Vec<u8>) {
            let (status, bytes) =
                tdh::send(crate::api::routes::create_router(self.state.clone()), req).await;
            (status, bytes.to_vec())
        }

        fn basic(&self, secret: &str) -> String {
            use base64::Engine as _;
            let enc = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{secret}", self.username));
            format!("Basic {enc}")
        }

        /// `GET /v2/token` with `authorization`; returns the minted bearer.
        async fn oci_token(&self, authorization: &str) -> String {
            let req = Request::builder()
                .uri("/v2/token?service=artifact-keeper")
                .header("authorization", authorization)
                .body(Body::empty())
                .expect("request");
            let (status, body) = self.send(req).await;
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            assert_eq!(status, StatusCode::OK, "{json}");
            json["token"].as_str().expect("token").to_string()
        }

        /// `POST /v2/token` with a form body; returns the JSON response.
        async fn oci_token_form(&self, form: &str) -> serde_json::Value {
            let req = Request::builder()
                .method("POST")
                .uri("/v2/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form.to_string()))
                .expect("request");
            let (status, body) = self.send(req).await;
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            assert_eq!(status, StatusCode::OK, "{json}");
            json
        }

        /// A JWT carrying a scope ceiling, as one exchanged from an API token.
        async fn scoped_jwt(&self, scopes: &[&str]) -> String {
            self.auth_service()
                .generate_tokens_with_scope(
                    &self.user().await,
                    Some(scopes.iter().map(|s| s.to_string()).collect()),
                    None,
                )
                .expect("scoped jwt")
                .access_token
        }

        /// An API token for the user carrying only `scopes`.
        async fn api_token(&self, scopes: &[&str]) -> String {
            let (token, _) = self
                .auth_service()
                .generate_api_token(
                    self.user_id,
                    "totp-credential-test",
                    scopes.iter().map(|s| s.to_string()).collect(),
                    Some(1),
                )
                .await
                .expect("mint api token");
            token
        }

        async fn post(
            &self,
            bearer: &str,
            uri: &str,
            body: serde_json::Value,
        ) -> (StatusCode, serde_json::Value) {
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request");
            let (status, bytes) =
                tdh::send(crate::api::routes::create_router(self.state.clone()), req).await;
            let json = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| serde_json::json!(String::from_utf8_lossy(&bytes)));
            (status, json)
        }

        async fn setup(&self, bearer: &str) -> (StatusCode, serde_json::Value) {
            self.post(bearer, "/api/v1/auth/totp/setup", serde_json::json!({}))
                .await
        }

        async fn enable(&self, bearer: &str, secret: &str) -> (StatusCode, serde_json::Value) {
            let code = self.code(secret);
            self.post(
                bearer,
                "/api/v1/auth/totp/enable",
                serde_json::json!({ "code": code }),
            )
            .await
        }

        async fn disable(&self, bearer: &str) -> StatusCode {
            let code = self.code(&self.original_secret);
            self.post(
                bearer,
                "/api/v1/auth/totp/disable",
                serde_json::json!({ "password": PASSWORD, "code": code }),
            )
            .await
            .0
        }

        fn code(&self, secret: &str) -> String {
            build_totp(
                decode_secret(secret).expect("decode secret"),
                self.username.clone(),
            )
            .expect("totp")
            .generate_current()
            .expect("code")
        }

        /// `(totp_secret, totp_enabled, totp_backup_codes)` as stored.
        async fn stored(&self) -> (Option<String>, bool, Option<String>) {
            sqlx::query_as(
                "SELECT totp_secret, totp_enabled, totp_backup_codes FROM users WHERE id = $1",
            )
            .bind(self.user_id)
            .fetch_one(&self.pool)
            .await
            .expect("read totp columns")
        }

        /// Run `/setup` on the enabled account, then `/enable` with a code from
        /// whatever secret `/setup` returned. Returns the problems found.
        async fn try_replace_secret(&self, label: &str, bearer: &str) -> Vec<String> {
            let mut problems = Vec::new();
            let (setup_status, setup_body) = self.setup(bearer).await;
            if setup_status.is_success() {
                problems.push(format!(
                    "[{label}] /setup answered {setup_status} for an account with TOTP enabled"
                ));
            }
            let (secret, enabled, _) = self.stored().await;
            if secret.as_deref() != Some(self.original_secret.as_str()) || !enabled {
                problems.push(format!("[{label}] /setup changed the enabled secret"));
            }
            if let Some(new_secret) = setup_body["secret"].as_str() {
                let (enable_status, _) = self.enable(bearer, new_secret).await;
                if enable_status.is_success() {
                    problems.push(format!(
                        "[{label}] /enable with a code from the replacement secret answered \
                         {enable_status}"
                    ));
                }
            }
            problems
        }

        async fn cleanup(self) {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(self.user_id)
                .execute(&self.pool)
                .await;
            tdh::cleanup_user(&self.pool, self.user_id).await;
            let _ = std::fs::remove_dir_all(&self.storage_dir);
        }
    }

    /// An interactive session on an account with TOTP enabled: `/setup` is
    /// refused with 409 and the enabled secret stays in place.
    #[tokio::test]
    async fn setup_does_not_replace_enabled_secret_for_session() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let jwt = rig.session().await;
        let (status, _) = rig.setup(&jwt).await;
        let problems = rig.try_replace_secret("session", &jwt).await;
        rig.cleanup().await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// A `read:artifacts` API token on an account with TOTP enabled: refused on
    /// `/setup` and `/enable`, secret unchanged.
    #[tokio::test]
    async fn setup_and_enable_refuse_read_only_api_token() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let token = rig.api_token(&["read:artifacts"]).await;
        let (status, _) = rig.setup(&token).await;
        let (enable_status, _) = rig.enable(&token, &rig.original_secret).await;
        let problems = rig.try_replace_secret("read-only-api-token", &token).await;
        rig.cleanup().await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(enable_status, StatusCode::FORBIDDEN);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// A `read:artifacts` API token on an account without TOTP: refused, and
    /// no secret is stored.
    #[tokio::test]
    async fn setup_refuses_read_only_api_token_without_totp() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let token = rig.api_token(&["read:artifacts"]).await;
        let (status, body) = rig.setup(&token).await;
        let (secret, enabled, _) = rig.stored().await;
        rig.cleanup().await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(secret, None, "no secret may be provisioned");
        assert!(!enabled);
    }

    /// A full-scope API token is refused too: the gate is on the kind of
    /// credential, not on its scopes.
    #[tokio::test]
    async fn setup_refuses_full_scope_api_token() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let token = rig.api_token(&["*"]).await;
        let (status, body) = rig.setup(&token).await;
        rig.cleanup().await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    /// A JWT carrying a scope ceiling (exchanged from an API token) is not an
    /// interactive session.
    #[tokio::test]
    async fn setup_refuses_scoped_jwt() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let jwt = rig.scoped_jwt(&["*"]).await;
        let (status, body) = rig.setup(&jwt).await;
        let (secret, _, _) = rig.stored().await;
        rig.cleanup().await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(secret, None);
    }

    /// The normal flow still works for a session: setup and enable once, then
    /// a second setup or enable is refused and changes nothing.
    #[tokio::test]
    async fn session_enrols_once_then_setup_and_enable_conflict() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let jwt = rig.session().await;
        let (setup_status, setup_body) = rig.setup(&jwt).await;
        let secret = setup_body["secret"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let (enable_status, enable_body) = rig.enable(&jwt, &secret).await;
        let after_enable = rig.stored().await;

        let (second_setup, _) = rig.setup(&jwt).await;
        let (second_enable, _) = rig.enable(&jwt, &secret).await;
        let after_retry = rig.stored().await;
        rig.cleanup().await;

        assert_eq!(setup_status, StatusCode::OK, "{setup_body}");
        assert_eq!(enable_status, StatusCode::OK, "{enable_body}");
        assert_eq!(
            enable_body["backup_codes"].as_array().map(Vec::len),
            Some(10)
        );
        assert_eq!(after_enable.0.as_deref(), Some(secret.as_str()));
        assert!(after_enable.1);
        assert_eq!(second_setup, StatusCode::CONFLICT);
        assert_eq!(second_enable, StatusCode::CONFLICT);
        assert_eq!(after_retry, after_enable, "a refused retry changes nothing");
    }

    /// `/disable` refuses an API token even with the right password and code;
    /// a session with the same proof succeeds, after which setup is open again
    /// (the re-enrolment path).
    #[tokio::test]
    async fn disable_requires_session_then_reenrolment_is_possible() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let token = rig.api_token(&["*"]).await;
        let token_status = rig.disable(&token).await;
        let still_enabled = rig.stored().await.1;

        let jwt = rig.session().await;
        let session_status = rig.disable(&jwt).await;
        let (setup_status, _) = rig.setup(&jwt).await;
        rig.cleanup().await;

        assert_eq!(token_status, StatusCode::FORBIDDEN);
        assert!(still_enabled, "a refused disable must leave TOTP enabled");
        assert_eq!(session_status, StatusCode::OK);
        assert_eq!(setup_status, StatusCode::OK);
    }

    /// A session from before the `session` claim must sign in again: a refresh
    /// does not open the TOTP routes to it (GHSA-6fww-xrgr-9gpp).
    #[tokio::test]
    async fn a_refresh_does_not_let_an_old_session_manage_totp() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let auth = rig.auth_service();
        // `generate_tokens` omits the claim, as every sign-in did before.
        let old = auth
            .generate_tokens(&rig.user().await)
            .expect("old session");
        auth.persist_refresh_jti_from_pair(&old, rig.user_id)
            .await
            .expect("store the refresh token");
        let (_, renewed) = auth
            .refresh_tokens(&old.refresh_token)
            .await
            .expect("the old session still refreshes");
        let jwt = renewed.access_token;

        let refused = [
            rig.setup(&jwt).await.0,
            rig.enable(&jwt, &rig.original_secret).await.0,
            rig.disable(&jwt).await,
        ];
        let stored = rig.stored().await;
        let (signed_in, _) = rig.setup(&rig.session().await).await;
        rig.cleanup().await;
        assert_eq!(
            refused,
            [StatusCode::FORBIDDEN; 3],
            "setup, enable, disable"
        );
        assert_eq!(stored, (None, false, None), "nothing was stored");
        assert_eq!(signed_in, StatusCode::OK, "control: a new sign-in");
    }

    /// A password login at `POST /auth/login` is an interactive session.
    #[tokio::test]
    async fn login_session_may_set_up_totp() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "username": rig.username, "password": PASSWORD }).to_string(),
            ))
            .expect("request");
        let (login_status, body) = rig.send(req).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let jwt = json["access_token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let (status, setup_body) = rig.setup(&jwt).await;
        rig.cleanup().await;
        assert_eq!(login_status, StatusCode::OK, "{json}");
        assert_eq!(status, StatusCode::OK, "{setup_body}");
    }

    /// Refreshing a session keeps it a session; the refreshed access token may
    /// still manage TOTP.
    #[tokio::test]
    async fn refreshed_session_stays_a_session() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let auth_service = rig.auth_service();
        let pair = auth_service
            .generate_session_tokens(&rig.user().await)
            .expect("session pair");
        auth_service
            .persist_refresh_jti_from_pair(&pair, rig.user_id)
            .await
            .expect("persist jti");
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/refresh")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "refresh_token": pair.refresh_token }).to_string(),
            ))
            .expect("request");
        let (refresh_status, body) = rig.send(req).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let jwt = json["access_token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let (status, setup_body) = rig.setup(&jwt).await;
        rig.cleanup().await;
        assert_eq!(refresh_status, StatusCode::OK, "{json}");
        assert_eq!(status, StatusCode::OK, "{setup_body}");
    }

    /// JWTs from `GET /conan/{repo}/v2/users/authenticate` are not sessions:
    /// neither the one exchanged from an all-scopes API token nor the
    /// unscoped one exchanged from the password.
    #[tokio::test]
    async fn conan_exchanged_jwts_are_refused() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let (repo_id, repo_key, repo_dir) = tdh::create_repo(&rig.pool, "local", "conan").await;
        tdh::grant_repo_access(&rig.pool, repo_id, rig.user_id).await;
        let all_scopes = rig
            .api_token(&[
                "read:artifacts",
                "write:artifacts",
                "delete:artifacts",
                "admin",
            ])
            .await;
        let mut statuses = Vec::new();
        for (label, secret) in [("api-token", all_scopes.as_str()), ("password", PASSWORD)] {
            let req = Request::builder()
                .uri(format!("/conan/{repo_key}/v2/users/authenticate"))
                .header("authorization", rig.basic(secret))
                .body(Body::empty())
                .expect("request");
            let (status, body) = rig.send(req).await;
            assert_eq!(status, StatusCode::OK, "[{label}] authenticate");
            let jwt = String::from_utf8(body).expect("jwt body");
            if label == "password" {
                rig.assert_unscoped_exchange(&jwt);
            }
            let (setup, _) = rig.setup(&jwt).await;
            let (enable, _) = rig.enable(&jwt, &rig.original_secret).await;
            statuses.push((label, setup, enable));
        }
        let (secret, _, _) = rig.stored().await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&rig.pool)
            .await;
        let _ = std::fs::remove_dir_all(&repo_dir);
        rig.cleanup().await;
        for (label, setup, enable) in statuses {
            assert_eq!(setup, StatusCode::FORBIDDEN, "[{label}] setup");
            assert_eq!(enable, StatusCode::FORBIDDEN, "[{label}] enable");
        }
        assert_eq!(secret, None, "no secret may be provisioned");
    }

    /// JWTs from `/v2/token` are not sessions: the Bearer swap of a real
    /// session, the password grant, and the offline refresh grant.
    #[tokio::test]
    async fn oci_token_exchanges_are_refused() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let session = rig.session().await;
        let swapped = rig.oci_token(&format!("Bearer {session}")).await;
        let password = rig.oci_token(&rig.basic(PASSWORD)).await;
        let offline = rig
            .oci_token_form(&format!(
                "grant_type=password&service=artifact-keeper&access_type=offline&username={}&password={}",
                rig.username, PASSWORD
            ))
            .await;
        let refresh = offline["refresh_token"].as_str().expect("refresh token");
        let refreshed = rig
            .oci_token_form(&format!(
                "grant_type=refresh_token&service=artifact-keeper&refresh_token={refresh}"
            ))
            .await;
        let refreshed = refreshed["token"].as_str().expect("token").to_string();

        let mut statuses = Vec::new();
        for (label, jwt) in [
            ("bearer-swap", &swapped),
            ("password-grant", &password),
            ("refresh-grant", &refreshed),
        ] {
            rig.assert_unscoped_exchange(jwt);
            statuses.push((label, rig.setup(jwt).await.0));
        }
        rig.cleanup().await;
        for (label, status) in statuses {
            assert_eq!(status, StatusCode::FORBIDDEN, "[{label}]");
        }
    }

    /// The shape a CI OIDC exchange mints for an unrestricted provider
    /// (`generate_tokens_with_scope_ttl`, no scopes) is not a session.
    #[tokio::test]
    async fn ci_exchange_shaped_jwt_is_refused() {
        let Some(rig) = Rig::without_totp().await else {
            return;
        };
        let jwt = rig
            .auth_service()
            .generate_tokens_with_scope_ttl(
                &rig.user().await,
                None,
                None,
                chrono::Duration::minutes(5),
            )
            .expect("ci-shaped jwt")
            .access_token;
        rig.assert_unscoped_exchange(&jwt);
        let (status, body) = rig.setup(&jwt).await;
        rig.cleanup().await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    #[test]
    fn require_interactive_session_needs_shape_and_marker() {
        let session = AuthExtension {
            iat_ms: Some(1),
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            ..Default::default()
        };
        assert!(session
            .require_interactive_session(true, "TOTP setup")
            .is_ok());
        let unmarked = session
            .require_interactive_session(false, "TOTP setup")
            .expect_err("a session-shaped JWT without the claim is refused");
        assert!(
            matches!(unmarked, AppError::Authorization(_)),
            "{unmarked:?}"
        );
        let token = AuthExtension {
            is_api_token: true,
            ..session
        };
        let err = token
            .require_interactive_session(true, "TOTP setup")
            .expect_err("API token refused");
        assert!(matches!(err, AppError::Authorization(_)), "{err:?}");
    }
}

/// GHSA-xr4h-42j7-f7g9: "No per-account bound on TOTP guesses". Each
/// correct password login hands out a fresh single-use pending token, so the
/// TOTP guess rate is the password-login rate, and that is bounded only per
/// (username, client IP) plus a global backstop. Router-level: one
/// `create_router` instance serves every request, so the production limiters
/// keep their state across the run, and each request carries a
/// `ConnectInfo` peer the way `main.rs` serves (`connect_info_make_service`),
/// with no trusted proxies configured (the default).
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod totp_guess_budget_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use uuid::Uuid;

    const PASSWORD: &str = "Totp-Budget-Pa55-Word!";
    /// A sane per-account cap on TOTP guesses in one window.
    const SANE_CAP: usize = 10;
    /// Guesses the test makes, three times the cap.
    const ATTEMPTS: usize = 30;

    fn from_peer(method: &str, uri: &str, body: serde_json::Value, peer: &str) -> Request<Body> {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            peer.parse::<std::net::SocketAddr>().expect("peer addr"),
        ));
        req
    }

    async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
        let (status, bytes) = tdh::send(app.clone(), req).await;
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::json!(String::from_utf8_lossy(&bytes)));
        (status, json)
    }

    /// A 6-digit code that is not valid at any step from 3 minutes ago to 3
    /// minutes ahead, so it cannot match by luck while the loop runs.
    fn wrong_code(totp: &TOTP) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let valid: Vec<String> = (0..=12u64)
            .map(|i| totp.generate(now - 180 + i * 30))
            .collect();
        (0..10u32)
            .map(|d| d.to_string().repeat(6))
            .find(|c| !valid.contains(c))
            .expect("some repeated-digit code is invalid")
    }

    #[tokio::test]
    async fn totp_guesses_are_bounded_per_account_across_client_ips() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (id, username, totp) = seed_totp_user(&pool).await;
        let dir = std::env::temp_dir().join(format!("totp-budget-{id}"));
        std::fs::create_dir_all(&dir).expect("storage dir");
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        eprintln!(
            "config: rate_limit_enabled={} login per (username, IP)={} / {}s, login global \
             backstop={} / {}s, auth limiter (/auth/totp/verify) per IP={} / {}s, \
             account_lockout_threshold={}, trusted proxy CIDRs={:?}",
            state.config.rate_limit_enabled,
            state.config.rate_limit_login_per_window,
            state.config.rate_limit_login_window_secs,
            state.config.rate_limit_login_global_per_window,
            state.config.rate_limit_window_secs,
            state.config.rate_limit_auth_per_window,
            state.config.rate_limit_window_secs,
            state.config.account_lockout_threshold,
            state.config.rate_limit_trusted_proxy_cidrs,
        );
        // ONE router for the whole test, so the limiters keep their state.
        let app = crate::api::routes::create_router(state.clone());
        let login_body = serde_json::json!({"username": username, "password": PASSWORD});

        // Control: the per-(username, IP) login limiter is live. From one
        // address, the 11th correct-password login is refused.
        let control_peer = "198.51.100.7:40000";
        let mut control = Vec::new();
        for _ in 0..(state.config.rate_limit_login_per_window as usize + 1) {
            let (s, _) = call(
                &app,
                from_peer(
                    "POST",
                    "/api/v1/auth/login",
                    login_body.clone(),
                    control_peer,
                ),
            )
            .await;
            control.push(s.as_u16());
        }
        eprintln!("[control] 11 logins from {control_peer}: statuses {control:?}");

        // The finding: one wrong TOTP guess per fresh password login, each
        // from a different address in one IPv6 /64.
        let mut evaluated = 0usize;
        let mut refused = Vec::new();
        for i in 0..ATTEMPTS {
            let peer = format!("[2001:db8:a0d1:7::{:x}]:40000", i + 1);
            let (ls, lb) = call(
                &app,
                from_peer("POST", "/api/v1/auth/login", login_body.clone(), &peer),
            )
            .await;
            let Some(pending) = lb["totp_token"].as_str().filter(|t| !t.is_empty()) else {
                refused.push(format!("#{i} login from {peer} -> {ls} {lb}"));
                continue;
            };
            let code = wrong_code(&totp);
            let (vs, vb) = call(
                &app,
                from_peer(
                    "POST",
                    "/api/v1/auth/totp/verify",
                    serde_json::json!({"totp_token": pending, "code": code}),
                    &peer,
                ),
            )
            .await;
            if i < 3 || i + 1 == ATTEMPTS {
                eprintln!(
                    "[guess #{}] {peer}: login -> {ls} totp_required={} ; verify code {code} \
                     -> {vs} {vb}",
                    i + 1,
                    lb["totp_required"]
                );
            }
            if vs == StatusCode::UNAUTHORIZED && vb.to_string().contains("Invalid TOTP code") {
                evaluated += 1;
            } else {
                refused.push(format!("#{i} verify from {peer} -> {vs} {vb}"));
            }
        }

        // After all of that, does the right code still work from a new address?
        let peer = "[2001:db8:a0d1:7::ffff]:40000";
        let (_, lb) = call(
            &app,
            from_peer("POST", "/api/v1/auth/login", login_body.clone(), peer),
        )
        .await;
        let mut final_status = None;
        let mut final_body = serde_json::Value::Null;
        if let Some(pending) = lb["totp_token"].as_str().filter(|t| !t.is_empty()) {
            let (vs, vb) = call(
                &app,
                from_peer(
                    "POST",
                    "/api/v1/auth/totp/verify",
                    serde_json::json!({"totp_token": pending, "code": totp.generate_current().unwrap()}),
                    peer,
                ),
            )
            .await;
            eprintln!(
                "[after {ATTEMPTS} wrong guesses] correct code from {peer} -> {vs}, \
                 access_token issued: {}",
                vb["access_token"].as_str().is_some_and(|t| !t.is_empty())
            );
            final_status = Some(vs);
            final_body = vb;
        } else {
            eprintln!("[after {ATTEMPTS} wrong guesses] login from {peer} refused: {lb}");
        }
        let (failed_attempts, locked_until): (i32, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as("SELECT failed_login_attempts, locked_until FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("read lockout columns");
        eprintln!(
            "users row after the run: failed_login_attempts={failed_attempts}, \
             locked_until={locked_until:?}"
        );
        eprintln!(
            "wrong TOTP codes evaluated: {evaluated} of {ATTEMPTS}; refused attempts: {refused:?}"
        );
        let (totp_failed, totp_locked_until): (i32, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as(
                "SELECT totp_failed_attempts, totp_locked_until FROM users WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("read TOTP budget columns");
        eprintln!(
            "second-factor budget after the run: totp_failed_attempts={totp_failed}, \
             totp_locked_until={totp_locked_until:?}"
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            control.last().copied(),
            Some(429),
            "control: the per-(username, IP) login limiter must refuse the 11th login from \
             one address: {control:?}"
        );
        assert!(
            evaluated <= SANE_CAP,
            "one account must not get more than {SANE_CAP} TOTP guesses per window; {evaluated} \
             wrong codes were each checked after a fresh password login from {ATTEMPTS} client \
             IPs, none throttled; failed TOTP codes counted on the user: \
             failed_login_attempts={failed_attempts}, locked_until={locked_until:?}; the correct \
             code afterwards -> {final_status:?}"
        );
        // The fix: exactly the account's budget was checked, the rest were
        // refused unchecked, and the lock holds against the right code too.
        let budget = crate::services::auth_service::totp_failure_threshold(
            state.config.account_lockout_threshold,
        ) as usize;
        assert_eq!(evaluated, budget, "refused: {refused:?}");
        assert!(
            refused.iter().all(|r| r.contains(TOTP_LOCKED_MESSAGE)),
            "every guess past the budget is refused as locked: {refused:?}"
        );
        assert_eq!(
            (final_status, final_body["message"].as_str()),
            (Some(StatusCode::UNAUTHORIZED), Some(TOTP_LOCKED_MESSAGE)),
            "the correct code must not get through a locked second factor"
        );
        assert!(
            totp_locked_until.is_some_and(|t| t > chrono::Utc::now()),
            "the lock is recorded on the user: {totp_failed} {totp_locked_until:?}"
        );
        assert_eq!(
            totp_failed as usize, budget,
            "refused attempts are not counted"
        );
    }

    /// The SSO sub-claim: `/api/v1/auth/sso` (bar the LDAP password route) is
    /// nested with no rate limiter, unlike `/auth/refresh` and
    /// `/auth/totp/verify`, which share the per-IP auth limiter (120 per
    /// 60 s). `/auth/sso/exchange` is the step that hands an SSO user's TOTP
    /// pending token to the client.
    #[tokio::test]
    async fn sso_routes_are_rate_limited_like_other_public_auth_routes() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("sso-rl-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("storage dir");
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let app = crate::api::routes::create_router(state.clone());
        let n = state.config.rate_limit_auth_per_window as usize + 10;

        let tally = |label: &str, counts: &std::collections::BTreeMap<u16, usize>| {
            eprintln!("{label}: {n} requests from one address -> status counts {counts:?}");
            counts.get(&429).copied().unwrap_or(0)
        };
        let run = |method: &'static str, uri: &'static str, peer: &'static str| {
            let app = app.clone();
            async move {
                let mut counts = std::collections::BTreeMap::new();
                for _ in 0..n {
                    let (s, _) = call(
                        &app,
                        from_peer(
                            method,
                            uri,
                            serde_json::json!({"code": "x", "refresh_token": "x"}),
                            peer,
                        ),
                    )
                    .await;
                    *counts.entry(s.as_u16()).or_insert(0usize) += 1;
                }
                counts
            }
        };
        let control = run("POST", "/api/v1/auth/refresh", "198.51.100.21:40000").await;
        let exchange = run("POST", "/api/v1/auth/sso/exchange", "198.51.100.22:40000").await;
        let callback = run(
            "GET",
            "/api/v1/auth/sso/oidc/callback?code=x&state=x",
            "198.51.100.23:40000",
        )
        .await;
        let control_429 = tally("[control] POST /api/v1/auth/refresh", &control);
        let exchange_429 = tally("POST /api/v1/auth/sso/exchange", &exchange);
        let callback_429 = tally("GET /api/v1/auth/sso/oidc/callback", &callback);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            control_429 > 0,
            "control: /auth/refresh must hit the per-IP auth limiter: {control:?}"
        );
        assert!(
            exchange_429 > 0 && callback_429 > 0,
            "/api/v1/auth/sso routes must be rate limited like /auth/refresh: {n} requests from \
             one address got 429 {exchange_429} times on /sso/exchange ({exchange:?}) and \
             {callback_429} times on /sso/oidc/callback ({callback:?})"
        );
    }

    /// A TOTP-enrolled user with a password, for the tests below.
    async fn seed_totp_user(pool: &sqlx::PgPool) -> (Uuid, String, TOTP) {
        let id = Uuid::new_v4();
        let username = format!("totp-budget-{}", id.simple());
        let secret = Secret::generate_secret().to_encoded().to_string();
        let hash = AuthService::hash_password(PASSWORD).await.expect("hash");
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, \
             is_active, must_change_password, totp_enabled, totp_secret, totp_backup_codes, \
             totp_verified_at) \
             VALUES ($1, $2, $3, $4, 'local', false, true, false, true, $5, '[]', NOW())",
        )
        .bind(id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .bind(&hash)
        .bind(&secret)
        .execute(pool)
        .await
        .expect("seed TOTP-enrolled user");
        let totp = build_totp(decode_secret(&secret).unwrap(), username.clone()).unwrap();
        (id, username, totp)
    }

    /// A router and a pending token minter for `pool`.
    fn rig(
        pool: &sqlx::PgPool,
        tag: &str,
    ) -> (axum::Router, AuthService, SharedState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("totp-budget-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("storage dir");
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        (
            crate::api::routes::create_router(state.clone()),
            svc,
            state,
            dir,
        )
    }

    async fn user_by_id(pool: &sqlx::PgPool, id: Uuid) -> crate::models::user::User {
        sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("user row")
    }

    async fn verify(
        app: &axum::Router,
        svc: &AuthService,
        pool: &sqlx::PgPool,
        id: Uuid,
        code: &str,
        peer: &str,
    ) -> (StatusCode, serde_json::Value) {
        let pending = svc
            .generate_totp_pending_token(&user_by_id(pool, id).await)
            .expect("pending token");
        call(
            app,
            from_peer(
                "POST",
                "/api/v1/auth/totp/verify",
                serde_json::json!({"totp_token": pending, "code": code}),
                peer,
            ),
        )
        .await
    }

    async fn budget_row(
        pool: &sqlx::PgPool,
        id: Uuid,
    ) -> (i32, Option<chrono::DateTime<chrono::Utc>>) {
        sqlx::query_as("SELECT totp_failed_attempts, totp_locked_until FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("read TOTP budget columns")
    }

    /// Wrong codes short of the budget, then the right one: the login
    /// succeeds and the count starts again, so a user who mistypes now and
    /// then is never locked out.
    #[tokio::test]
    async fn a_correct_code_gives_the_account_its_attempts_back() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (id, _, totp) = seed_totp_user(&pool).await;
        let (app, svc, state, dir) = rig(&pool, "reset");
        let budget = svc.totp_failure_threshold();
        let mut log = Vec::new();
        for round in 0..2 {
            for _ in 1..budget {
                let (s, b) =
                    verify(&app, &svc, &pool, id, &wrong_code(&totp), "198.51.100.31:1").await;
                log.push(format!("round {round} wrong -> {s} {}", b["message"]));
            }
            // Each round uses a code from a later step: an accepted code is
            // not accepted again (T-151).
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let right = totp.generate(now + 30 * round);
            let (s, b) = verify(&app, &svc, &pool, id, &right, "198.51.100.31:1").await;
            log.push(format!(
                "round {round} right -> {s} access_token={}",
                b["access_token"].is_string()
            ));
            assert_eq!(s, StatusCode::OK, "{log:?}");
            assert_eq!(budget_row(&pool, id).await, (0, None), "{log:?}");
        }
        eprintln!(
            "budget {budget}, lockout threshold {}: {log:?}",
            state.config.account_lockout_threshold
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock in force refuses the right code without checking it; once it
    /// has run out the count starts from one, not from the old total.
    #[tokio::test]
    async fn a_lock_holds_until_it_runs_out_then_the_count_starts_again() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (id, _, totp) = seed_totp_user(&pool).await;
        let (app, svc, _state, dir) = rig(&pool, "expiry");
        let budget = svc.totp_failure_threshold();
        sqlx::query(
            "UPDATE users SET totp_failed_attempts = $2, \
             totp_locked_until = NOW() + INTERVAL '10 minutes' WHERE id = $1",
        )
        .bind(id)
        .bind(budget)
        .execute(&pool)
        .await
        .expect("lock");
        let right = totp.generate_current().unwrap();
        let (locked_s, locked_b) = verify(&app, &svc, &pool, id, &right, "198.51.100.32:1").await;
        let after_locked = budget_row(&pool, id).await;

        sqlx::query(
            "UPDATE users SET totp_locked_until = NOW() - INTERVAL '1 minute' WHERE id = $1",
        )
        .bind(id)
        .execute(&pool)
        .await
        .expect("expire the lock");
        let (wrong_s, wrong_b) =
            verify(&app, &svc, &pool, id, &wrong_code(&totp), "198.51.100.32:1").await;
        let after_expiry = budget_row(&pool, id).await;
        eprintln!(
            "locked: right code -> {locked_s} {locked_b}, row {after_locked:?}; expired: wrong \
             code -> {wrong_s} {wrong_b}, row {after_expiry:?}"
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(locked_s, StatusCode::UNAUTHORIZED);
        assert_eq!(locked_b["message"].as_str(), Some(TOTP_LOCKED_MESSAGE));
        assert_eq!(
            after_locked.0, budget,
            "a refused attempt is not counted again"
        );
        assert_eq!(wrong_s, StatusCode::UNAUTHORIZED);
        assert_eq!(wrong_b["message"].as_str(), Some("Invalid TOTP code"));
        assert_eq!(after_expiry.0, 1, "an expired lock restarts the count");
        if budget > 1 {
            assert_eq!(
                after_expiry.1, None,
                "one wrong code after expiry does not relock"
            );
        }
    }

    /// A user row restored from a backup taken before the budget columns
    /// existed has a NULL count (restore goes through `jsonb_populate_record`,
    /// which supplies NULL for a missing key). It counts as 0, and a success
    /// resets it to 0.
    #[tokio::test]
    async fn a_null_count_from_an_older_backup_counts_as_zero() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (id, _, totp) = seed_totp_user(&pool).await;
        let (app, svc, _state, dir) = rig(&pool, "null");
        sqlx::query("UPDATE users SET totp_failed_attempts = NULL WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("null the count");
        let (wrong_s, wrong_b) =
            verify(&app, &svc, &pool, id, &wrong_code(&totp), "198.51.100.33:1").await;
        let after_wrong = budget_row(&pool, id).await;
        sqlx::query("UPDATE users SET totp_failed_attempts = NULL WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .expect("null the count again");
        let right = totp.generate_current().unwrap();
        let (right_s, _) = verify(&app, &svc, &pool, id, &right, "198.51.100.33:1").await;
        let after_right: (Option<i32>, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
            "SELECT totp_failed_attempts, totp_locked_until FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("row");
        eprintln!(
            "NULL count: wrong code -> {wrong_s} {wrong_b}, row {after_wrong:?}; right code -> \
             {right_s}, row {after_right:?}"
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(wrong_b["message"].as_str(), Some("Invalid TOTP code"));
        assert_eq!(after_wrong, (1, None));
        assert_eq!(right_s, StatusCode::OK);
        assert_eq!(
            after_right,
            (Some(0), None),
            "the right code's own attempt was counted, then the success cleared it"
        );
    }

    /// Many pending tokens verified at once (one per fresh password login)
    /// get no more than the budget between them: the attempt is counted
    /// before the code is checked, in one statement.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_verifies_never_exceed_the_budget() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (id, _, totp) = seed_totp_user(&pool).await;
        let (app, svc, _state, dir) = rig(&pool, "parallel");
        let budget = svc.totp_failure_threshold() as usize;
        let user = user_by_id(&pool, id).await;
        let code = wrong_code(&totp);
        let mut handles = Vec::new();
        for i in 0..(budget * 4) {
            let pending = svc.generate_totp_pending_token(&user).expect("pending");
            let app = app.clone();
            let code = code.clone();
            handles.push(tokio::spawn(async move {
                call(
                    &app,
                    from_peer(
                        "POST",
                        "/api/v1/auth/totp/verify",
                        serde_json::json!({"totp_token": pending, "code": code}),
                        &format!("[2001:db8:a0d1:9::{:x}]:40000", i + 1),
                    ),
                )
                .await
            }));
        }
        let mut messages = std::collections::BTreeMap::new();
        for h in handles {
            let (s, b) = h.await.expect("join");
            *messages
                .entry(format!("{s} {}", b["message"].as_str().unwrap_or("")))
                .or_insert(0usize) += 1;
        }
        let row = budget_row(&pool, id).await;
        eprintln!(
            "{} parallel wrong codes: {messages:?}; row {row:?}",
            budget * 4
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            messages.get("401 Unauthorized Invalid TOTP code").copied(),
            Some(budget),
            "exactly the budget is checked: {messages:?}"
        );
        assert_eq!(
            messages
                .get(&format!("401 Unauthorized {TOTP_LOCKED_MESSAGE}"))
                .copied(),
            Some(budget * 3),
            "the rest are refused unchecked: {messages:?}"
        );
    }

    /// `/disable` checks the same code against the same secret, so it spends
    /// the same budget: a locked account cannot turn 2FA off, even with the
    /// right password and code.
    #[tokio::test]
    async fn disable_spends_the_same_budget() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // `/disable` answers 409 before the code while a policy requires TOTP.
        let _policy = tdh::totp_policy_serial_lock().await;
        let (id, username, totp) = seed_totp_user(&pool).await;
        let (_app, svc, state, dir) = rig(&pool, "disable");
        let budget = svc.totp_failure_threshold();
        let auth = AuthExtension {
            user_id: id,
            username: username.clone(),
            email: format!("{username}@test.local"),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: Some(chrono::Utc::now().timestamp_millis()),
        };
        let disable = |code: String| {
            disable_totp(
                State(state.clone()),
                axum::Extension(auth.clone()),
                Some(axum::Extension(InteractiveSession)),
                Json(TotpDisableRequest {
                    password: PASSWORD.to_string(),
                    code,
                }),
            )
        };
        let mut outcomes = Vec::new();
        for _ in 0..budget {
            outcomes.push(format!("{:?}", disable(wrong_code(&totp)).await.err()));
        }
        let locked = disable(totp.generate_current().unwrap()).await;
        let row = budget_row(&pool, id).await;
        let still_enabled: bool =
            sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("totp_enabled");
        eprintln!(
            "wrong codes on /disable: {outcomes:?}; then the right code -> {locked:?}; row {row:?}"
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            outcomes.iter().all(|o| o.contains("Invalid TOTP code")),
            "{outcomes:?}"
        );
        assert!(
            matches!(&locked, Err(AppError::Authentication(m)) if m == TOTP_LOCKED_MESSAGE),
            "{locked:?}"
        );
        assert!(still_enabled, "a locked account cannot turn 2FA off");
        assert_eq!(row.0, budget);
    }

    /// Review (rv-xr4h-a 1, rv-xr4h-c 1): SSO traffic must not spend the
    /// `/auth/refresh` budget. The web client treats a 429 on refresh as a
    /// failed refresh and signs the user out, so a burst of SSO sign-ins
    /// behind one address would sign everyone else out.
    #[tokio::test]
    async fn sso_traffic_does_not_spend_the_refresh_budget() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("sso-own-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("storage dir");
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let app = crate::api::routes::create_router(state.clone());
        let peer = "198.51.100.41:40000";
        let n = state.config.rate_limit_auth_per_window as usize + 10;
        let mut sso = std::collections::BTreeMap::new();
        for _ in 0..n {
            let (s, _) = call(
                &app,
                from_peer(
                    "POST",
                    "/api/v1/auth/sso/exchange",
                    serde_json::json!({"code": "x"}),
                    peer,
                ),
            )
            .await;
            *sso.entry(s.as_u16()).or_insert(0usize) += 1;
        }
        let (refresh, refresh_body) = call(
            &app,
            from_peer(
                "POST",
                "/api/v1/auth/refresh",
                serde_json::json!({"refresh_token": "x"}),
                peer,
            ),
        )
        .await;
        eprintln!(
            "{n} SSO exchanges from {peer} -> {sso:?}; then /auth/refresh from the same \
             address -> {refresh} {refresh_body}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            sso.get(&429).copied().unwrap_or(0) > 0,
            "control: the SSO routes are rate limited: {sso:?}"
        );
        assert_ne!(
            refresh,
            StatusCode::TOO_MANY_REQUESTS,
            "SSO traffic must not spend the refresh budget"
        );
    }

    /// Review (rv-xr4h-b 1): the backup-code side of the budget. A locked
    /// account refuses a valid backup code without consuming it; once the
    /// lock has run out, a backup code signs in and clears the count.
    #[tokio::test]
    async fn backup_codes_spend_the_same_budget() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (id, _, _totp) = seed_totp_user(&pool).await;
        let (plain, hashed) = mint_backup_codes().await.expect("backup codes");
        sqlx::query("UPDATE users SET totp_backup_codes = $2 WHERE id = $1")
            .bind(id)
            .bind(&hashed)
            .execute(&pool)
            .await
            .expect("store backup codes");
        let (app, svc, _state, dir) = rig(&pool, "backup");
        let budget = svc.totp_failure_threshold();
        sqlx::query(
            "UPDATE users SET totp_failed_attempts = $2, \
             totp_locked_until = NOW() + INTERVAL '10 minutes' WHERE id = $1",
        )
        .bind(id)
        .bind(budget)
        .execute(&pool)
        .await
        .expect("lock");
        let (locked_s, locked_b) =
            verify(&app, &svc, &pool, id, &plain[0], "198.51.100.42:1").await;
        let stored_after_lock: String =
            sqlx::query_scalar("SELECT totp_backup_codes FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("codes");
        sqlx::query(
            "UPDATE users SET totp_failed_attempts = $2, \
             totp_locked_until = NOW() - INTERVAL '1 minute' WHERE id = $1",
        )
        .bind(id)
        .bind(budget - 1)
        .execute(&pool)
        .await
        .expect("expire the lock");
        let (ok_s, ok_b) = verify(&app, &svc, &pool, id, &plain[0], "198.51.100.42:1").await;
        let row = budget_row(&pool, id).await;
        let stored_after_use: String =
            sqlx::query_scalar("SELECT totp_backup_codes FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("codes");
        eprintln!(
            "locked: backup code -> {locked_s} {}; code kept: {}; after expiry: backup code -> \
             {ok_s} access_token={}; row {row:?}; code consumed: {}",
            locked_b["message"],
            stored_after_lock == hashed,
            ok_b["access_token"].is_string(),
            stored_after_use != hashed
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(locked_b["message"].as_str(), Some(TOTP_LOCKED_MESSAGE));
        assert_eq!(
            stored_after_lock, hashed,
            "a refused backup code is not consumed"
        );
        assert_eq!(ok_s, StatusCode::OK, "{ok_b}");
        assert_eq!(row, (0, None), "a backup code success clears the count");
        assert_ne!(stored_after_use, hashed, "the used backup code is consumed");
    }

    /// Review (rv-xr4h-c 4, 6): raising the password lockout threshold must
    /// not loosen the second-factor budget past a ceiling, and an absurd
    /// lockout duration must not make every verify fail.
    #[tokio::test]
    async fn the_budget_has_a_ceiling_and_a_huge_lock_duration_still_works() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (id, _, totp) = seed_totp_user(&pool).await;
        let dir = std::env::temp_dir().join(format!("totp-budget-cap-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("storage dir");
        let state = tdh::build_state_with(pool.clone(), dir.to_str().unwrap(), |c| {
            c.account_lockout_threshold = 50;
            c.account_lockout_duration_minutes = i64::MAX / 2;
        });
        let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        let app = crate::api::routes::create_router(state.clone());
        let mut messages = Vec::new();
        for _ in 0..12 {
            let (s, b) = verify(&app, &svc, &pool, id, &wrong_code(&totp), "198.51.100.43:1").await;
            messages.push(format!("{s} {}", b["message"].as_str().unwrap_or("")));
        }
        let row = budget_row(&pool, id).await;
        eprintln!(
            "lockout threshold 50, duration i64::MAX/2 minutes: 12 wrong codes -> {messages:?}; \
             row {row:?}"
        );
        tdh::cleanup_user(&pool, id).await;
        let _ = std::fs::remove_dir_all(&dir);
        let checked = messages
            .iter()
            .filter(|m| m.ends_with("Invalid TOTP code"))
            .count();
        assert_eq!(checked, 10, "the budget is capped at 10: {messages:?}");
        assert!(
            messages.iter().all(|m| m.starts_with("401")),
            "no 500 from the lock arithmetic: {messages:?}"
        );
        assert!(row.1.is_some(), "the account is locked");
    }
}

/// GHSA-xr4h-42j7-f7g9 review: T-151 (an accepted code can be used again
/// within its window) and T-152 (`/auth/totp/disable` is an unlimited
/// password oracle for a session holder; `/auth/ci/token` has no limiter).
/// Router-level, one `create_router` per test so the limiters keep state.
/// Self-contained, so it also runs on the base commit.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod totp_replay_and_password_limit_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use uuid::Uuid;

    const PASSWORD: &str = "Totp-Replay-Pa55-Word!";

    fn request(
        method: &str,
        uri: &str,
        body: serde_json::Value,
        peer: &str,
        bearer: Option<&str>,
    ) -> Request<Body> {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let mut req = req.body(Body::from(body.to_string())).expect("request");
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            peer.parse::<std::net::SocketAddr>().expect("peer addr"),
        ));
        req
    }

    async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
        let (status, bytes) = tdh::send(app.clone(), req).await;
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::json!(String::from_utf8_lossy(&bytes)));
        (status, json)
    }

    async fn seed(pool: &sqlx::PgPool) -> (crate::models::user::User, TOTP) {
        let id = Uuid::new_v4();
        let username = format!("totp-replay-{}", id.simple());
        let secret = Secret::generate_secret().to_encoded().to_string();
        let hash = AuthService::hash_password(PASSWORD).await.expect("hash");
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, \
             is_active, must_change_password, totp_enabled, totp_secret, totp_backup_codes, \
             totp_verified_at) \
             VALUES ($1, $2, $3, $4, 'local', false, true, false, true, $5, '[]', NOW())",
        )
        .bind(id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .bind(&hash)
        .bind(&secret)
        .execute(pool)
        .await
        .expect("seed TOTP-enrolled user");
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .expect("user row");
        let totp = build_totp(decode_secret(&secret).unwrap(), username).unwrap();
        (user, totp)
    }

    fn rig(pool: &sqlx::PgPool, tag: &str) -> (axum::Router, AuthService, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("totp-r2-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("storage dir");
        let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
        let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
        (crate::api::routes::create_router(state), svc, dir)
    }

    /// T-151: a code accepted once (seen over a shoulder, or phished in real
    /// time) must not open a second session with the password, through a
    /// fresh pending token, while the code is still inside its window.
    #[tokio::test]
    async fn an_accepted_code_is_not_accepted_again() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (user, totp) = seed(&pool).await;
        let (app, svc, dir) = rig(&pool, "replay");
        let code = totp.generate_current().unwrap();
        let mut statuses = Vec::new();
        for (i, peer) in ["198.51.100.61:1", "198.51.100.62:1"].iter().enumerate() {
            let pending = svc.generate_totp_pending_token(&user).expect("pending");
            let (s, b) = call(
                &app,
                request(
                    "POST",
                    "/api/v1/auth/totp/verify",
                    serde_json::json!({"totp_token": pending, "code": code}),
                    peer,
                    None,
                ),
            )
            .await;
            eprintln!(
                "verify #{} with code {code} from {peer} -> {s}, access_token issued: {}, {}",
                i + 1,
                b["access_token"].is_string(),
                b["message"]
            );
            statuses.push(s);
        }
        tdh::cleanup_user(&pool, user.id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(statuses[0], StatusCode::OK, "control: the code works once");
        assert_eq!(
            statuses[1],
            StatusCode::UNAUTHORIZED,
            "the same code must not be accepted a second time"
        );
    }

    /// T-152: a session holder (a stolen access token, no password) guessing
    /// the password at `/auth/totp/disable`. Each guess is a bcrypt verify, so
    /// the route needs a limit, and wrong passwords count toward the account
    /// lockout as they do at `/auth/login`.
    #[tokio::test]
    async fn disable_password_guesses_are_limited_and_counted() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (user, totp) = seed(&pool).await;
        let (app, svc, dir) = rig(&pool, "disable-pw");
        let session = svc
            .generate_session_tokens(&user)
            .expect("session")
            .access_token;
        let mut counts = std::collections::BTreeMap::new();
        for i in 0..20 {
            let (s, _) = call(
                &app,
                request(
                    "POST",
                    "/api/v1/auth/totp/disable",
                    serde_json::json!({
                        "password": format!("wrong-guess-{i}"),
                        "code": totp.generate_current().unwrap(),
                    }),
                    "198.51.100.63:1",
                    Some(&session),
                ),
            )
            .await;
            *counts.entry(s.as_u16()).or_insert(0usize) += 1;
        }
        let (failed, locked): (i32, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as("SELECT failed_login_attempts, locked_until FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(&pool)
                .await
                .expect("lockout columns");
        eprintln!(
            "20 wrong passwords on /auth/totp/disable with a session -> {counts:?}; \
             failed_login_attempts={failed}, locked_until={locked:?}"
        );
        tdh::cleanup_user(&pool, user.id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            counts.get(&429).copied().unwrap_or(0) > 0,
            "the route must be rate limited: {counts:?}"
        );
        assert!(
            counts.get(&401).copied().unwrap_or(0) <= 5,
            "no more than a handful of passwords are checked: {counts:?}"
        );
        assert!(failed > 0, "wrong passwords count toward the lockout");
    }

    /// Review round 2: a password lockout earned at `/auth/login` (five wrong
    /// passwords, which anyone can send) must not keep the owner, who has the
    /// password, a session and the code, from turning 2FA off. The disable
    /// also resets the lockout counters, as a successful login does, and
    /// forgets the last accepted step (positive control for `/disable`).
    #[tokio::test]
    async fn disable_works_through_a_password_lockout_from_login() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (user, totp) = seed(&pool).await;
        let (app, svc, dir) = rig(&pool, "disable-locked");
        let mut logins = Vec::new();
        for i in 0..5 {
            let (s, _) = call(
                &app,
                request(
                    "POST",
                    "/api/v1/auth/login",
                    serde_json::json!({"username": user.username, "password": format!("wrong-{i}")}),
                    "198.51.100.65:1",
                    None,
                ),
            )
            .await;
            logins.push(s.as_u16());
        }
        let locked: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT locked_until FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let session = svc
            .generate_session_tokens(&user)
            .expect("session")
            .access_token;
        let (status, body) = call(
            &app,
            request(
                "POST",
                "/api/v1/auth/totp/disable",
                serde_json::json!({"password": PASSWORD, "code": totp.generate_current().unwrap()}),
                "198.51.100.65:1",
                Some(&session),
            ),
        )
        .await;
        let row: (
            bool,
            Option<i64>,
            i32,
            Option<chrono::DateTime<chrono::Utc>>,
        ) = sqlx::query_as(
            "SELECT totp_enabled, totp_last_step, failed_login_attempts, locked_until \
                 FROM users WHERE id = $1",
        )
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        eprintln!(
            "5 wrong logins -> {logins:?}, locked_until={locked:?}; /disable with the right \
             password and code -> {status} {body}; (totp_enabled, totp_last_step, \
             failed_login_attempts, locked_until) = {row:?}"
        );
        tdh::cleanup_user(&pool, user.id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(locked.is_some(), "control: the login lockout is on");
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(row, (false, None, 0, None));
    }

    /// Turn a seeded account into an SSO account without a local password.
    async fn make_passwordless(pool: &sqlx::PgPool, id: Uuid) {
        sqlx::query("UPDATE users SET auth_provider = 'oidc', password_hash = NULL WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .expect("passwordless account");
    }

    async fn totp_enabled(pool: &sqlx::PgPool, id: Uuid) -> bool {
        sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("totp_enabled")
    }

    /// #7669: an account without a local password turns 2FA off with a current
    /// code alone; a wrong code and an already used one are refused. An account
    /// with a password still needs it.
    #[tokio::test]
    async fn disable_without_a_local_password_needs_only_the_code_7669() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (sso, sso_totp) = seed(&pool).await;
        make_passwordless(&pool, sso.id).await;
        let (local, local_totp) = seed(&pool).await;
        let (app, svc, dir) = rig(&pool, "disable-sso");
        let disable = |session: String, code: String| {
            let req = request(
                "POST",
                "/api/v1/auth/totp/disable",
                serde_json::json!({ "code": code }),
                "198.51.100.71:1",
                Some(&session),
            );
            let app = app.clone();
            async move { call(&app, req).await }
        };
        let session = |user: &crate::models::user::User| {
            svc.generate_session_tokens(user)
                .expect("session")
                .access_token
        };

        let local_answer = disable(session(&local), local_totp.generate_current().unwrap()).await;
        let local_enabled = totp_enabled(&pool, local.id).await;

        let wrong = disable(session(&sso), "not-a-code".to_string()).await;
        // A code whose step the account has already used, as after a sign-in.
        sqlx::query("UPDATE users SET totp_last_step = $2 WHERE id = $1")
            .bind(sso.id)
            .bind(i64::MAX)
            .execute(&pool)
            .await
            .unwrap();
        let replayed = disable(session(&sso), sso_totp.generate_current().unwrap()).await;
        sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
            .bind(sso.id)
            .execute(&pool)
            .await
            .unwrap();
        let enabled_before = totp_enabled(&pool, sso.id).await;
        let right = disable(session(&sso), sso_totp.generate_current().unwrap()).await;
        let enabled_after = totp_enabled(&pool, sso.id).await;
        let audited = tdh::audit_count_eventually(&pool, sso.id, "TOTP_DISABLED", 1).await;

        tdh::cleanup_user(&pool, sso.id).await;
        tdh::cleanup_user(&pool, local.id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(local_answer.0, StatusCode::UNAUTHORIZED, "{local_answer:?}");
        assert_eq!(local_answer.1["message"], "Invalid password");
        assert!(local_enabled, "a password account needs its password");
        assert_eq!(wrong.0, StatusCode::UNAUTHORIZED, "{wrong:?}");
        assert_eq!(replayed.0, StatusCode::UNAUTHORIZED, "{replayed:?}");
        assert!(enabled_before, "a refused code changes nothing");
        assert_eq!(right.0, StatusCode::OK, "{right:?}");
        assert!(!enabled_after);
        assert_eq!(audited, 1);
    }

    /// #7669: without a password the guesses at the code are bounded by the same
    /// per-account budget and per-user limiter.
    #[tokio::test]
    async fn disable_without_a_local_password_spends_the_code_budget_7669() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (user, _) = seed(&pool).await;
        make_passwordless(&pool, user.id).await;
        let (app, svc, dir) = rig(&pool, "disable-sso-budget");
        let session = svc
            .generate_session_tokens(&user)
            .expect("session")
            .access_token;
        let mut statuses = Vec::new();
        for _ in 0..20 {
            let req = request(
                "POST",
                "/api/v1/auth/totp/disable",
                serde_json::json!({ "code": "not-a-code" }),
                "198.51.100.72:1",
                Some(&session),
            );
            statuses.push(call(&app, req).await.0.as_u16());
        }
        let failed: Option<i32> =
            sqlx::query_scalar("SELECT totp_failed_attempts FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(&pool)
                .await
                .expect("attempts");
        tdh::cleanup_user(&pool, user.id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(statuses.contains(&429), "rate limited: {statuses:?}");
        assert!(failed.unwrap_or(0) > 0, "wrong codes are counted");
    }

    /// #7669: an administrator in a sign-in session resets another user's 2FA.
    /// The user's sessions end, on every replica, and the audit log names the
    /// administrator. An API token, a non-admin, and the administrator's own
    /// account are refused.
    #[tokio::test]
    async fn admin_resets_totp_of_another_user_7669() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (target, _) = seed(&pool).await;
        make_passwordless(&pool, target.id).await;
        sqlx::query(
            "UPDATE users SET totp_failed_attempts = 5, totp_last_step = 1, \
             totp_locked_until = NOW() + INTERVAL '1 hour', \
             privileges_changed_at = NOW() - INTERVAL '1 day' WHERE id = $1",
        )
        .bind(target.id)
        .execute(&pool)
        .await
        .expect("locked second factor");
        let (mut admin, _) = seed(&pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(admin.id)
            .execute(&pool)
            .await
            .expect("admin");
        admin.is_admin = true;
        let (app, svc, dir) = rig(&pool, "admin-reset");
        let admin_session = svc
            .generate_session_tokens(&admin)
            .expect("session")
            .access_token;
        let target_session = svc
            .generate_session_tokens(&target)
            .expect("session")
            .access_token;
        let (admin_token, _) = svc
            .generate_api_token(admin.id, "reset", vec!["admin".to_string()], Some(1))
            .await
            .expect("API token");
        let reset = |id: Uuid, bearer: &str| {
            let req = request(
                "POST",
                &format!("/api/v1/users/{id}/totp/reset"),
                serde_json::json!({}),
                "198.51.100.73:1",
                Some(bearer),
            );
            let app = app.clone();
            async move { call(&app, req).await }
        };

        let by_user = reset(admin.id, &target_session).await;
        let by_token = reset(target.id, &admin_token).await;
        let own = reset(admin.id, &admin_session).await;
        let enabled_before = totp_enabled(&pool, target.id).await;
        let done = reset(target.id, &admin_session).await;
        let again = reset(target.id, &admin_session).await;

        // Enabled, everything cleared, stored session watermark moved.
        let row: (bool, bool, bool) = sqlx::query_as(
            "SELECT totp_enabled, \
             totp_secret IS NULL AND totp_backup_codes IS NULL AND totp_last_step IS NULL \
             AND totp_locked_until IS NULL AND COALESCE(totp_failed_attempts, 0) = 0, \
             privileges_changed_at > NOW() - INTERVAL '1 hour' FROM users WHERE id = $1",
        )
        .bind(target.id)
        .fetch_one(&pool)
        .await
        .expect("target row");
        let session_after = call(
            &app,
            request(
                "GET",
                "/api/v1/users/me",
                serde_json::json!({}),
                "198.51.100.73:1",
                Some(&target_session),
            ),
        )
        .await;
        let audited = tdh::audit_count_eventually(&pool, target.id, "TOTP_DISABLED", 1).await;
        let invalidated =
            tdh::audit_count_eventually(&pool, target.id, "SESSIONS_INVALIDATED", 1).await;
        let actor = sqlx::query_scalar::<_, Option<String>>(
            "SELECT details->>'actor_id' FROM audit_log \
             WHERE resource_id = $1 AND action = 'TOTP_DISABLED' LIMIT 1",
        )
        .bind(target.id)
        .fetch_optional(&pool)
        .await
        .expect("audit row")
        .flatten();
        let admin_enabled = totp_enabled(&pool, admin.id).await;

        tdh::cleanup_user(&pool, target.id).await;
        tdh::cleanup_user(&pool, admin.id).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(by_user.0, StatusCode::FORBIDDEN, "{by_user:?}");
        assert_eq!(by_token.0, StatusCode::FORBIDDEN, "{by_token:?}");
        assert_eq!(own.0, StatusCode::BAD_REQUEST, "{own:?}");
        assert!(
            admin_enabled,
            "not a way around the code on one's own account"
        );
        assert!(enabled_before, "a refused reset changes nothing");
        assert_eq!(done.0, StatusCode::OK, "{done:?}");
        assert_eq!(again.0, StatusCode::BAD_REQUEST, "{again:?}");
        assert_eq!(row, (false, true, true));
        assert_eq!(session_after.0, StatusCode::UNAUTHORIZED);
        assert_eq!((audited, invalidated), (1, 1));
        assert_eq!(actor, Some(admin.id.to_string()));
    }

    /// Review round 2: after a disable, a secret enrolled again within the
    /// same 30-second step signs in; the disable's claimed step must not
    /// refuse the new secret's first code as a replay.
    #[tokio::test]
    async fn reenabling_and_signing_in_within_the_step_works() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (user, totp) = seed(&pool).await;
        let (app, svc, dir) = rig(&pool, "reenable");
        let session = svc
            .generate_session_tokens(&user)
            .expect("session")
            .access_token;
        let (disabled, body) = call(
            &app,
            request(
                "POST",
                "/api/v1/auth/totp/disable",
                serde_json::json!({"password": PASSWORD, "code": totp.generate_current().unwrap()}),
                "198.51.100.66:1",
                Some(&session),
            ),
        )
        .await;
        assert_eq!(disabled, StatusCode::OK, "control: disabled {body}");
        // Enrolled again with a new secret (as `/setup` + `/enable` leave it).
        let secret = Secret::generate_secret().to_encoded().to_string();
        sqlx::query(
            "UPDATE users SET totp_secret = $2, totp_enabled = true, \
             totp_backup_codes = '[]', totp_verified_at = NOW() WHERE id = $1",
        )
        .bind(user.id)
        .bind(&secret)
        .execute(&pool)
        .await
        .unwrap();
        let fresh = build_totp(decode_secret(&secret).unwrap(), user.username.clone()).unwrap();
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let pending = svc.generate_totp_pending_token(&user).expect("pending");
        let (status, body) = call(
            &app,
            request(
                "POST",
                "/api/v1/auth/totp/verify",
                serde_json::json!({"totp_token": pending, "code": fresh.generate_current().unwrap()}),
                "198.51.100.66:1",
                None,
            ),
        )
        .await;
        eprintln!(
            "re-enabled, first code of the new secret -> {status} {}",
            body["message"]
        );
        tdh::cleanup_user(&pool, user.id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Review round 2: a replayed code is counted against the budget and is
    /// never tried as a backup code. The account's backup codes here include
    /// the TOTP code itself, so a fall-through would sign in and consume it.
    #[tokio::test]
    async fn a_replayed_code_is_counted_and_never_tried_as_a_backup_code() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _policy = tdh::totp_policy_serial_lock().await;
        let (user, totp) = seed(&pool).await;
        let (app, svc, dir) = rig(&pool, "replay-backup");
        let code = totp.generate_current().unwrap();
        let hashed =
            serde_json::to_string(&vec![AuthService::hash_password(&code).await.unwrap()]).unwrap();
        sqlx::query("UPDATE users SET totp_backup_codes = $2 WHERE id = $1")
            .bind(user.id)
            .bind(&hashed)
            .execute(&pool)
            .await
            .unwrap();
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let mut statuses = Vec::new();
        for peer in ["198.51.100.67:1", "198.51.100.68:1"] {
            let pending = svc.generate_totp_pending_token(&user).expect("pending");
            let (s, _) = call(
                &app,
                request(
                    "POST",
                    "/api/v1/auth/totp/verify",
                    serde_json::json!({"totp_token": pending, "code": code}),
                    peer,
                    None,
                ),
            )
            .await;
            statuses.push(s);
        }
        let (count, codes): (Option<i32>, Option<String>) = sqlx::query_as(
            "SELECT totp_failed_attempts, totp_backup_codes FROM users WHERE id = $1",
        )
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let reused: i64 = {
            let mut n = 0;
            for _ in 0..50 {
                n = sqlx::query_scalar(
                    "SELECT count(*) FROM audit_log WHERE user_id = $1 \
                     AND details->>'reason' = 'totp_code_reused'",
                )
                .bind(user.id)
                .fetch_one(&pool)
                .await
                .unwrap_or(0);
                if n > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            n
        };
        eprintln!(
            "same code twice -> {statuses:?}; totp_failed_attempts={count:?}; backup codes \
             unchanged: {}; totp_code_reused audit rows: {reused}",
            codes.as_deref() == Some(hashed.as_str())
        );
        tdh::cleanup_user(&pool, user.id).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(statuses, vec![StatusCode::OK, StatusCode::UNAUTHORIZED]);
        assert_eq!(count, Some(1), "the replay counts against the budget");
        assert_eq!(
            codes.as_deref(),
            Some(hashed.as_str()),
            "the backup code is untouched"
        );
        assert_eq!(reused, 1, "one totp_code_reused audit row");
    }

    /// T-152 (second half): `/auth/ci/token` was the last unauthenticated
    /// `/api/v1/auth` route with no rate limiter. It verifies an OIDC JWT and
    /// may fetch the issuer's keys.
    #[tokio::test]
    async fn ci_token_exchange_is_rate_limited() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (app, _svc, dir) = rig(&pool, "ci");
        let mut counts = std::collections::BTreeMap::new();
        for _ in 0..140 {
            let (s, _) = call(
                &app,
                request(
                    "POST",
                    "/api/v1/auth/ci/token",
                    serde_json::json!({"token": "not.a.jwt"}),
                    "198.51.100.64:1",
                    None,
                ),
            )
            .await;
            *counts.entry(s.as_u16()).or_insert(0usize) += 1;
        }
        eprintln!("140 POST /api/v1/auth/ci/token from one address -> {counts:?}");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            counts.get(&429).copied().unwrap_or(0) > 0,
            "the CI token exchange must be rate limited: {counts:?}"
        );
    }
}
