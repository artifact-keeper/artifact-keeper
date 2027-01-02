//! Authentication service.
//!
//! Handles user authentication, JWT token management, and password hashing.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::Instant;

use bcrypt::{hash, verify};
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{
    decode, encode, Algorithm, DecodingKey, EncodingKey, Header, TokenData, Validation,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::Semaphore;
use tracing::info;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::digest;
use crate::error::{AppError, Result};
use crate::models::access_scope::AccessScope;
use crate::models::user::{AuthProvider, User};
use crate::services::password_pbkdf2;

/// Federated authentication credentials
#[derive(Debug, Clone)]
pub struct FederatedCredentials {
    /// External provider user ID
    pub external_id: String,
    /// Username from provider
    pub username: String,
    /// Email from provider
    pub email: String,
    /// Display name from provider
    pub display_name: Option<String>,
    /// Groups/roles from provider claims
    pub groups: Vec<String>,
    /// Required group name for admin role (exact match); when set, replaces default pattern matching
    pub required_admin_group: Option<String>,
    /// Whether a first-time login may auto-provision a local account for this
    /// identity provider. When `false`, an authenticated principal that has no
    /// existing local user is rejected instead of being created on the fly
    /// (issue #2057, honours the OIDC "Auto Create Users" switch). Providers
    /// without an explicit toggle (LDAP/SAML) pass `true` to preserve behaviour.
    pub auto_create_users: bool,
    /// The provider configuration (`oidc_configs` / `saml_configs` /
    /// `ldap_configs` id) the login came through (#5483). The account is
    /// matched on `(auth_provider, auth_provider_id, external_id)`, so the
    /// same subject at another provider of the same type is another account.
    /// `None` keeps the type-wide match, for CI service accounts, whose
    /// `external_id` already names their provider.
    pub provider_id: Option<Uuid>,
}

/// Audit `reason` for a federated sign-in refused because the account
/// predates provider binding and its provider is not known (#5483).
pub const FEDERATED_ACCOUNT_UNLINKED: &str = "federated_account_unlinked";

/// Which account a federated sign-in resolves to (#5483).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FederatedAccountMatch {
    /// The account bound to this provider (or, with no provider, the
    /// type-wide match).
    Existing(Uuid),
    /// Only an account whose provider is unknown has this subject: it may
    /// belong to another provider of the same type, so it is not claimed and
    /// no second account is created beside it.
    Unlinked(Uuid),
    /// No account has this subject at this provider.
    New,
}

/// Pick the account for a federated sign-in from the accounts that carry its
/// `(auth_provider, external_id)`, given as `(user id, auth_provider_id)`.
fn match_federated_account(
    candidates: &[(Uuid, Option<Uuid>)],
    provider_id: Option<Uuid>,
) -> FederatedAccountMatch {
    let Some(provider_id) = provider_id else {
        return candidates
            .first()
            .map_or(FederatedAccountMatch::New, |(id, _)| {
                FederatedAccountMatch::Existing(*id)
            });
    };
    if let Some((id, _)) = candidates.iter().find(|(_, p)| *p == Some(provider_id)) {
        return FederatedAccountMatch::Existing(*id);
    }
    match candidates.iter().find(|(_, p)| p.is_none()) {
        Some((id, _)) => FederatedAccountMatch::Unlinked(*id),
        None => FederatedAccountMatch::New,
    }
}

/// The 403 for [`FederatedAccountMatch::Unlinked`].
fn federated_account_unlinked_error() -> AppError {
    AppError::Authorization(
        "This account was created before sign-ins were bound to a single identity \
         provider, and more than one provider of this type could have created it. \
         Ask an administrator to link the account to its identity provider."
            .to_string(),
    )
}

/// Decide whether a federated login is allowed to proceed given the provider's
/// auto-provisioning policy (issue #2057).
///
/// An identity provider may authenticate a principal that has no local account
/// yet. Auto-creating that account is gated behind the provider's "Auto Create
/// Users" switch: when it is off, the login is refused instead of silently
/// creating a user. Principals that already have a local account are always
/// allowed through so existing users keep working regardless of the toggle.
///
/// Returns `Err(AppError::Authorization)` (HTTP 403) when provisioning is
/// required but disabled, and `Ok(())` otherwise.
#[allow(clippy::result_large_err)]
fn guard_federated_provisioning(user_exists: bool, auto_create_users: bool) -> Result<()> {
    if !user_exists && !auto_create_users {
        return Err(AppError::Authorization(
            "This identity provider does not allow automatic account creation; \
             ask an administrator to create your account first"
                .to_string(),
        ));
    }
    Ok(())
}

/// Result of group-to-role mapping
#[derive(Debug, Clone, Default)]
pub struct RoleMapping {
    /// Whether the user should be an admin.
    /// `None` means no admin group was found in claims; preserve existing value.
    pub is_admin: Option<bool>,
    /// Additional role names to assign
    pub roles: Vec<String>,
}

/// `token_type` marker for OCI registry offline refresh tokens (#2487).
///
/// The Docker `/v2/token` offline token is byte-identical in shape to a
/// web-session refresh token except for this discriminator. It exists so the
/// two refresh classes are mutually exclusive across endpoints:
///   * `mint_access_from_registry_refresh` (the reusable, non-rotating
///     `/v2/token` path) REQUIRES this marker and rejects a bare `"refresh"`
///     web token — otherwise the non-consuming path would be a replay oracle
///     that revives already-rotated/consumed web tokens, bypassing single-use
///     rotation + replay-family-revocation.
///   * `refresh_tokens` (the interactive `/api/v1/auth/refresh` path) keeps
///     its `token_type != "refresh"` guard, so a registry token carrying this
///     marker is rejected there too.
pub(crate) const REGISTRY_REFRESH_TOKEN_TYPE: &str = "registry_refresh";

/// Grace window (seconds) during which a second presentation of an
/// already-consumed refresh `jti` is treated as a benign in-flight
/// double-submit (e.g. two tabs / a retried request racing the same rotation)
/// rather than a genuine token-theft replay.
///
/// Inside the grace, and only while the winner's freshly-minted successor is
/// still live, the loser is rejected with a plain 401 and the family is left
/// intact. Outside the grace — or once the successor has itself been
/// consumed/revoked — a repeat presentation is a genuine replay and revokes the
/// whole family per RFC 9700 §2.2.2. All comparisons are evaluated in the DB
/// (`NOW()` vs `consumed_at`) so replica clock skew cannot flip the verdict.
const REFRESH_REPLAY_BENIGN_GRACE_SECS: i64 = 30;

/// Result of API token validation: the user plus the token's constraints.
#[derive(Clone)]
pub struct ApiTokenValidation {
    /// The authenticated user
    pub user: User,
    /// Token scopes (e.g. "read:artifacts", "write:artifacts", "*")
    pub scopes: Vec<String>,
    /// Repository-scope authorization decision for this token.
    /// `Admin` = unrestricted; `Restricted(v)` = allowlist; `Restricted(vec![])` = deny-all.
    pub allowed_repo_ids: AccessScope,
    /// When the underlying API token expires (`None` = never). Carried so
    /// exchange surfaces (`/v2/token`) can cap any bearer they mint at the
    /// credential's own expiry — an exchanged JWT must not outlive the token
    /// it came from (#3460).
    pub expires_at: Option<DateTime<Utc>>,
    /// The API token's row id. An exchange stamps it as the
    /// `root_family_id` of the JWT it mints, so revoking the token ends that
    /// JWT too. A token minted with this token as the presenting credential
    /// records it as its parent, so revoking this token revokes that child
    /// too (GHSA-756c-4f93-5cmr).
    pub token_id: Uuid,
}

redacted_debug!(ApiTokenValidation {
    show user,
    show scopes,
    show allowed_repo_ids,
    show expires_at,
    show token_id,
});

/// The credential that presented an API-token mint, as far as it bounds the
/// minted token (GHSA-756c-4f93-5cmr): the new token expires no later than
/// the presenter, and is revoked with it.
///
/// Only two things build one, so a mint cannot go ahead unbounded by
/// accident: [`AuthService::mint_presenter_for_credential`], from a
/// validated credential, and [`MintPresenter::interactive_session`], the one
/// audited unbounded constructor, which only
/// `middleware::auth::mint_presenter` calls. The fields are private and
/// there is no `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintPresenter {
    /// The presenting credential's expiry; the new token's `expires_at` is
    /// capped at it. `None`: no cap (an interactive session, a password, a
    /// non-expiring API token, or a token the server issues itself).
    expires_at: Option<DateTime<Utc>>,
    /// The presenting API token, recorded as the new token's
    /// `parent_token_id` so revoking it revokes the new token too.
    parent_token_id: Option<Uuid>,
}

impl MintPresenter {
    /// No presenting credential bounds the mint. Private: a token the server
    /// issues for its own use ([`AuthService::generate_api_token`]).
    const UNBOUNDED: Self = Self {
        expires_at: None,
        parent_token_id: None,
    };

    /// The mint was presented by an interactive login: a web or CLI session
    /// or a username and password, which issue long-lived tokens on purpose.
    /// Unbounded. Only `middleware::auth::mint_presenter` may call this, after
    /// checking the principal is not an API token or a token-derived JWT
    /// (`every_request_api_token_mint_passes_its_presenter` enforces it).
    pub fn interactive_session() -> Self {
        Self::UNBOUNDED
    }

    /// The presenting credential's expiry, which caps the new token's.
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.expires_at
    }

    /// The presenting API token, recorded as the new token's parent.
    pub fn parent_token_id(&self) -> Option<Uuid> {
        self.parent_token_id
    }
}

/// Result of an API token mint, including how the expiration policy (#3460)
/// shaped it, so handlers can reflect the authoritative `expires_at` (and
/// whether the policy was applied) back to the caller.
#[derive(Debug, Clone)]
pub struct MintedApiToken {
    /// The plaintext token (returned once, never stored or logged).
    pub token: String,
    /// The token row id.
    pub id: Uuid,
    /// The expiry actually stamped on the row (`None` = never expires).
    pub expires_at: Option<DateTime<Utc>>,
    /// True when the expiration policy applied a default or constrained the
    /// request.
    pub policy_applied: bool,
}

/// JWT claims structure.
///
/// `jti` and `family_id` are populated on refresh tokens for reuse/replay
/// detection per RFC 6819 §5.2.2.3 (see migration 087 and
/// [`refresh_tokens`] for the rotation/family-revocation logic). They are
/// serialized as standard JWT claims when present and omitted otherwise so
/// existing access-token consumers keep parsing the JWT unchanged. Access
/// tokens leave `jti` `None`; an access token minted as half of a token pair
/// carries its refresh token's `family_id` so logout can revoke the session
/// from the access token alone (#4831).
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    /// Subject (user ID)
    pub sub: Uuid,
    /// Username
    pub username: String,
    /// Email
    pub email: String,
    /// Is admin
    pub is_admin: bool,
    /// Whether this subject is a service account. Carried so registry rate
    /// limiting can honor the service-account exemption without an extra users
    /// lookup on every verified OCI request (#6401 review).
    #[serde(default)]
    pub is_service_account: bool,
    /// Repository IDs this token is restricted to (None = unrestricted).
    ///
    /// Stamped on refresh tokens too, so a refresh re-mints the access token
    /// under the same restriction (#4261).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_repo_ids: Option<Vec<Uuid>>,
    /// Issued at (Unix timestamp)
    pub iat: i64,
    /// Issued-at in **milliseconds** (sub-second precision). Private,
    /// non-standard claim added in 1.2.1 to resolve the same-second
    /// credential-invalidation race (#1915/#1933): the standard RFC-7519
    /// `iat` is whole seconds, too coarse to order a token against a
    /// millisecond credential-change watermark that falls in the same second.
    ///
    /// `Option` for backward compatibility: tokens minted before this deploy
    /// have no `iat_ms`. Consumers MUST fall back to `iat * 1000` (the floored,
    /// conservative value) when absent — see `effective_iat_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat_ms: Option<i64>,
    /// Expiration time (Unix timestamp)
    pub exp: i64,
    /// Token type: "access" or "refresh"
    pub token_type: String,
    /// JWT ID. Set on refresh tokens for replay detection (#1174).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<Uuid>,
    /// Refresh-token family identifier. All tokens minted from the same login
    /// share a `family_id`; replay of a consumed token revokes the whole
    /// family. Set on refresh tokens and on the access token minted with
    /// them (#4831), and on the pair a credential exchange mints, where it
    /// is a family of its own; `None` on access-only mints. Logout revokes
    /// the family of the access token it is presented with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_id: Option<Uuid>,
    /// On a JWT a credential exchange minted (Conan `users/authenticate`,
    /// `/v2/token`), the credential at the root of the exchange chain: the
    /// presented API token's id, or the presented session's `family_id`. A
    /// JWT exchanged from such a JWT keeps it. The family check refuses the
    /// JWT when this family is signed out, or is a revoked or expired API
    /// token, so the JWT ends with its root credential (GHSA-r977-7gg9-r3gc).
    /// Kept apart from `family_id` so a logout presenting the exchanged JWT
    /// ends that JWT alone, not the session or API token it came from.
    /// `None` on every other token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_family_id: Option<Uuid>,
    /// Repository routing key this token is authorized to *pull* from, and
    /// ONLY that repository (#2093). Present only on scanner-minted tokens
    /// (see [`AuthService::generate_scan_token`]); enforced by
    /// `oci_v2::enforce_scan_pull_scope` on the OCI blob/manifest read
    /// handlers. `None` on every normal (login / refresh / API-token-exchange)
    /// token, where it is a no-op — normal tokens are unaffected. `Option`
    /// with a serde default so pre-existing tokens deserialize unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_pull_repo: Option<String>,
    /// Action-scope ceiling copied from the presenting API token (#2430).
    ///
    /// `None` = action-unrestricted (interactive password/TOTP login,
    /// federated CI-OIDC, or a scan token) — full read/write/delete. `Some(v)`
    /// = the exact action-scope allowlist copied from the API token that
    /// minted this JWT (e.g. `["read:artifacts"]`); enforced by
    /// [`AuthExtension::has_scope`]. The presence of `Some` — not
    /// `is_api_token` — is the token-derived-vs-interactive discriminator, so
    /// a JWT exchanged from a read-only API token can never be laundered up to
    /// write/delete. `Option` with a serde default so pre-existing tokens
    /// deserialize unchanged (and remain full, matching prior behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// Whether this token comes from an interactive sign-in (GHSA-6fww-xrgr-9gpp):
    /// a password login at `POST /auth/login`, a TOTP verify or forced
    /// enrolment, an SSO login, or a refresh of such a session. Every
    /// credential exchange (Conan `users/authenticate`, OCI `/v2/token` and
    /// its refresh grant, CI OIDC, device flow, Basic on a format route) mints
    /// `false`, and a refresh keeps the value of the refresh token it rotates.
    /// Account-security routes (TOTP setup, enable, disable) accept only
    /// `true`, and an unscoped token without it may not mint API tokens (see
    /// `AuthExtension::enforce_mint_ceiling`). Absent on tokens minted before
    /// the claim existed, which decode as `false`: such a session signs in
    /// again once before it can do either.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub session: bool,
}

impl Claims {
    /// Millisecond issued-at used for credential-invalidation ordering.
    /// Falls back to `iat * 1000` (floored to the second) for legacy tokens
    /// minted before the `iat_ms` claim existed. The floored fallback is the
    /// conservative/secure side: a legacy same-second token is treated as
    /// minted at the *start* of its second, so a same-second credential change
    /// (full-ms watermark) still rejects it.
    /// The families whose revocation ends this token: its own `family_id`
    /// and, on an exchanged JWT, its `root_family_id`.
    pub fn session_families(&self) -> impl Iterator<Item = Uuid> {
        self.family_id.into_iter().chain(self.root_family_id)
    }

    /// The root an exchange of this JWT chains the minted JWT to: the root
    /// of the chain it is already in, or else its own family.
    pub fn exchange_root(&self) -> Option<Uuid> {
        self.root_family_id.or(self.family_id)
    }

    pub fn effective_iat_ms(&self) -> i64 {
        self.iat_ms.unwrap_or_else(|| self.iat.saturating_mul(1000))
    }
}

/// JWT validation for tokens this server signed itself (HS256 sessions,
/// refresh tokens, TOTP tickets), on the HTTP and gRPC paths alike.
///
/// No expiry leeway: the library default of 60 s exists for clock skew
/// between an issuer and a verifier, and here both are this deployment. A
/// leeway would extend every minted token past the `exp` it was stamped
/// with, and chain with the leeway an exchanged credential was accepted
/// under (#4663): a CI assertion accepted 59 s past its `exp` used to yield
/// a token that was then accepted for another 60 s.
pub fn self_minted_validation() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 0;
    validation
}

/// `token_type` claim of a forced-TOTP-enrollment ticket (#2805). Kept distinct
/// from `totp_pending` so an enrollment ticket can never be redeemed at
/// `/auth/totp/verify` for a session, and vice versa.
pub const TOTP_ENROLLMENT_TOKEN_TYPE: &str = "totp_enroll";

/// Token pair response
#[derive(Debug, Serialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
}

/// An access token minted without a refresh token
/// ([`AuthService::generate_access_token_capped`]).
#[derive(Debug, Serialize)]
pub struct AccessToken {
    pub access_token: String,
    pub expires_in: u64,
}

impl From<TokenPair> for AccessToken {
    fn from(pair: TokenPair) -> Self {
        Self {
            access_token: pair.access_token,
            expires_in: pair.expires_in,
        }
    }
}

/// An [`AccessToken`] plus the instants a paired refresh token must share.
struct MintedAccess {
    token: AccessToken,
    now: DateTime<Utc>,
    iat_secs: i64,
    iat_ms: i64,
}

/// How long a validated API token result is kept in the in-memory cache before
/// the full DB + bcrypt verification is repeated.  Five minutes balances
/// performance (cargo makes ~40 authenticated requests per build) against
/// revocation latency (a revoked token remains valid at most this long).
const API_TOKEN_CACHE_TTL_SECS: u64 = 300;

/// Global set of revoked API token IDs. When an API token is revoked, its UUID
/// is added here so that any in-memory cache hit for that token is rejected
/// without waiting for the cache TTL to expire. Entries are retained for
/// twice the cache TTL since after that the cache entry itself will have
/// expired and the DB query will catch the revocation.
static REVOKED_API_TOKENS: OnceLock<RwLock<HashMap<Uuid, Instant>>> = OnceLock::new();

fn revoked_api_token_set() -> &'static RwLock<HashMap<Uuid, Instant>> {
    REVOKED_API_TOKENS.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Record an API token as revoked so cached validations are rejected immediately.
pub fn mark_api_token_revoked(token_id: Uuid) {
    mark_api_tokens_revoked(&[token_id]);
}

/// [`mark_api_token_revoked`] for a batch: one write lock and one prune of
/// the set for the whole batch, so a cascade of k tokens does not prune the
/// set k times while every API-token validation on this replica waits for
/// the read side.
pub fn mark_api_tokens_revoked(token_ids: &[Uuid]) {
    if token_ids.is_empty() {
        return;
    }
    if let Ok(mut set) = revoked_api_token_set().write() {
        let now = Instant::now();
        for id in token_ids {
            set.insert(*id, now);
        }
        let cutoff_secs = API_TOKEN_CACHE_TTL_SECS * 2;
        set.retain(|_, recorded_at| recorded_at.elapsed().as_secs() < cutoff_secs);
    }
}

/// How many times one pass of [`revoke_descendants`] is tried when Postgres
/// aborts it as a deadlock or a serialization failure.
const CASCADE_PASS_ATTEMPTS: u32 = 3;

/// A pass aborted with one of these SQLSTATEs changed nothing and can run
/// again: `40P01` (deadlock, two cascades over overlapping subtrees locking
/// rows in different orders) and `40001` (serialization failure).
fn is_retryable_cascade_code(code: Option<&str>) -> bool {
    matches!(code, Some("40P01" | "40001"))
}

/// Revoke every live API token minted, directly or through other tokens,
/// with one of `roots` as the presenting credential (`parent_token_id`,
/// GHSA-756c-4f93-5cmr), mark them revoked on this replica, and write an
/// `API_TOKEN_REVOKED` audit row for each. Returns the ids it revoked.
///
/// Each audit row names `actor`, the principal whose request revoked the
/// root (`None` for the background sweep), as the actor, the revoked token
/// as the resource, and the token's owner in the details; `surface` is
/// `parent_revoked`, or `parent_revoked_sweep` for the sweep. A pass's rows
/// are written by one task with one multi-row INSERT.
///
/// No depth limit: one recursive statement walks the whole tree, through
/// tokens already revoked, so a cascade an earlier call did not finish is
/// finished by running this again (see [`sweep_unfinished_revocations`]).
/// It repeats until a pass revokes nothing. A pass Postgres aborts as a
/// deadlock or serialization failure is retried. Each pass has a fresh
/// snapshot, so a child whose mint was waiting on its parent's row lock
/// (see [`AuthService::generate_api_token_with_value`]) and committed during
/// a pass is found by the next one; a mint that commits after the last pass
/// found its parent live, which means the parent was not in the tree. The
/// loop ends: `parent_token_id` is written only on insert and points at an
/// existing row, so there are no cycles, and every pass that does not end it
/// revokes at least one live row.
pub(crate) async fn revoke_descendants(
    db: &PgPool,
    roots: Vec<Uuid>,
    actor: Option<Uuid>,
    surface: &'static str,
) -> Result<Vec<Uuid>> {
    let mut revoked: Vec<Uuid> = Vec::new();
    if roots.is_empty() {
        return Ok(revoked);
    }
    #[cfg(test)]
    if take_injected_cascade_failure(&roots) {
        return Err(AppError::Database("injected cascade failure".to_string()));
    }
    loop {
        let mut attempt = 1;
        let pass: Vec<(Uuid, Uuid)> = loop {
            let result = sqlx::query_as::<_, (Uuid, Uuid)>(
                "WITH RECURSIVE tree(id) AS ( \
                     SELECT id FROM api_tokens WHERE parent_token_id = ANY($1) \
                     UNION \
                     SELECT t.id FROM api_tokens t JOIN tree ON t.parent_token_id = tree.id \
                 ) \
                 UPDATE api_tokens SET revoked_at = NOW() \
                 WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL \
                 RETURNING id, user_id",
            )
            .bind(&roots)
            .fetch_all(db)
            .await;
            match result {
                Ok(rows) => break rows,
                Err(e)
                    if attempt < CASCADE_PASS_ATTEMPTS
                        && is_retryable_cascade_code(
                            e.as_database_error().and_then(|d| d.code()).as_deref(),
                        ) =>
                {
                    tracing::debug!(attempt, error = %e, "API token cascade pass aborted; retrying");
                    attempt += 1;
                }
                Err(e) => return Err(AppError::Database(e.to_string())),
            }
        };
        if pass.is_empty() {
            break;
        }
        let ids: Vec<Uuid> = pass.iter().map(|(id, _)| *id).collect();
        mark_api_tokens_revoked(&ids);
        let entries: Vec<crate::services::audit_service::AuditEntry> = pass
            .iter()
            .map(|(id, owner)| {
                crate::services::audit_service::api_token_cascade_audit_entry(
                    actor, *id, *owner, surface,
                )
            })
            .collect();
        let audit_db = db.clone();
        tokio::spawn(async move {
            let lost = crate::services::audit_service::AuditService::new(audit_db)
                .log_batch(entries)
                .await;
            if lost > 0 {
                tracing::warn!(lost, "API token cascade: audit rows not written");
            }
        });
        revoked.extend(ids);
    }
    Ok(revoked)
}

/// Roots whose next [`revoke_descendants`] call fails before its first pass,
/// so a test can reproduce a cascade that errors after the root committed.
#[cfg(test)]
static INJECTED_CASCADE_FAILURES: std::sync::Mutex<Vec<Uuid>> = std::sync::Mutex::new(Vec::new());

/// Make the next cascade from `root` fail once (tests only).
#[cfg(test)]
pub(crate) fn inject_cascade_failure(root: Uuid) {
    INJECTED_CASCADE_FAILURES
        .lock()
        .expect("injected failures")
        .push(root);
}

#[cfg(test)]
fn take_injected_cascade_failure(roots: &[Uuid]) -> bool {
    let mut armed = INJECTED_CASCADE_FAILURES.lock().expect("injected failures");
    let before = armed.len();
    armed.retain(|r| !roots.contains(r));
    armed.len() != before
}

/// Most revoked tokens [`sweep_unfinished_revocations`] finishes per run.
pub(crate) const UNFINISHED_REVOCATION_SWEEP_LIMIT: i64 = 500;

/// Finish cascades that did not complete: revoke the live descendants of up
/// to [`UNFINISHED_REVOCATION_SWEEP_LIMIT`] revoked tokens that still have a
/// live child (GHSA-756c-4f93-5cmr). A cascade stops partway when a
/// database error follows the root's revocation, or when the root was
/// revoked by a replica that predates the cascade during a rolling upgrade.
/// The token lists hide revoked tokens, so a user cannot find the root to
/// revoke it again; the scheduler runs this at startup and then hourly.
/// The candidate query reads every token that has a parent, revoked and
/// expired ones included, through the partial index on `parent_token_id`
/// (`WHERE parent_token_id IS NOT NULL`), and keeps the live ones whose
/// parent is revoked: one scan of all linked rows per run. Returns how many
/// tokens it revoked.
pub(crate) async fn sweep_unfinished_revocations(db: &PgPool) -> Result<usize> {
    sweep_unfinished_revocations_among(db, None).await
}

/// [`sweep_unfinished_revocations`] limited to the parents in `parents` when
/// given, so a test sweeps only its own tree and cannot race another test's
/// cascade in the shared database.
async fn sweep_unfinished_revocations_among(
    db: &PgPool,
    parents: Option<&[Uuid]>,
) -> Result<usize> {
    let roots: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT c.parent_token_id FROM api_tokens c \
         JOIN api_tokens p ON p.id = c.parent_token_id \
         WHERE c.parent_token_id IS NOT NULL AND c.revoked_at IS NULL \
           AND p.revoked_at IS NOT NULL \
           AND ($2::uuid[] IS NULL OR p.id = ANY($2)) \
         LIMIT $1",
    )
    .bind(UNFINISHED_REVOCATION_SWEEP_LIMIT)
    .bind(parents)
    .fetch_all(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(revoke_descendants(db, roots, None, "parent_revoked_sweep")
        .await?
        .len())
}

/// Check whether an API token has been marked as revoked. `pub(crate)` so the
/// cache-invalidation listener's tests can observe the effect of applying an
/// `api_token_revoked` event without a database round-trip.
pub(crate) fn is_api_token_revoked_in_cache(token_id: Uuid) -> bool {
    if let Ok(set) = revoked_api_token_set().read() {
        return set.contains_key(&token_id);
    }
    false
}

// ---------------------------------------------------------------------------
// Session-family revocation (#4883)
//
// An access JWT minted as half of a token pair carries its refresh token's
// `family_id` (#4831). Logout and refresh-token replay detection record that
// family in `session_family_revocations` (migration 294), and every
// access-token validation refuses a token whose family is recorded there.
// This is the access-token side of a sign-out: before it, only the refresh
// family was revoked and the access token kept working until it expired.
//
// Same shape as the API-token revocation cache above (`REVOKED_API_TOKENS`,
// `API_TOKEN_CACHE_TTL_SECS`): a bounded in-process map keyed by family with a
// DB-backed miss path.
//   * A revoked verdict is sticky (a revocation is never undone), and a
//     revocation handled by this replica is written to the map before the DB
//     write, so a replayed token is refused here immediately.
//   * A not-revoked verdict is cached for `SESSION_REVOCATION_CACHE_TTL_SECS`
//     (default 5 s). That TTL is the cross-replica bound: a sign-out handled
//     by replica A is seen by replica B at the latest when B's cached verdict
//     for that family expires. 0 disables the negative cache (one indexed
//     lookup per access-token validation).
//   * The map is bounded; under pressure stale entries go first, then the
//     not-revoked verdicts, and as a last resort everything. Dropping an
//     entry only costs a DB lookup, the table is the source of truth.
// ---------------------------------------------------------------------------

/// 401 message for an access token whose session was signed out. Must not
/// contain "expired": `AuthFailureReason::for_token_error` would then count
/// it as an expired token.
pub(crate) const SESSION_SIGNED_OUT_MESSAGE: &str = "Session has been signed out";

/// 401 message for a per-scan token presented anywhere but the registry pull
/// routes (GHSA-6cjp-mm5w-47wx).
pub(crate) const SCAN_TOKEN_REFUSED_MESSAGE: &str = "A scan token is valid only for registry pulls";

/// Refuse a per-scan token ([`AuthService::generate_scan_token`]).
///
/// A scan token is pinned to one repository by its `scan_pull_repo` claim,
/// and only the OCI read gates (`oci_v2::enforce_scan_pull_scope`) enforce
/// that pin. Everywhere else it would be an unrestricted session for the
/// scanner account, able to read other repositories (GHSA-6cjp-mm5w-47wx).
/// Every access-token validator refuses it except
/// [`AuthService::validate_registry_access_token_live`], which only the OCI
/// Bearer paths call.
pub(crate) fn refuse_scan_token(claims: &Claims) -> Result<()> {
    if claims.scan_pull_repo.is_some() {
        return Err(AppError::Authentication(
            SCAN_TOKEN_REFUSED_MESSAGE.to_string(),
        ));
    }
    Ok(())
}

/// Environment variable naming how long a "session not revoked" verdict is
/// cached per refresh-token family, in seconds.
pub const SESSION_REVOCATION_CACHE_TTL_ENV: &str = "SESSION_REVOCATION_CACHE_TTL_SECS";

/// Default for [`SESSION_REVOCATION_CACHE_TTL_ENV`]: matches the credential
/// watermark cache ([`CREDENTIAL_DB_CACHE_TTL_SECS`]), so a sign-out, a
/// password change and a deactivation all reach every replica within the
/// same 5 s.
const DEFAULT_SESSION_REVOCATION_CACHE_TTL_SECS: u64 = 5;

/// Upper bound accepted for [`SESSION_REVOCATION_CACHE_TTL_ENV`]: the
/// API-token cache TTL. A longer window would leave a signed-out session
/// usable on other replicas for longer than a revoked API token.
const MAX_SESSION_REVOCATION_CACHE_TTL_SECS: u64 = API_TOKEN_CACHE_TTL_SECS;

/// Entry bound of the session-family verdict cache. One entry per active
/// session family seen by this replica; about 40 bytes each.
const SESSION_FAMILY_CACHE_MAX_ENTRIES: usize = 65_536;

/// How long a revoked verdict is kept in the map when the map is under
/// pressure. Beyond it the DB lookup answers again.
const SESSION_FAMILY_REVOKED_RETENTION: std::time::Duration =
    std::time::Duration::from_secs(24 * 3600);

/// Advisory lock key of the refresh tokens of one user, for
/// [`share_refresh_lock`].
fn refresh_user_lock(user_id: Uuid) -> String {
    format!("refresh-user:{user_id}")
}

/// Advisory lock key of one refresh-token family.
fn refresh_family_lock(family_id: Uuid) -> String {
    format!("refresh-family:{family_id}")
}

/// Share the transaction-scoped advisory lock `key`. A rotation inserts a row
/// that a concurrent revocation's `UPDATE` cannot see, so row locks alone do
/// not order the two. The rotation shares the user's lock and the family's; a
/// revocation takes the one it revokes by exclusively. Rotations do not wait
/// for each other here.
async fn share_refresh_lock(conn: &mut sqlx::PgConnection, key: &str) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
        .bind(key)
        .execute(conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// Refuse to renew a CI OIDC service account's session (#5054). See
/// [`AuthService::load_refreshable_user`].
fn refuse_ci_session_refresh(provider: AuthProvider) -> Result<()> {
    if provider == AuthProvider::Ci {
        return Err(AppError::Authentication(
            "A CI OIDC session cannot be refreshed; exchange a fresh CI token at \
             /api/v1/auth/ci/token instead"
                .to_string(),
        ));
    }
    Ok(())
}

/// Extra lifetime of a `session_family_revocations` row past the longest
/// token of its family, for clock skew between replicas.
const SESSION_FAMILY_REVOCATION_MARGIN_MINUTES: i64 = 60;

/// Parse [`SESSION_REVOCATION_CACHE_TTL_ENV`]. Unset or unparsable values
/// fall back to the default; values above the maximum are clamped.
fn parse_session_revocation_cache_ttl(raw: Option<&str>) -> std::time::Duration {
    let secs = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_SESSION_REVOCATION_CACHE_TTL_SECS)
        .min(MAX_SESSION_REVOCATION_CACHE_TTL_SECS);
    std::time::Duration::from_secs(secs)
}

/// The configured negative-cache TTL, read from the environment once.
pub(crate) fn session_revocation_cache_ttl() -> std::time::Duration {
    static TTL: OnceLock<std::time::Duration> = OnceLock::new();
    *TTL.get_or_init(|| {
        parse_session_revocation_cache_ttl(
            std::env::var(SESSION_REVOCATION_CACHE_TTL_ENV)
                .ok()
                .as_deref(),
        )
    })
}

/// Why a session family was revoked. Stored in
/// `session_family_revocations.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRevocationReason {
    /// `POST /api/v1/auth/logout`.
    Logout,
    /// A consumed refresh token of the family was presented again.
    RefreshReplay,
}

impl SessionRevocationReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Logout => "logout",
            Self::RefreshReplay => "refresh_replay",
        }
    }
}

/// Bounded verdict cache for session families: `true` = revoked (sticky),
/// `false` = not revoked as of the recorded instant.
#[derive(Debug)]
struct SessionFamilyCache {
    entries: HashMap<Uuid, (bool, Instant)>,
    max_entries: usize,
}

impl SessionFamilyCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// The cached verdict, or `None` when the DB must be asked: no entry, or
    /// a not-revoked verdict older than `ttl`.
    fn get(&self, family_id: Uuid, now: Instant, ttl: std::time::Duration) -> Option<bool> {
        match self.entries.get(&family_id) {
            Some(&(true, _)) => Some(true),
            Some(&(false, at)) if now.saturating_duration_since(at) < ttl => Some(false),
            _ => None,
        }
    }

    /// Record a verdict. A not-revoked verdict never overwrites a revoked one,
    /// so a DB read that raced a local sign-out cannot resurrect the session.
    fn record(&mut self, family_id: Uuid, revoked: bool, now: Instant, ttl: std::time::Duration) {
        if !revoked && ttl.is_zero() {
            return;
        }
        if !self.entries.contains_key(&family_id) && self.entries.len() >= self.max_entries {
            self.make_room(now, ttl);
        }
        match self.entries.get_mut(&family_id) {
            Some(entry) if entry.0 && !revoked => {}
            Some(entry) => *entry = (revoked, now),
            None => {
                self.entries.insert(family_id, (revoked, now));
            }
        }
    }

    /// Evict down to a low-water mark (three quarters of the bound), not just
    /// below the bound: otherwise a map held near capacity by fresh revoked
    /// verdicts would pay a full O(n) sweep under the write lock on every new
    /// family instead of once per quarter of the capacity.
    fn make_room(&mut self, now: Instant, ttl: std::time::Duration) {
        let low_water = self.max_entries - self.max_entries / 4;
        self.entries.retain(|_, &mut (revoked, at)| {
            let age = now.saturating_duration_since(at);
            if revoked {
                age < SESSION_FAMILY_REVOKED_RETENTION
            } else {
                age < ttl
            }
        });
        if self.entries.len() >= low_water {
            self.entries.retain(|_, &mut (revoked, _)| revoked);
        }
        if self.entries.len() >= low_water {
            self.entries.clear();
        }
    }
}

static SESSION_FAMILY_VERDICTS: OnceLock<RwLock<SessionFamilyCache>> = OnceLock::new();

fn session_family_cache() -> &'static RwLock<SessionFamilyCache> {
    SESSION_FAMILY_VERDICTS
        .get_or_init(|| RwLock::new(SessionFamilyCache::new(SESSION_FAMILY_CACHE_MAX_ENTRIES)))
}

/// Record on this replica that `family_id` is revoked, so its access tokens
/// are refused here without waiting for a DB lookup.
pub(crate) fn mark_session_family_revoked(family_id: Uuid) {
    if let Ok(mut cache) = session_family_cache().write() {
        cache.record(
            family_id,
            true,
            Instant::now(),
            session_revocation_cache_ttl(),
        );
    }
}

/// In-memory half of the session-family check: `true` only when this replica
/// already knows the family is revoked. Used by the sync
/// [`AuthService::validate_access_token`], which has no DB access.
pub(crate) fn is_session_family_revoked_in_cache(family_id: Uuid) -> bool {
    session_family_cache()
        .read()
        .map(|cache| cache.entries.get(&family_id).is_some_and(|e| e.0))
        .unwrap_or(false)
}

/// Replica-safe session-family check: the cached verdict when fresh,
/// otherwise one primary-key lookup in `session_family_revocations`.
pub(crate) async fn is_session_family_revoked(db: &PgPool, family_id: Uuid) -> Result<bool> {
    is_session_family_revoked_with_ttl(db, family_id, session_revocation_cache_ttl()).await
}

async fn is_session_family_revoked_with_ttl(
    db: &PgPool,
    family_id: Uuid,
    ttl: std::time::Duration,
) -> Result<bool> {
    if let Ok(cache) = session_family_cache().read() {
        if let Some(revoked) = cache.get(family_id, Instant::now(), ttl) {
            return Ok(revoked);
        }
    }
    // Stamp the verdict with the instant BEFORE the read, so its TTL never
    // extends past what the read could have observed.
    let asked_at = Instant::now();
    // A family is also refused when its id is an API token that is revoked
    // or expired: a JWT a credential exchange minted from an API token carries
    // the token's id as its `root_family_id` (GHSA-r977-7gg9-r3gc), and must
    // not outlive the token. Both are primary-key lookups.
    let revoked = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM session_family_revocations WHERE family_id = $1) \
             OR EXISTS (SELECT 1 FROM api_tokens WHERE id = $1 \
                        AND (revoked_at IS NOT NULL OR expires_at <= NOW()))",
    )
    .bind(family_id)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if let Ok(mut cache) = session_family_cache().write() {
        cache.record(family_id, revoked, asked_at, ttl);
    }
    Ok(revoked)
}

/// Preserve the existing lowercase, hex-encoded cache key.
fn api_token_cache_key(token: &[u8]) -> String {
    hex::encode(digest::sha256(token))
}

/// Cached API token validation entry. Extends `ApiTokenValidation` with
/// the token's database ID and expiry so that revocation and expiration
/// can be checked on cache hit without a DB round-trip.
#[derive(Clone, Debug)]
struct CachedApiTokenEntry {
    validation: ApiTokenValidation,
    token_id: Uuid,
    expires_at: Option<DateTime<Utc>>,
    /// The token's stored repository selector. Which repositories it matches
    /// changes with their labels and keys, so a cache hit resolves it again.
    repo_selector: Option<serde_json::Value>,
}

/// In-memory fast-path cache for the DB-backed credential-invalidation
/// check. The value is the highest of `users.password_changed_at` and
/// `users.totp_verified_at` (as a Unix timestamp in **milliseconds**) plus
/// the `Instant` it was cached so entries can expire after
/// [`CREDENTIAL_DB_CACHE_TTL_SECS`].
/// `users.updated_at` is deliberately NOT folded into the watermark — it
/// bumps on benign profile edits (display name, email, role) so including
/// it would invalidate tokens on changes that are not credential-bearing
/// (regression caught in PR #1190 review). Process-local; DB is the
/// source of truth so multi-replica deployments stay consistent (#1173).
///
/// The `i64` watermark is in **milliseconds** (sub-second precision) and is
/// compared against the token's millisecond issued-at
/// (`Claims::effective_iat_ms`): a real credential change happens strictly
/// after the token was minted, so its `password_changed_at` carries a positive
/// millisecond offset above the token's `iat_ms` and the token is rejected even
/// when both fall in the same wall-clock second. Legacy tokens without `iat_ms`
/// fall back to the floored `iat * 1000` (conservative side).
static CREDENTIAL_INVALIDATIONS: OnceLock<RwLock<HashMap<Uuid, (i64, Instant)>>> = OnceLock::new();
/// Retention window for in-memory watermarks, in **milliseconds** (matches
/// the millisecond watermark unit).
const INVALIDATION_RETENTION_MS: i64 = 7 * 24 * 3600 * 1000;
/// How long a DB-backed credential-change watermark stays cached in the
/// in-memory fast-path. 5 s is short enough that an invalidation on
/// another replica is observed by every other replica almost immediately
/// (worst-case latency = TTL + DB round-trip) while still avoiding a DB
/// round-trip on every single request that comes in within a burst.
const CREDENTIAL_DB_CACHE_TTL_SECS: u64 = 5;

/// Bounded cross-host clock-skew tolerance, in **milliseconds**, applied to
/// the **DB-derived** credential-change watermark (#2245).
///
/// The token's issued-at ([`Claims::effective_iat_ms`]) is stamped from the
/// API host's clock, while the DB watermark
/// (`GREATEST(password_changed_at, totp_verified_at, privileges_changed_at)`)
/// is stamped by Postgres `NOW()` — two different clocks whenever the API
/// server and the database run on different hosts. When the API host lags the
/// database by ordinary NTP-level offset, a token minted strictly AFTER a
/// credential change can still carry `iat_ms < watermark` and be spuriously
/// rejected (fails closed — a 401 on a legitimate fresh login, reproduced in
/// CI with the database pinned to a different node than the runner).
///
/// [`fetch_credential_change_watermark`] subtracts this tolerance from the
/// DB-clock watermark at ingestion (see [`apply_db_clock_skew_tolerance`]),
/// so a token is only rejected when its `iat_ms` is more than this many
/// milliseconds behind the DB timestamp. 2 s covers NTP-grade cross-host
/// offset (typically well under 1 s) plus the up-to-999 ms floor error of
/// legacy whole-second `iat` tokens, while staying strictly inside the
/// existing cross-replica revocation-latency posture
/// ([`CREDENTIAL_DB_CACHE_TTL_SECS`] = 5 s) and a tiny fraction of the token
/// lifetime — a credential change still invalidates every token minted more
/// than 2 s before it, so the watermark's purpose (killing stale pre-change
/// tokens) is preserved.
///
/// Deliberately NOT applied to watermarks written by the local
/// `invalidate_user_tokens*` family: those are stamped from THIS host's
/// clock, the same clock domain as `iat_ms`, so no skew exists and the
/// millisecond-precision same-second ordering (#931/#1911/#1933) is kept
/// exact on the same-replica path.
pub(crate) const CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS: i64 = 2_000;

/// Shift a DB-clock watermark into the app-clock domain conservatively:
/// subtract [`CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS`] so the strict-`<`
/// comparison in [`is_token_invalidated_replica_safe`] cannot spuriously
/// reject a token minted (per the app clock) at-or-after the credential
/// change just because the app clock lags Postgres (#2245).
pub(crate) fn apply_db_clock_skew_tolerance(db_watermark_ms: i64) -> i64 {
    db_watermark_ms.saturating_sub(CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS)
}

fn invalidation_map() -> &'static RwLock<HashMap<Uuid, (i64, Instant)>> {
    CREDENTIAL_INVALIDATIONS.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Test hook: drop this process's cached credential-change watermark for
/// `user_id`, so the next replica-safe check reads the database instead of
/// waiting out `CREDENTIAL_DB_CACHE_TTL_SECS`.
#[cfg(test)]
pub(crate) fn forget_cached_credential_watermark(user_id: Uuid) {
    if let Ok(mut map) = invalidation_map().write() {
        map.remove(&user_id);
    }
}

/// Record a local credential invalidation in the in-memory fast-path so
/// subsequent token-validation checks on this replica reject tokens issued
/// at or before `now` without first waiting for the DB cache to refresh.
/// The DB columns (`password_changed_at`, `totp_verified_at`, `updated_at`)
/// remain the source of truth across replicas.
///
/// The watermark is set to `Utc::now().timestamp_millis()` (full millisecond
/// precision) — the **mint-then-invalidate** variant used by password change,
/// password reset and deactivation. Because the credential change happens
/// strictly after any pre-change token was minted, the watermark carries a
/// positive sub-second offset above the token's `iat_ms`, so even a token
/// minted in the same wall-clock second is rejected by the replica-safe strict
/// `<`. The **invalidate-then-mint** case (OIDC login / admin reset that mints
/// in the same request) also uses this full-millisecond variant: the fresh JWT
/// is minted microseconds AFTER the invalidate, so its `iat_ms` is strictly
/// greater than this watermark and survives strict `<` — no floor-second
/// special case is needed now that the token carries millisecond precision.
pub fn invalidate_user_tokens(user_id: Uuid) {
    let watermark_ms = Utc::now().timestamp_millis();
    invalidate_user_tokens_at(user_id, watermark_ms);
}

/// Variant of [`invalidate_user_tokens`] that exempts the caller's own JWT.
///
/// `caller_iat_ms` is the calling token's millisecond issued-at
/// ([`Claims::effective_iat_ms`]). The in-memory watermark is set to
/// `caller_iat_ms - 1` so the sync `<=` check still passes for the calling
/// token (`caller_iat_ms <= caller_iat_ms - 1` is false) while EVERY strictly-
/// older token (`iat_ms <= caller_iat_ms - 1`) is invalidated — now precise to
/// the millisecond, so an older token from the SAME second is also caught. (The
/// previous seconds-granularity offset `caller_iat * 1000 - 1` exempted every
/// other token minted earlier in the caller's own second; ms precision closes
/// that leak.) The sync path is the one consulted by the gRPC interceptor
/// (`grpc/auth_interceptor.rs`) and the TOTP causation tests, so the
/// exempt-caller offset here is load-bearing on those code paths.
///
/// Used by TOTP enable/disable so the session that initiated the credential
/// change is not logged out by the same operation. Other sessions (and any
/// stolen pre-change tokens) are still killed. The refresh-grant bypass
/// from #1146 is closed separately by the caller via
/// [`AuthService::revoke_all_refresh_token_families`].
pub fn invalidate_user_tokens_except_caller(user_id: Uuid, caller_iat_ms: i64) {
    // `caller_iat_ms - 1` (ms) so the sync `<=` check at the line
    // `issued_at_ms <= changed_at` lets the calling token through while every
    // strictly-older token (including an older same-second one) is caught.
    let watermark_ms = caller_iat_ms.saturating_sub(1);
    invalidate_user_tokens_at(user_id, watermark_ms);
}

/// Invalidate every OTHER session for `user_id` on a **self-service**
/// credential change (TOTP enable/disable), exempting the calling session's own
/// JWT so the user is not signed out by their own action (#1370).
///
/// `caller_iat_ms` is the calling token's millisecond issued-at
/// ([`Claims::effective_iat_ms`], surfaced as [`AuthExtension::iat_ms`]).
/// `None` — a non-JWT caller (API key, Basic username/password, service
/// account) that has no `iat` to exempt — falls back to killing ALL of the
/// user's sessions, preserving the original #1146 semantic.
///
/// This is the single home for the previously-duplicated "invalidate others,
/// keep caller" branch that lived verbatim in both `enable_totp` and
/// `disable_totp` (#1394). It is deliberately distinct from the plain
/// [`invalidate_user_tokens`] used by the admin-acting-on-another-user sites
/// (deactivate / reset / SSO demotion), which have no caller session to keep.
pub fn invalidate_other_sessions(user_id: Uuid, caller_iat_ms: Option<i64>) {
    match caller_iat_ms {
        Some(ms) => invalidate_user_tokens_except_caller(user_id, ms),
        None => invalidate_user_tokens(user_id),
    }
}

/// Set the in-memory watermark to a specific epoch **millisecond**. Shared by
/// the "invalidate everything", "floor second" and "exempt caller" variants
/// above.
///
/// The write is **monotonic**: an existing entry is only raised, never
/// lowered. This prevents a late stale DB fetch (or a lower-precision
/// invalidate) from clobbering a higher watermark already recorded by a
/// password change on this replica (cross-replica / >5s-cache hardening).
fn invalidate_user_tokens_at(user_id: Uuid, watermark_ms: i64) {
    if let Ok(mut map) = invalidation_map().write() {
        let now = Instant::now();
        map.entry(user_id)
            .and_modify(|e| {
                if watermark_ms > e.0 {
                    *e = (watermark_ms, now);
                }
            })
            .or_insert((watermark_ms, now));
        let cutoff = Utc::now().timestamp_millis() - INVALIDATION_RETENTION_MS;
        map.retain(|_, (ts, _)| *ts > cutoff);
    }
}

/// In-memory fast-path version of the credential-invalidation check.
///
/// Returns `true` only when this replica has seen an `invalidate_user_tokens`
/// call whose watermark is `>=` the token's millisecond issued-at
/// (`issued_at_ms`, resolved by the caller via `Claims::effective_iat_ms`).
/// Comparison is `<=` so a token minted at the exact watermark instant is
/// rejected too; with millisecond resolution on both sides this no longer
/// over-rejects a same-second-but-later token.
///
/// Callers
/// -------
/// * [`AuthService::validate_access_token`] (sync entry point with no
///   DB access): consults this map directly; the `<=` boundary
///   semantics above are the load-bearing guarantee.
/// * gRPC `auth_interceptor` test-mode branch (no DB pool wired): same
///   sync-only role.
///
/// [`is_token_invalidated_replica_safe`] intentionally does NOT call
/// this helper. The replica-safe path goes through
/// [`fetch_credential_change_watermark`] which serves the SAME
/// `invalidation_map` as a 5-second DB-result cache, and the strict `<`
/// comparator (post-#1248) must win over the `<=` here. Mixing the two
/// produced a release-gate regression on `v1.2.0-rc.1` where the first
/// admin request from a fresh non-admin user passed and every
/// subsequent request inside the cache window was rejected by the
/// conflated `<=`. Keep this distinction when adding new callers.
///
/// In multi-replica deployments this is best-effort: an invalidation fired
/// on replica A is not visible to replica B until `validate_token` /
/// `refresh_tokens` consults the DB via [`is_user_credentials_changed_db`].
/// The DB-backed check is the source of truth; this exists only as the
/// fast-path for the same replica.
pub(crate) fn is_token_invalidated(user_id: Uuid, issued_at_ms: i64) -> bool {
    if let Ok(map) = invalidation_map().read() {
        if let Some(&(changed_at_ms, _)) = map.get(&user_id) {
            // `issued_at_ms` is the token's millisecond issued-at (resolved by
            // the caller via `Claims::effective_iat_ms`); the watermark is in
            // milliseconds too. Sync plane keeps `<=` (see #1248 distinction at
            // `is_token_invalidated_replica_safe`).
            return issued_at_ms <= changed_at_ms;
        }
    }
    false
}

/// The in-memory invalidation watermark recorded for `user_id` on this
/// replica, in epoch **milliseconds**, or `None` when no
/// [`invalidate_user_tokens`] has been seen (or the entry has aged out).
///
/// Read-only companion to [`is_token_invalidated`] over the same map: the
/// minter needs the raw watermark rather than a yes/no verdict so a token
/// issued in the very millisecond of an invalidation can be nudged past it
/// (see [`AuthService::generate_token_pair_capped`], #3946). Same
/// best-effort, same-replica caveats apply — the DB watermark
/// ([`fetch_credential_change_watermark`]) remains the source of truth.
pub(crate) fn invalidation_watermark_ms(user_id: Uuid) -> Option<i64> {
    if let Ok(map) = invalidation_map().read() {
        if let Some(&(changed_at_ms, _)) = map.get(&user_id) {
            return Some(changed_at_ms);
        }
    }
    None
}

/// Outcome of the DB-backed credential-change lookup for a user.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CredentialWatermark {
    /// Unix-timestamp (**milliseconds**) of the most recent credential-bearing
    /// change on the user row. Millisecond precision preserves the sub-second
    /// component of `password_changed_at` (microsecond TIMESTAMPTZ) so a token
    /// minted in the same wall-clock second as a credential change is ordered
    /// correctly against the watermark.
    ///
    /// When freshly read from the database, the DB-clock timestamp is
    /// pre-shifted down by [`CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS`] (#2245)
    /// so the strict-`<` comparison against the app-clock `iat_ms` tolerates
    /// cross-host clock skew. A cache-served value may instead be a local
    /// app-clock watermark (same clock domain as `iat_ms`, no shift needed).
    pub(crate) watermark: i64,
    /// `users.is_active`. When `false`, [`is_token_invalidated_replica_safe`]
    /// rejects every token regardless of `iat` so a deactivation processed
    /// on replica A is honoured by every other replica.
    pub(crate) is_active: bool,
}

/// DB-backed credential-change watermark per user, populated lazily on
/// every `validate_access_token_async` / `refresh_tokens` call.
///
/// Returns the highest of `users.password_changed_at` and
/// `users.totp_verified_at` as a Unix timestamp (in **milliseconds**),
/// shifted down by [`CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS`] to absorb
/// app-vs-DB clock skew (#2245), alongside `users.is_active`, or `None` if
/// the user no longer exists.
///
/// Note: `users.updated_at` is deliberately NOT included. Profile edits
/// (display name, email, last_login_at touches) bump `updated_at` without
/// being credential changes; folding it into the watermark would reject
/// tokens minted before benign edits (PR #1190 review regression). The
/// fast-path map in [`invalidate_user_tokens`] (called from password /
/// TOTP / deactivation handlers) covers the same-replica case; this DB
/// watermark covers cross-replica fan-out.
///
/// The value is cached in [`CREDENTIAL_INVALIDATIONS`] for
/// [`CREDENTIAL_DB_CACHE_TTL_SECS`] so bursts don't hammer the DB.
async fn fetch_credential_change_watermark(
    db: &PgPool,
    user_id: Uuid,
) -> Result<Option<CredentialWatermark>> {
    // Fast-path: serve from cache if fresh. The cached value is the watermark
    // only; on cache hit we still must consult the DB if a strict is_active
    // check is needed. To keep the cache lean (and unchanged in structure),
    // a cache hit implies `is_active = true` at the time of caching — fresh
    // deactivations are reflected through the in-memory invalidation map
    // (which `invalidate_user_tokens` writes synchronously), and through the
    // 5s TTL after which the DB is re-consulted.
    if let Ok(map) = invalidation_map().read() {
        if let Some(&(changed_at, recorded)) = map.get(&user_id) {
            if recorded.elapsed().as_secs() < CREDENTIAL_DB_CACHE_TTL_SECS {
                return Ok(Some(CredentialWatermark {
                    watermark: changed_at,
                    is_active: true,
                }));
            }
        }
    }

    // `privileges_changed_at` (#1821) is folded into the GREATEST so an admin
    // demotion (or SSO role-set re-sync) invalidates pre-change JWTs whose
    // `is_admin` claim is now stale. `updated_at` stays excluded (#1190) so
    // benign profile edits remain non-invalidating. Uses the runtime query
    // form (tuple-typed `query_as`) instead of the `query!` macro so the
    // added column does not require regenerating the offline `.sqlx` cache.
    let row = sqlx::query_as::<_, (DateTime<Utc>, bool)>(
        r#"
        SELECT
            GREATEST(
                password_changed_at,
                COALESCE(totp_verified_at, password_changed_at),
                privileges_changed_at
            ) AS watermark,
            is_active
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let Some((watermark_ts, is_active)) = row else {
        return Ok(None);
    };
    // Full-millisecond DB-derived watermark. With millisecond `iat_ms` in the
    // token, a brand-new user's first login ALWAYS happens in wall-clock time
    // strictly after user creation, so its `iat_ms` exceeds the creation
    // watermark (`users.password_changed_at DEFAULT NOW()`, migration 076, e.g.
    // ...787141) even at full precision — the floor-to-second workaround the
    // #1173/rbac/mesh fresh-user "401" regression once required is no longer
    // needed. Full precision is also strictly more correct cross-replica: a
    // password change observed via the DB on a peer replica now rejects
    // same-second pre-change tokens there too, which the floored value weakened.
    //
    // The DB timestamp is then shifted down by
    // `CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS` (#2245): the watermark is
    // Postgres-clock while the token's `iat_ms` is app-host-clock, and when
    // the app host lags the database a token minted strictly AFTER the change
    // would otherwise carry `iat_ms < watermark` and be spuriously 401'd.
    // Local `invalidate_user_tokens*` watermarks (same clock domain as
    // `iat_ms`) are NOT adjusted, and the monotonic-max cache write below
    // keeps the higher, full-precision local value dominant on the replica
    // that processed the change.
    let watermark = apply_db_clock_skew_tolerance(watermark_ts.timestamp_millis());

    // Only cache when the user is active. Caching `is_active=false` would
    // require expanding the cache value to a tuple; instead we skip the
    // write so the next lookup re-reads the DB and gets the authoritative
    // status. Inactive lookups are rare on the hot path (the request will
    // 401 anyway) so the extra DB roundtrip is acceptable.
    if is_active {
        // Reuse the monotonic-max writer so a stale DB fetch on this replica
        // can never lower a higher watermark already recorded by an explicit
        // password-change invalidation (#1173 cross-replica hardening). The
        // watermark is in milliseconds.
        invalidate_user_tokens_at(user_id, watermark);
    }

    Ok(Some(CredentialWatermark {
        watermark,
        is_active,
    }))
}

/// Replica-safe credential-invalidation check.
///
/// Returns `true` when the user's credentials have changed strictly after
/// the token was minted. The token carries a millisecond issued-at
/// (`Claims::effective_iat_ms`: the `iat_ms` claim, or `iat * 1000` floored for
/// legacy tokens); the DB `password_changed_at` is microsecond-precision and
/// [`fetch_credential_change_watermark`] preserves it at **millisecond**
/// precision via `.timestamp_millis()`. We compare `issued_at_ms` against the
/// millisecond watermark with strict `<` (not `<=`).
///
/// Millisecond precision on BOTH sides resolves the same-second conflict that
/// neither floor-second nor full-second token data could:
///   * **mint-then-invalidate** (password change / reset / deactivation,
///     [`invalidate_user_tokens`]): the change happens strictly after the token
///     was minted, so the watermark carries a positive offset and a same-second
///     pre-change token (`iat_ms < watermark_ms`) is **rejected** — the #931
///     invariant.
///   * **invalidate-then-mint** (OIDC login / admin reset): the fresh JWT is
///     minted microseconds AFTER the invalidate, so `iat_ms > watermark_ms` and
///     it survives strict `<`, while any pre-change token is rejected (#1911).
///   * **fresh user** (`POST /users` sets `password_changed_at = NOW()`, first
///     login mints later in real time): `iat_ms > watermark_ms` ⇒ accepted
///     (#1173 follow-up).
///
/// Safety of `<`: the server requires a successful authentication to mint a
/// JWT, so the only token that can have `iat_ms >= watermark` is one minted by
/// a successful auth at or after the credential change. A pre-change token has
/// `iat_ms < watermark` and is rejected to the millisecond. There is no
/// exploitable window. Legacy tokens with no `iat_ms` fall back to the floored
/// `iat * 1000`, the conservative side (rejected against a same-second change).
///
/// Cross-clock skew (#2245): `iat_ms` comes from the API host's clock while
/// the DB watermark comes from Postgres `NOW()`. A watermark freshly read
/// from the database is therefore pre-shifted down by
/// [`CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS`] at ingestion
/// ([`fetch_credential_change_watermark`]) so a token minted after the change
/// on a lagging app clock is not spuriously rejected. Locally-written
/// watermarks (same clock domain) keep exact millisecond ordering.
///
/// Resolution order:
///   1. DB watermark, served from the in-memory cache when fresh
///      (`CREDENTIAL_DB_CACHE_TTL_SECS`) and otherwise via a Postgres
///      lookup. The cache is the SAME `invalidation_map` written by
///      [`invalidate_user_tokens`], so an explicit invalidation on this
///      replica becomes visible on the very next call without a DB
///      round-trip.
///
/// The sync `is_token_invalidated` fast-path is intentionally NOT
/// consulted here. It uses `<=` semantics, which is correct for the
/// `validate_access_token` (sync) entry point but conflicts with the
/// strict `<` used at line `Ok(issued_at < entry.watermark)` below.
/// Calling it first caused a release-gate regression: the first admin
/// request from a fresh non-admin user passed (cache empty → DB → cache
/// populated with the user's `password_changed_at`), and every
/// subsequent request within the 5s TTL hit the sync map and was
/// rejected by `<=` even though the async path would have accepted it
/// (#1248 follow-up; `rbac-tests` saw "first endpoint 403, all
/// subsequent endpoints 401" against `v1.2.0-rc.1`).
pub(crate) async fn is_token_invalidated_replica_safe(
    db: &PgPool,
    user_id: Uuid,
    issued_at_ms: i64,
) -> Result<bool> {
    match fetch_credential_change_watermark(db, user_id).await? {
        Some(entry) => {
            // Reject every token (regardless of iat) when the user has been
            // deactivated. This is the cross-replica fan-out: replica A flips
            // is_active=false; replica B observes it here on next DB lookup
            // (within `CREDENTIAL_DB_CACHE_TTL_SECS` of the change).
            if !entry.is_active {
                return Ok(true);
            }
            // `issued_at_ms` is the token's millisecond issued-at (resolved by
            // the caller via `Claims::effective_iat_ms`); `entry.watermark` is
            // in milliseconds. Strict `<` (#1248 async-plane comparator): a
            // pre-change token minted strictly before the credential change has
            // `iat_ms < watermark` and is rejected, while a token minted (even
            // microseconds) after — including an invalidate-then-mint fresh
            // token in the same request — has `iat_ms > watermark` and survives.
            Ok(issued_at_ms < entry.watermark)
        }
        None => Ok(false),
    }
}

/// Live authorization flags read from the DB for an active user.
///
/// `is_admin` is re-derived so a forged/stale JWT claim cannot grant admin.
/// `is_service_account` is carried so registry rate limiting can honor the
/// service-account exemption without a second users lookup (#6401 review).
/// `must_change_password` is carried so the forced-rotation checks on the
/// format and optional-auth routes read it from this same row, live, instead
/// of a second read per request (GHSA-fgc8-hm6g-q68p review).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiveUserAuthz {
    pub is_admin: bool,
    pub is_service_account: bool,
    pub must_change_password: bool,
}

/// Read live server-side authorization flags for a user from the DB.
///
/// Returns `Ok(None)` when no active user row exists (deleted/deactivated).
/// Callers MUST treat `None` as failed authentication.
pub(crate) async fn fetch_live_user_authz(
    db: &PgPool,
    user_id: Uuid,
) -> Result<Option<LiveUserAuthz>> {
    let row = sqlx::query_as::<_, (bool, bool, bool)>(
        r#"
        SELECT is_admin, is_service_account, must_change_password
        FROM users
        WHERE id = $1 AND is_active = true
        "#,
    )
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.map(
        |(is_admin, is_service_account, must_change_password)| LiveUserAuthz {
            is_admin,
            is_service_account,
            must_change_password,
        },
    ))
}

/// Global record of users whose API-token cache entries have been forcibly
/// invalidated (an admin sets `is_active=false`, or `is_admin` changes). The
/// value is the moment of the invalidation: a cache entry whose validation
/// began at or before it is not answered from, and the request is validated
/// against the database instead, without waiting for the
/// `API_TOKEN_CACHE_TTL_SECS` window to elapse. Entries are pruned after
/// twice the cache TTL since beyond that any stale cache entry has expired
/// on its own.
///
/// **Replica scope:** this map is per-process. Other replicas learn of a
/// deactivation, a delete or a change of `is_admin` from the
/// `user_api_tokens_invalidated` notification the database sends for them
/// (migrations 142 and 472) and mark the user in their own map. A replica
/// whose listener is disconnected at that moment is covered only by the cache
/// TTL (5 min) for an entry it inserts after its reconnect flush.
static API_TOKEN_USER_INVALIDATIONS: OnceLock<RwLock<HashMap<Uuid, Instant>>> = OnceLock::new();

fn api_token_user_invalidation_map() -> &'static RwLock<HashMap<Uuid, Instant>> {
    API_TOKEN_USER_INVALIDATIONS.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Type alias for an entry in the per-instance API-token cache map.
type TokenCacheMap = RwLock<HashMap<String, (CachedApiTokenEntry, Instant)>>;

/// A validated API token and the id of its row: what one validation yields.
type ApiTokenOutcome = Result<(ApiTokenValidation, Uuid)>;

/// How a finished in-flight validation left its slot for the requests that
/// waited on it (#6215). An empty slot (`None`) means the leader was cancelled
/// before finishing; the next waiter then runs the validation in its place.
#[derive(Clone)]
enum TokenFlightState {
    /// The token validated. `started` is when the leader began, before its
    /// DB read: a waiter re-validates if the token was revoked, its user
    /// invalidated after `started`, or it expired since.
    Valid {
        validation: Box<ApiTokenValidation>,
        token_id: Uuid,
        started: Instant,
    },
    /// The token was refused. Shared, never cached.
    Refused(String),
    /// The leader hit an error that is not a verdict on the token (a database
    /// error, an internal error or a `503` from the auth cap). Waiters
    /// validate on their own, in parallel, as they would without the flight,
    /// rather than inheriting a transient failure or queueing one by one.
    Bypass,
}

impl TokenFlightState {
    fn from_outcome(outcome: &ApiTokenOutcome, started: Instant) -> Self {
        match outcome {
            Ok((validation, token_id)) => Self::Valid {
                validation: Box::new(validation.clone()),
                token_id: *token_id,
                started,
            },
            Err(AppError::Authentication(msg)) => Self::Refused(msg.clone()),
            Err(_) => Self::Bypass,
        }
    }
}

/// Whether a `Valid` verdict a leader reached, starting at `started`, may no
/// longer be handed to a waiter as is (#6215). The same checks the cache path
/// applies, so a revocation, deactivation or expiry that landed while the
/// leader was still validating is not missed by requests that joined it.
fn shared_validation_is_stale(
    validation: &ApiTokenValidation,
    token_id: Uuid,
    started: Instant,
) -> bool {
    is_api_token_revoked_in_cache(token_id)
        || is_user_api_tokens_invalidated_after(validation.user.id, started)
        || validation.expires_at.is_some_and(|exp| exp < Utc::now())
}

/// One in-flight API-token validation (#6215). The first request to lock it
/// runs the validation while holding the lock and leaves a
/// [`TokenFlightState`] in the slot; requests for the same token that arrived
/// meanwhile queue on the lock and act on it instead of running their own
/// bcrypt. If the leader is cancelled the slot stays empty and the next
/// waiter runs the validation in its place.
type TokenFlight = tokio::sync::Mutex<Option<TokenFlightState>>;

/// Per-instance map of in-flight API-token validations, keyed like the cache.
type TokenFlightMap = std::sync::Mutex<HashMap<String, Arc<TokenFlight>>>;

/// Registry of long-lived `AuthService` token caches that should be flushed
/// when a user is invalidated. Each entry is a `Weak` reference so dropped
/// services don't pin memory; dead weaks are pruned during invalidation.
///
/// Ad-hoc per-request `AuthService` instances do NOT register here: their
/// cache is empty, dropped at the end of the request, and thus has nothing
/// to flush.
static AUTH_TOKEN_CACHE_REGISTRY: OnceLock<RwLock<Vec<Weak<TokenCacheMap>>>> = OnceLock::new();

fn auth_token_cache_registry() -> &'static RwLock<Vec<Weak<TokenCacheMap>>> {
    AUTH_TOKEN_CACHE_REGISTRY.get_or_init(|| RwLock::new(Vec::new()))
}

// ---------------------------------------------------------------------------
// Process-wide bcrypt-bound auth concurrency cap (#991, #1088)
// ---------------------------------------------------------------------------
//
// `verify_password` / `hash_password` are called from many entry points:
// - `auth.rs::login` (username + password local login)
// - `validate_api_token` (every authenticated request that uses an API token
//   on cache miss — cargo, npm, pip, gha-runners hit this path the most)
// - `require_auth_with_bearer_fallback` (Bearer basic-auth fallback path)
// - `AuthService::authenticate` invoked from middleware basic-auth fallback
// - signup, password change, API-token issuance (hash_password)
//
// Wiring the permit in `auth.rs::login` alone (the original PR shape) misses
// the API-token verify path that *dominates* sustained-load traffic, so the
// permit must sit at the chokepoint that every bcrypt-bound call traverses:
// `verify_password` / `hash_password`. The global cell is set once by
// `AppState::new` from `Config::auth_max_concurrency`; tests that exercise
// the static methods directly leave it unset and get the legacy uncapped
// behaviour, which preserves their semantics.
static GLOBAL_AUTH_SEMAPHORE: OnceLock<Option<Arc<Semaphore>>> = OnceLock::new();

/// The bcrypt work factor used for every hash this crate produces.
///
/// Production is [`bcrypt::DEFAULT_COST`] (12), ~100-300 ms per operation.
///
/// #3407: the lib unit-test binary uses cost 4 instead. This is a *test-harness
/// throughput* fix, not a security relaxation — `cfg(test)` is never set for
/// the shipped binary, and integration tests under `backend/tests/` link the
/// library without it and so still get cost 12.
///
/// Why it was needed: `hash_password` and `verify_password` hold a permit from
/// the process-wide auth-concurrency semaphore for the whole bcrypt
/// computation. The `--lib` binary runs ~15k tests concurrently, and the
/// DB-backed ones drive the real router through `tdh::Fixture::router_with_auth`,
/// so each one authenticates for real. At cost 12 a permit is held for
/// ~300 ms, the cap saturates, `acquire_auth_permit_for_bcrypt` exhausts its
/// 3 s queue tolerance, and requests shed to 503 — surfacing as the NuGet
/// `push_db_tests`/`read_db_tests` flakes, which failed on transport rather
/// than on any assertion.
///
/// Cost 4 is ~256x less work than cost 12, which collapses the permit hold
/// time to ~1 ms and takes the semaphore out of the critical path entirely.
/// It is the root-cost fix rather than a workaround: nothing about these tests
/// needs a production work factor, the hand-rolled fixtures throughout this
/// crate already hash at cost 4, and it speeds up every authenticating test
/// rather than just the NuGet cluster.
///
/// Deliberately *not* a serial lock around the affected tests. That is the fix
/// for #3402 (genuinely shared DB state) and would make this failure worse, by
/// holding auth permits for longer while serialised tests queue behind them.
#[cfg(not(test))]
pub(crate) fn bcrypt_cost() -> u32 {
    bcrypt::DEFAULT_COST
}

/// See [`bcrypt_cost`] — test-binary work factor (#3407).
#[cfg(test)]
pub(crate) fn bcrypt_cost() -> u32 {
    4
}

/// Counts every [`AuthService::verify_password`] call in a test binary, so a
/// test can assert *whether* bcrypt ran rather than timing it (#3504).
///
/// The bcrypt timing pad is otherwise invisible to a deterministic assertion:
/// it produces the same status and body as the arm it pads, which is the whole
/// point. Timing it instead would be flaky. `cargo nextest` — the runner this
/// repo mandates — gives each test its own process, so the count is private to
/// the test that reads it.
#[cfg(test)]
pub(crate) fn bcrypt_verify_counter() -> &'static std::sync::atomic::AtomicU64 {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    &COUNT
}

/// Auth-concurrency cap for in-crate test fixtures (#3407).
///
/// The fixtures previously each hardcoded `auth_max_concurrency: 8`, a value
/// borrowed from production tuning for a 1-2 core box. It is the wrong shape
/// for a test binary that deliberately runs everything at once, and because
/// [`install_global_auth_semaphore`] is a `OnceLock` the cap is whatever the
/// first `AppState` built in the process asked for — so the effective limit
/// depended on test ordering.
///
/// Sharing one constant makes the installed cap deterministic regardless of
/// which fixture wins the race, and sizes it for the harness. This is defence
/// in depth: with [`bcrypt_cost`] at 4 the semaphore is no longer the binding
/// constraint, but a fixture that hashes at a high cost on purpose should
/// still not be able to starve the rest of the binary.
#[cfg(test)]
pub(crate) const TEST_AUTH_MAX_CONCURRENCY: usize = 512;

/// The installed cap must be sized for the harness, not for a two-core
/// production box (#3407). Checked at compile time so a well-meaning "align
/// this with production" edit fails the build rather than reintroducing the
/// flake intermittently and at a distance.
#[cfg(test)]
const _: () = assert!(TEST_AUTH_MAX_CONCURRENCY >= 256);

/// Install the process-wide bcrypt-bound auth concurrency cap. Idempotent —
/// the first call wins, subsequent calls are silently ignored so multiple
/// `AppState` instances (e.g., during integration-test setup) cannot
/// re-configure the cap mid-run.
///
/// Pass `None` to disable the cap (legacy behaviour, `auth_max_concurrency=0`).
pub fn install_global_auth_semaphore(sem: Option<Arc<Semaphore>>) {
    let _ = GLOBAL_AUTH_SEMAPHORE.set(sem);
}

/// The installed process-wide auth cap, so a test can tell whether the cap it
/// asked [`install_global_auth_semaphore`] for is the one in force (#5633).
#[cfg(test)]
pub(crate) fn installed_global_auth_semaphore() -> Option<Arc<Semaphore>> {
    GLOBAL_AUTH_SEMAPHORE.get().and_then(|cell| cell.clone())
}

/// How long to wait for a bcrypt-permit before giving up and shedding to
/// 503. A short queue tolerance turns "burst of 50 concurrent basic-auth
/// requests" (every CI package-manager invocation) into a survivable
/// workload at small caps, instead of failing 42/50 outright (#1437,
/// #1442). bcrypt-cost-12 is ~100-300 ms per verify so 3 s lets ~10-30
/// queued requests drain at cap=8 before the next one sheds.
const AUTH_PERMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Try to claim a permit from the process-wide bcrypt-bound auth cap. Returns:
/// - `Ok(None)` when no cap is installed (tests, or operator opt-out)
/// - `Ok(Some(permit))` when a slot was acquired (must be held until the
///   bcrypt work completes; release is automatic on drop, including on panic)
/// - `Err(ServiceUnavailable)` when the cap is saturated for longer than
///   [`AUTH_PERMIT_WAIT`]
///
/// Async because we briefly wait for a free slot before shedding. The fast
/// path (slot immediately available) does not yield. See #1437 / #1442 for
/// the regression this fixes: an immediate `try_acquire_owned` shed 42/50
/// concurrent basic-auth requests rather than letting them queue for the
/// ~1-2 s drain time at cap=8.
pub(crate) async fn acquire_auth_permit_for_bcrypt(
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
    let sem_arc = GLOBAL_AUTH_SEMAPHORE.get().and_then(|cell| cell.clone());
    acquire_permit_from(sem_arc.as_ref(), AUTH_PERMIT_WAIT).await
}

/// Pure helper that the public function delegates to. Extracted so that unit
/// tests can exercise the shed logic on a fresh semaphore without contending
/// with the process-wide `OnceLock` (which may have been set by an earlier
/// test in the same binary).
///
/// Behaviour:
/// - `None` cap -> `Ok(None)` (legacy uncapped mode).
/// - Slot free -> immediate `Ok(Some(permit))` (fast path, no yield).
/// - Slot saturated -> wait up to `wait` for a slot, then shed if it
///   never frees. The shed is mapped to `ServiceUnavailable` which the
///   `IntoResponse` impl turns into 503 + `Retry-After: 1`.
async fn acquire_permit_from(
    sem: Option<&Arc<Semaphore>>,
    wait: std::time::Duration,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
    let Some(sem) = sem else {
        return Ok(None);
    };

    // Fast path: a slot is immediately available, so we never yield.
    if let Ok(permit) = sem.clone().try_acquire_owned() {
        return Ok(Some(permit));
    }

    // Saturated: queue for `wait`, then shed.
    match tokio::time::timeout(wait, sem.clone().acquire_owned()).await {
        Ok(Ok(permit)) => Ok(Some(permit)),
        // Either the semaphore was closed (shouldn't happen — it lives for
        // process lifetime) or the wait elapsed. Both surface as 503 with a
        // Retry-After hint so well-behaved clients back off.
        _ => Err(AppError::ServiceUnavailable(
            "Authentication service is at capacity, retry shortly".to_string(),
        )),
    }
}

/// Run one bcrypt operation on the blocking pool while holding a permit from
/// the process-wide auth-concurrency cap for exactly as long as it runs.
///
/// The permit is moved INTO the blocking closure (#5485). Held in the async
/// frame instead, it was released as soon as the request future was dropped
/// (client disconnect, HTTP/2 `RST_STREAM`, a request timeout), while the
/// detached blocking task kept computing bcrypt. A client that sent a request
/// and cancelled it straight away could then keep any number of bcrypt jobs in
/// flight, and `AUTH_MAX_CONCURRENCY` no longer bounded the CPU work it exists
/// to bound. The permit now drops when the closure returns or unwinds.
async fn run_bcrypt_under_permit<T, F>(work: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    let permit = acquire_auth_permit_for_bcrypt().await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| AppError::Internal(format!("Blocking task failed: {e}")))?
}

/// Legacy non-blocking variant retained for tests and callers that need a
/// synchronous shed boundary (no queue wait). New call sites should prefer
/// [`acquire_auth_permit_for_bcrypt`] which queues briefly before shedding.
#[cfg(test)]
fn try_acquire_permit_from(
    sem: Option<&Arc<Semaphore>>,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
    match sem {
        None => Ok(None),
        Some(sem) => match sem.clone().try_acquire_owned() {
            Ok(permit) => Ok(Some(permit)),
            Err(_) => Err(AppError::ServiceUnavailable(
                "Authentication service is at capacity, retry shortly".to_string(),
            )),
        },
    }
}

/// Mark every cached API-token validation belonging to `user_id` as stale and
/// also flush matching entries from every registered long-lived cache.
///
/// Called when the user is deactivated (`is_active=false`), hard-deleted,
/// loses or gains `is_admin`, or otherwise changes what their tokens may do.
/// Subsequent cache hits for any of that user's API tokens are not answered
/// from the cache: they fall through to database validation, which refuses an
/// inactive user and reads the current `is_admin`. That closes the up-to
/// `API_TOKEN_CACHE_TTL_SECS` window during which the cache would otherwise
/// keep answering. Old entries beyond `2 * API_TOKEN_CACHE_TTL_SECS` are
/// pruned on each call to keep memory bounded.
///
/// **Call ordering:** call this AFTER the write has committed. A cache entry
/// is dated from before its validation read the user row, so any validation
/// that saw the old row is older than a mark made after the commit. Calling
/// it BEFORE the write as well (LOW-5) is harmless and narrows the window in
/// which other entries are served; on its own it is not enough, because a
/// validation that starts between the mark and the commit reads the old row
/// and is dated after the mark.
///
/// **Replica scope:** this function is per-process. See the docstring on
/// [`API_TOKEN_USER_INVALIDATIONS`] for how other replicas are told.
pub fn invalidate_user_token_cache_entries(user_id: Uuid) {
    // 0) Drop LDAP Basic-auth passthrough cache entries for this user. Both
    //    the positive bind cache and the negative/per-username failure cache
    //    must stop answering, because a positive entry otherwise carries the
    //    directory password past a deactivation (#3830).
    crate::services::ldap_basic_auth::invalidate_user(user_id);

    // 1) Record the moment of the invalidation: entries whose validation
    //    began at or before it are not answered from.
    if let Ok(mut map) = api_token_user_invalidation_map().write() {
        map.insert(user_id, Instant::now());
        // Note: the heavy retain-prune still runs here on insert as a safety
        // net, but the periodic scheduler task in scheduler_service.rs is
        // the primary pruner and runs even when deactivations are infrequent.
        let cutoff_secs = API_TOKEN_CACHE_TTL_SECS * 2;
        map.retain(|_, recorded_at| recorded_at.elapsed().as_secs() < cutoff_secs);
    }

    // 2) Walk the registry of long-lived AuthService caches and drop matching
    // entries from each. We also prune dead Weaks while we're here.
    if let Ok(mut registry) = auth_token_cache_registry().write() {
        registry.retain(|weak| {
            if let Some(cache_arc) = weak.upgrade() {
                if let Ok(mut cache) = cache_arc.write() {
                    cache.retain(|_, (entry, _)| entry.validation.user.id != user_id);
                }
                true
            } else {
                false
            }
        });
    }
}

/// Periodic prune of `API_TOKEN_USER_INVALIDATIONS` entries older than
/// `2 * API_TOKEN_CACHE_TTL_SECS`. Called by the background scheduler so
/// memory stays bounded even when deactivations are infrequent (the
/// retain-on-insert path inside `invalidate_user_token_cache_entries` only
/// fires on writes).
pub fn prune_stale_user_token_invalidations() -> usize {
    if let Ok(mut map) = api_token_user_invalidation_map().write() {
        let before = map.len();
        let cutoff_secs = API_TOKEN_CACHE_TTL_SECS * 2;
        map.retain(|_, recorded_at| recorded_at.elapsed().as_secs() < cutoff_secs);
        before - map.len()
    } else {
        0
    }
}

/// Counts [`flush_all_api_token_cache_entries`] calls. A flush stands for
/// changes whose notifications were missed, so there is no revocation or
/// user mark to check a cached validation against.
static API_TOKEN_CACHE_FLUSHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn api_token_cache_flushes() -> u64 {
    API_TOKEN_CACHE_FLUSHES.load(std::sync::atomic::Ordering::SeqCst)
}

/// Drop every entry from every registered long-lived API-token cache,
/// returning how many entries were flushed. Dead `Weak`s are pruned on the
/// way through, mirroring [`invalidate_user_token_cache_entries`].
///
/// Called by the cache-invalidation listener on startup and after every
/// reconnect: notifications may have been missed while this process was not
/// listening, so every cached validation is suspect and the next request per
/// token re-verifies against the database (one extra bcrypt per token, a
/// bounded and acceptable cost for a rare event).
pub fn flush_all_api_token_cache_entries() -> usize {
    // Before the clears, so a validation in flight does not store its result
    // after them (see `store_api_token`).
    API_TOKEN_CACHE_FLUSHES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut flushed = 0;
    if let Ok(mut registry) = auth_token_cache_registry().write() {
        registry.retain(|weak| {
            if let Some(cache_arc) = weak.upgrade() {
                if let Ok(mut cache) = cache_arc.write() {
                    flushed += cache.len();
                    cache.clear();
                }
                true
            } else {
                false
            }
        });
    }
    flushed
}

/// Whether a federated sign-in changed an existing user's `is_admin`: `was`
/// is the value before the sign-in's write (`None` for a user it created).
pub(crate) fn federated_sign_in_changed_admin(was: Option<bool>, now: bool) -> bool {
    was.is_some_and(|was| was != now)
}

/// Returns true if a cache entry dated `cached_at` (the moment its validation
/// began) must not be answered from because the user's API tokens have been
/// invalidated at or after that moment. The caller then validates against the
/// database.
pub(crate) fn is_user_api_tokens_invalidated_after(user_id: Uuid, cached_at: Instant) -> bool {
    if let Ok(map) = api_token_user_invalidation_map().read() {
        if let Some(&invalidated_at) = map.get(&user_id) {
            return cached_at <= invalidated_at;
        }
    }
    false
}

/// The single client-facing message for every credential-level failure on the
/// local login path (issue #3504).
///
/// `POST /api/v1/auth/login` is unauthenticated and `AppError::Authentication`
/// passes its message through to the response body verbatim (see
/// `crate::error::AppError::user_message`). Any wording that varies with
/// whether the submitted username exists turns that endpoint into a
/// user-enumeration oracle: an attacker walks a username list, keeps the ones
/// that answer differently, and sprays passwords at a confirmed account list
/// instead of a guessed one. So every credential-level arm — unknown or
/// inactive username, federated account, missing password hash, wrong
/// password, locked account — returns this exact string, and the distinguishing
/// detail stays in the server log at WARN under the `security` target. Same
/// shape as the LDAP fix in #3371 (see `ldap_service::LDAP_AUTH_FAILURE_MESSAGE`).
pub(crate) const LOCAL_AUTH_FAILURE_MESSAGE: &str = "Invalid username or password";

/// Whether a credential-level rejection should pay the same bcrypt cost as a
/// wrong password (#3504).
///
/// The pad closes the timing half of the enumeration oracle, but it costs a
/// full bcrypt per rejected request, so it is applied only where the oracle
/// exists and only while the source IP still has failed-login budget — see
/// [`AuthEntry`] and `rate_limit::LoginPadBudget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingPad {
    /// Pad: run one bcrypt verify against `dummy_bcrypt_hash()` on the arms
    /// that never reach a stored hash.
    On,
    /// Do not pad: return as soon as the arm is known, the way `origin/main`
    /// always did. Arms that *do* have a stored hash still verify it normally.
    Off,
}

/// Which entry point is running an authentication, and how it should behave
/// (#3504).
///
/// Two properties travel together and must not be conflated:
///
/// * **the pad** — whether a hashless rejection arm still runs a bcrypt; and
/// * **the log** — whether a rejection is announced at WARN under the
///   `security` target.
///
/// They are separate because the pad is budgeted per source IP while the log
/// is not: an attacker who has burned an IP's pad budget must still be logged,
/// or the sweep would silence exactly the signal that was added to replace the
/// lockout message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthEntry {
    /// The shared credential primitive, [`AuthService::authenticate`].
    ///
    /// Some handlers still try it *before* their API-token path
    /// (`oci_v2.rs`, `conda.rs`). A user who authenticates as
    /// `username:<api-token>` there takes a rejection arm on **every**
    /// request, and an SSO-only deployment takes the federated arm on every
    /// request. So this entry point neither pads (a cost-12 bcrypt in front of
    /// traffic that never reaches the login form, halving the auth-permit
    /// headroom #1437/#1442 exist to protect) nor logs (a WARN per package
    /// request would bury the login signal in routine traffic, at the same
    /// target and level, and would let any anonymous caller write
    /// attacker-chosen text to the log). `origin/main` did neither here.
    Shared,
    /// HTTP Basic `username:password` in the auth middleware,
    /// [`AuthService::authenticate_basic_with_reason`] (#5640).
    ///
    /// The middleware resolves an issued-token-shaped password (API token,
    /// JWT) as a token and never sends it here, so with LDAP Basic-auth
    /// passthrough off only something meant to be a local password reaches
    /// this entry, and a wrong one is the only way it fails. That makes the
    /// pad cheap enough to run: an unknown username, a federated account and
    /// a hashless account each pay the same single bcrypt as a wrong password
    /// against a real account, so the package-manager Basic surface no longer
    /// answers an unknown username measurably faster than a known one. It is
    /// not budgeted per IP like [`Self::Login`]: an anonymous caller can
    /// already buy one bcrypt per request by sending any wrong password for
    /// any real account, so the pad adds no amplification.
    ///
    /// The caller passes [`TimingPad::Off`] while the passthrough is enabled.
    /// Then a directory user's correct password takes the federated (or
    /// no-local-row) arm on **every** request on its way to the passthrough,
    /// and padding it would put a cost-12 bcrypt and an auth permit in front
    /// of each one, cache hits included; the directory round-trip dominates
    /// that surface's timing anyway. Does not log, for the same reason as
    /// [`Self::Shared`].
    Basic {
        /// Whether the hashless arms run the dummy-hash verify.
        pad: TimingPad,
    },
    /// The unauthenticated `POST /api/v1/auth/login` endpoint — the one
    /// surface where the enumeration oracle is reachable.
    ///
    /// Always logs rejections at WARN under the `security` target. Pads
    /// according to `pad`, which the login rate-limit middleware sets from the
    /// source IP's remaining failed-login budget.
    Login {
        /// Whether this request still has pad budget.
        pad: TimingPad,
    },
}

impl AuthEntry {
    /// The pad this entry point runs. The shared primitive never pads.
    fn pad(self) -> TimingPad {
        match self {
            Self::Shared => TimingPad::Off,
            Self::Basic { pad } => pad,
            Self::Login { pad } => pad,
        }
    }

    /// Whether a rejection is announced at WARN under the `security` target.
    ///
    /// True for the login endpoint regardless of its pad budget: suppressing
    /// the log once an attacker exhausts the budget would hide the sweep.
    fn logs_rejections(self) -> bool {
        matches!(self, Self::Login { .. })
    }

    /// Whether a wrong password for `password` counts against the account's
    /// lockout (`failed_login_attempts` / `locked_until` /
    /// `last_failed_login_at`).
    ///
    /// A secret shaped like a credential Artifact Keeper issues (an API token
    /// or a JWT) is a token that failed, not a password guess: a Maven
    /// `settings.xml` or `.npmrc` carrying `user:<api_token>` used to bump the
    /// counter on every request (1793 writes in 30 min, #5640) and keep the
    /// account flagged as locked while the token went on working. So on the
    /// machine-to-machine entries such a secret is never recorded. The login
    /// endpoint is unchanged: a human typing at the form keeps the policy
    /// exactly as it was.
    fn records_failure_for(self, password: &str) -> bool {
        matches!(self, Self::Login { .. }) || !looks_like_issued_token(password)
    }
}

/// Which credential-level arm rejected a login (#3504).
///
/// The caller never sees this: every arm answers with
/// [`LOCAL_AUTH_FAILURE_MESSAGE`]. It selects the server-side security log
/// line and the `reason` recorded on the persisted audit event, so a SIEM can
/// still tell a username sweep from a locked-out user even though the response
/// no longer can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginRejection {
    /// No row matched: unknown username, or `is_active = false`.
    UnknownOrInactive,
    /// The account authenticates through an external identity provider.
    Federated(AuthProvider),
    /// A local account with no stored password hash.
    NoPasswordHash,
    /// The stored hash did not match the submitted password.
    InvalidPassword,
    /// A wrong password against an account whose lockout is in force.
    Locked,
}

impl LoginRejection {
    /// Stable identifier persisted in the audit event's `reason` field.
    fn audit_reason(self) -> &'static str {
        match self {
            Self::UnknownOrInactive => "unknown_or_inactive_user",
            Self::Federated(_) => "federated_account",
            Self::NoPasswordHash => "no_password_hash",
            Self::InvalidPassword => "invalid_password",
            Self::Locked => "account_locked",
        }
    }
}

/// A failed [`AuthService::authenticate_for_login`]: the error the client gets
/// — uniform across every credential-level arm (#3504) — plus the reason the
/// server keeps for the audit trail.
pub struct LoginFailure {
    /// The error to return to the caller.
    pub error: AppError,
    /// Audit `reason`, or `None` when the failure was not credential-level (a
    /// database error, shed load, token minting) and so already carries its
    /// own distinguishable response.
    pub reason: Option<&'static str>,
}

impl LoginFailure {
    /// The `ak_auth_failures_total` reason for this failure (#4676), or
    /// `None` when it was not a credential rejection (an outage, shed load).
    pub fn metric_reason(&self) -> Option<crate::services::metrics_service::AuthFailureReason> {
        self.reason
            .map(crate::services::metrics_service::AuthFailureReason::for_login_audit_reason)
    }
}

impl From<AppError> for LoginFailure {
    fn from(error: AppError) -> Self {
        Self {
            error,
            reason: None,
        }
    }
}

/// Outcome of the local-login policy decision in [`local_login_gate`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LocalLoginGate {
    /// Local login may proceed.
    Allow,
    /// Local login is rejected because SSO is enforced for this user.
    RejectSso,
}

/// Decide whether a *verified* local credential may complete login.
///
/// Evaluated AFTER `AuthService::authenticate` succeeds, so `user_is_admin`
/// is a proven property of the caller, not a claim from the request. When any
/// SSO provider is enabled (issue #213) non-admin local login stays disabled,
/// but a verified admin retains a break-glass recovery path by default so a
/// misconfigured SSO provider can be repaired in-band (issue #443). The
/// legacy `ALLOW_LOCAL_ADMIN_LOGIN` flag (`allow_local_admin_login`) is kept
/// as a back-compat input; it only ever applied to the admin account and must
/// never broaden access for non-admin users.
///
/// A deployment that wants strict "SSO-only, no exceptions" enforcement can
/// opt in via `SSO_DISABLE_ADMIN_BREAK_GLASS` (`disable_admin_break_glass`,
/// #2018): when set, even the verified-admin break-glass is rejected while SSO
/// is enabled. The flag defaults to `false`, so the historical break-glass
/// behaviour is unchanged for existing deployments.
pub(crate) fn local_login_gate(
    sso_enabled: bool,
    user_is_admin: bool,
    allow_local_admin_login: bool,
    disable_admin_break_glass: bool,
) -> LocalLoginGate {
    match (
        sso_enabled,
        user_is_admin,
        allow_local_admin_login,
        disable_admin_break_glass,
    ) {
        // No SSO providers enabled: local login is unchanged for everyone.
        (false, _, _, _) => LocalLoginGate::Allow,
        // Opt-in strict SSO-only (#2018): the admin break-glass is disabled,
        // so even a verified admin must use SSO. This is the stricter posture
        // and takes precedence over the legacy allow-local-admin flag.
        (true, true, _, true) => LocalLoginGate::RejectSso,
        // Verified-admin break-glass (default; supersedes the legacy flag,
        // which only ever allowed the admin account).
        (true, true, _, false) => LocalLoginGate::Allow,
        // Non-admins must use SSO; neither flag ever broadens them.
        (true, false, _, _) => LocalLoginGate::RejectSso,
    }
}

/// Result of [`AuthService::reserve_totp_attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAttempt {
    /// The code may be checked; the attempt is already counted.
    Reserved,
    /// The account's second factor is locked: refuse without checking.
    Locked,
}

/// Gives an account its second-factor attempts back; `$1` is the user id.
/// Run inside the transaction that consumes a backup code, so the code and
/// the reset commit together (a reset that failed after the code was spent
/// would cost the user the code and the sign-in).
pub const CLEAR_TOTP_FAILURES_SQL: &str =
    "UPDATE users SET totp_failed_attempts = 0, totp_locked_until = NULL WHERE id = $1";

/// [`AuthService::totp_failure_threshold`] when the account-lockout
/// threshold is 0 (password lockout turned off).
pub const DEFAULT_TOTP_FAILURE_THRESHOLD: i32 = 5;

/// The most wrong second-factor codes one account may receive per lock
/// window, whatever `ACCOUNT_LOCKOUT_THRESHOLD` says. Operators raise that
/// threshold so strangers cannot lock accounts by password; that attacker
/// cannot reach the second factor, but a higher number would give the
/// password holder more code guesses.
pub const MAX_TOTP_FAILURE_THRESHOLD: i32 = 10;

/// The longest second-factor lock, in minutes (ten years). A larger
/// `ACCOUNT_LOCKOUT_DURATION_MINUTES` would overflow the interval arithmetic
/// and fail every verify with a 500.
pub const MAX_TOTP_LOCK_MINUTES: i64 = 10 * 365 * 24 * 60;

/// See [`AuthService::totp_failure_threshold`].
pub(crate) fn totp_failure_threshold(account_lockout_threshold: u32) -> i32 {
    match account_lockout_threshold {
        0 => DEFAULT_TOTP_FAILURE_THRESHOLD,
        n => i32::try_from(n)
            .unwrap_or(i32::MAX)
            .min(MAX_TOTP_FAILURE_THRESHOLD),
    }
}

/// `ACCOUNT_LOCKOUT_DURATION_MINUTES` for the second-factor lock: at least
/// one minute, at most [`MAX_TOTP_LOCK_MINUTES`].
pub(crate) fn totp_lock_minutes(account_lockout_duration_minutes: i64) -> i64 {
    account_lockout_duration_minutes.clamp(1, MAX_TOTP_LOCK_MINUTES)
}

/// Why a verified password alone may not establish a principal (#5484).
///
/// `POST /api/v1/auth/login` turns either case into the next step of an
/// interactive login (a TOTP challenge or enrolment ticket, or "use SSO").
/// The password-only surfaces that cannot run that step (HTTP Basic on the
/// management API, LDAP login) must refuse instead of skipping it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordOnlyRefusal {
    /// The account has TOTP enrolled, or the TOTP policy requires it to enrol.
    SecondFactorRequired,
    /// Local login is disabled for this account because SSO is configured.
    SsoRequired,
    /// The account must change its password first (expired, or an
    /// administrator forced a change). The management API answers 428 and
    /// offers the change; a package client cannot, so it is refused.
    PasswordChangeRequired,
}

impl PasswordOnlyRefusal {
    /// Stable identifier for logs and audit details.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecondFactorRequired => "second_factor_required",
            Self::SsoRequired => "local_login_disabled_sso",
            Self::PasswordChangeRequired => "password_change_required",
        }
    }
}

/// Authentication service
pub struct AuthService {
    db: PgPool,
    config: Arc<Config>,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    /// In-memory cache of recently validated API tokens.  Avoids repeating the
    /// expensive bcrypt verification on every request (cargo sends credentials
    /// on every index and download request).
    ///
    /// Wrapped in `Arc` so long-lived instances can be registered with the
    /// global cache registry (see [`AuthService::register_for_global_flush`])
    /// and have entries flushed by [`invalidate_user_token_cache_entries`]
    /// without holding a strong reference to the whole `AuthService`.
    token_cache: Arc<TokenCacheMap>,
    /// Validations currently running, so a burst of requests carrying the
    /// same uncached token runs one bcrypt rather than one each (#6215).
    token_flights: Arc<TokenFlightMap>,
}

impl AuthService {
    /// Whether `user`, whose password has just been verified, may be signed
    /// in on a surface that has nothing but that password (#5484).
    ///
    /// Applies the two policies `POST /api/v1/auth/login` enforces after the
    /// password check: the TOTP gate ([`totp_policy::totp_login_requirement`],
    /// which covers an enrolled account and one the enforcement policy
    /// requires to enrol) and, for local accounts, the SSO-only local-login
    /// gate ([`local_login_gate`]). `Ok(None)` means the password suffices.
    ///
    /// The enrolled-TOTP case answers without a query; the policy and the
    /// SSO lookups are one primary-key read and one small table scan.
    ///
    /// [`totp_policy::totp_login_requirement`]: crate::services::totp_policy::totp_login_requirement
    pub async fn password_only_refusal(&self, user: &User) -> Result<Option<PasswordOnlyRefusal>> {
        use crate::services::totp_policy;

        let subject = totp_policy::TotpSubject {
            auth_provider: user.auth_provider,
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            totp_enabled: user.totp_enabled,
        };
        let policy = if user.totp_enabled {
            // An enrolled account is challenged whatever the policy says.
            totp_policy::TotpPolicy::Disabled
        } else {
            totp_policy::effective_policy(&self.db, self.config.totp_policy)
                .await
                .0
        };
        if totp_policy::totp_login_requirement(policy, subject)
            != totp_policy::TotpLoginRequirement::NotRequired
        {
            return Ok(Some(PasswordOnlyRefusal::SecondFactorRequired));
        }

        if user.auth_provider == AuthProvider::Local {
            let sso_enabled =
                !crate::services::auth_config_service::AuthConfigService::list_enabled_providers(
                    &self.db,
                )
                .await?
                .is_empty();
            if local_login_gate(
                sso_enabled,
                user.is_admin,
                self.config.allow_local_admin_login,
                self.config.sso_disable_admin_break_glass,
            ) == LocalLoginGate::RejectSso
            {
                return Ok(Some(PasswordOnlyRefusal::SsoRequired));
            }
        }
        Ok(None)
    }

    /// Create a new authentication service
    pub fn new(db: PgPool, config: Arc<Config>) -> Self {
        let secret = config.jwt_secret.clone();
        Self {
            db,
            config,
            encoding_key: EncodingKey::from_secret(secret.as_bytes()),
            decoding_key: DecodingKey::from_secret(secret.as_bytes()),
            token_cache: Arc::new(RwLock::new(HashMap::new())),
            token_flights: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Register this `AuthService`'s token cache with the global registry so
    /// that [`invalidate_user_token_cache_entries`] can flush matching entries
    /// from it directly. Call this on every long-lived `AuthService` instance
    /// (typically the ones created in `routes.rs` for the auth middleware and
    /// the repo-visibility middleware). Ad-hoc per-request instances should
    /// NOT register: they are dropped at the end of the request, the global
    /// invalidation timestamp is sufficient to reject any cache hit they might
    /// produce, and registering them would only churn the registry's `Weak`
    /// vector.
    pub fn register_for_global_flush(&self) {
        if let Ok(mut registry) = auth_token_cache_registry().write() {
            registry.push(Arc::downgrade(&self.token_cache));
        }
    }

    /// Check whether a user account is currently locked.
    ///
    /// Returns `true` when the account has a `locked_until` timestamp in the
    /// future. This is a pure function so it can be tested without a database.
    pub fn is_account_locked(locked_until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
        locked_until.is_some_and(|t| t > now)
    }

    /// Check whether a user's password has expired.
    ///
    /// Returns `true` when `password_expiry_days` is non-zero and the
    /// password was last changed more than that many days ago. This is a
    /// pure function so it can be tested without a database.
    pub fn is_password_expired(
        password_changed_at: DateTime<Utc>,
        password_expiry_days: u32,
        now: DateTime<Utc>,
    ) -> bool {
        if password_expiry_days == 0 {
            return false;
        }
        let expiry = password_changed_at + Duration::days(password_expiry_days as i64);
        now >= expiry
    }

    /// [`Self::is_password_expired`] for `user` now, under the configured
    /// `password_expiry_days`.
    fn password_expired_for(&self, user: &User) -> bool {
        Self::is_password_expired(
            user.password_changed_at,
            self.config.password_expiry_days,
            Utc::now(),
        )
    }

    /// Refuse to refresh the session of a local account whose password has
    /// expired (GHSA-r535-3x9m-9m46). The session then ends with its access
    /// token, and the next password login asks for a new password. SSO and
    /// LDAP accounts have no password here, and service accounts no login.
    /// Nothing is written, so API tokens of the account are unaffected.
    fn refuse_expired_password_refresh(&self, user: &User) -> Result<()> {
        if user.auth_provider == AuthProvider::Local
            && !user.is_service_account
            && self.password_expired_for(user)
        {
            return Err(AppError::Authentication(
                "Password has expired; sign in again to change it".to_string(),
            ));
        }
        Ok(())
    }

    /// Decide whether a failed attempt should trigger a lockout.
    ///
    /// `attempts_after_failure` is the count *after* incrementing (i.e., the
    /// value that will be written to the database). Returns the `locked_until`
    /// timestamp when the threshold is met, or `None` if the account should
    /// remain unlocked.
    pub fn should_lock(
        attempts_after_failure: i32,
        threshold: u32,
        duration_minutes: i64,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        if threshold == 0 {
            return None; // lockout disabled
        }
        if attempts_after_failure >= threshold as i32 {
            Some(now + Duration::minutes(duration_minutes))
        } else {
            None
        }
    }

    /// Wrong second-factor codes one account may receive before every code
    /// for it is refused for a while (GHSA-xr4h-42j7-f7g9).
    ///
    /// The account-lockout threshold, or [`DEFAULT_TOTP_FAILURE_THRESHOLD`]
    /// when that is 0, and never more than [`MAX_TOTP_FAILURE_THRESHOLD`].
    /// Setting it to 0 turns off the password lockout, which a stranger can
    /// trigger; this budget can only be spent by someone who already has the
    /// password, so it stays on.
    pub fn totp_failure_threshold(&self) -> i32 {
        totp_failure_threshold(self.config.account_lockout_threshold)
    }

    /// Spend one second-factor attempt for `user_id`, BEFORE its code is
    /// checked (GHSA-xr4h-42j7-f7g9).
    ///
    /// One statement, so concurrent verifies serialise on the row and no more
    /// than [`Self::totp_failure_threshold`] codes are checked per lockout
    /// window however many pending tokens are in flight. The attempt that
    /// reaches the threshold sets `totp_locked_until`: it is still checked,
    /// but every later one is refused until the lock runs out, the correct
    /// code included. A lock that has run out starts the count again, so no
    /// state outlives its window. Reserving first also means a crash between
    /// the reservation and the check counts as a failure, never as a free
    /// guess. Only a successful second factor ([`Self::claim_totp_step`], or
    /// a backup code consumed with [`CLEAR_TOTP_FAILURES_SQL`]) gives attempts
    /// back.
    ///
    /// Every expression reads the row being updated, never a subquery or CTE:
    /// under READ COMMITTED a blocked UPDATE re-reads the row its competitor
    /// committed, but a subquery keeps the statement's snapshot, and two
    /// verifies would both count from the same stale value. A NULL count (a
    /// row restored from a backup taken before the column existed) is 0.
    pub async fn reserve_totp_attempt(&self, user_id: Uuid) -> Result<TotpAttempt> {
        let reserved: Option<i32> = sqlx::query_scalar(
            "UPDATE users SET \
               totp_failed_attempts = (CASE WHEN totp_locked_until <= NOW() \
                 THEN 0 ELSE COALESCE(totp_failed_attempts, 0) END) + 1, \
               totp_locked_until = CASE \
                 WHEN (CASE WHEN totp_locked_until <= NOW() \
                         THEN 0 ELSE COALESCE(totp_failed_attempts, 0) END) + 1 >= $2 \
                 THEN NOW() + ($3::bigint * INTERVAL '1 minute') ELSE NULL END \
             WHERE id = $1 \
               AND (totp_locked_until IS NULL OR totp_locked_until <= NOW()) \
             RETURNING totp_failed_attempts",
        )
        .bind(user_id)
        .bind(self.totp_failure_threshold())
        .bind(totp_lock_minutes(
            self.config.account_lockout_duration_minutes,
        ))
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(match reserved {
            Some(_) => TotpAttempt::Reserved,
            None => TotpAttempt::Locked,
        })
    }

    /// Accept a TOTP code that matched at time step `step` (unix seconds /
    /// 30), once (GHSA-xr4h-42j7-f7g9 review, T-151).
    ///
    /// Records the step and, in the same statement, gives the account its
    /// second-factor attempts back. Returns `false`, changing nothing, when
    /// the account already accepted a code at this step or a later one: the
    /// code is being used again inside its window, and is refused like a
    /// wrong code. One statement, so two verifies racing with the same code
    /// cannot both be accepted.
    pub async fn claim_totp_step(&self, user_id: Uuid, step: i64) -> Result<bool> {
        let claimed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE users SET totp_last_step = $2, \
               totp_failed_attempts = 0, totp_locked_until = NULL \
             WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2) \
             RETURNING id",
        )
        .bind(user_id)
        .bind(step)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(claimed.is_some())
    }

    /// A wrong password from a signed-in caller (`/auth/totp/disable`):
    /// counted toward the account lockout exactly as a wrong password at
    /// `/auth/login` is (GHSA-xr4h-42j7-f7g9 review, T-152). One statement,
    /// so parallel guesses all count. A threshold of 0 counts but never
    /// locks, as at login.
    pub async fn record_failed_password(&self, user_id: Uuid) -> Result<()> {
        let threshold = i32::try_from(self.config.account_lockout_threshold).unwrap_or(i32::MAX);
        sqlx::query(
            "UPDATE users SET \
               failed_login_attempts = failed_login_attempts + 1, \
               last_failed_login_at = NOW(), \
               locked_until = CASE \
                 WHEN $2 > 0 AND failed_login_attempts + 1 >= $2 \
                 THEN NOW() + ($3::bigint * INTERVAL '1 minute') ELSE locked_until END \
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(threshold)
        .bind(totp_lock_minutes(
            self.config.account_lockout_duration_minutes,
        ))
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }

    /// Decide whether a *rejected* (wrong-password) login attempt happened
    /// against a locked account.
    ///
    /// `newly_locked` is true when this failed attempt crossed the lockout
    /// threshold (i.e. `should_lock` returned a timestamp); `already_locked`
    /// is true when the account's existing `locked_until` was still in the
    /// future when the attempt arrived. Either condition means the lock is in
    /// force, both at the moment the threshold is crossed and on every
    /// subsequent wrong guess while it holds. Since #3504 this only selects
    /// the server-side security log line — the caller always gets
    /// [`LOCAL_AUTH_FAILURE_MESSAGE`], because an unknown username can never
    /// produce a lockout and a distinct message therefore confirmed the
    /// account exists. Pure function so it can be unit-tested without a
    /// database.
    pub fn failed_attempt_is_locked(newly_locked: bool, already_locked: bool) -> bool {
        newly_locked || already_locked
    }

    /// Log a credential-level rejection under the `security` target and build
    /// the one error every arm returns (#3504).
    ///
    /// The distinguishing detail — which arm, and for the federated arm which
    /// identity provider — stays here, on the server, where operators
    /// debugging a login still have it.
    fn reject_login(username: &str, reason: LoginRejection, entry: AuthEntry) -> LoginFailure {
        // Only the login endpoint logs. `AuthEntry::Shared` runs on every
        // Basic-auth package-manager request, where a WARN per rejection would
        // bury this very signal in routine `cargo`/`pip`/`docker` traffic —
        // see [`AuthEntry`]. `origin/main` logged nothing on any of these arms.
        if entry.logs_rejections() {
            match reason {
                LoginRejection::UnknownOrInactive => tracing::warn!(
                    target: "security",
                    username = %username,
                    "local login for an unknown or inactive username"
                ),
                LoginRejection::Federated(provider) => tracing::warn!(
                    target: "security",
                    username = %username,
                    auth_provider = ?provider,
                    "local login attempted against a federated account"
                ),
                LoginRejection::NoPasswordHash => tracing::warn!(
                    target: "security",
                    username = %username,
                    "local login for an account with no stored password hash"
                ),
                // The wrong-password arms log at their own call site, which
                // has the counters to report.
                LoginRejection::InvalidPassword | LoginRejection::Locked => {}
            }
        }
        LoginFailure {
            error: AppError::Authentication(LOCAL_AUTH_FAILURE_MESSAGE.to_string()),
            reason: Some(reason.audit_reason()),
        }
    }

    /// Authenticate user with username and password.
    ///
    /// This is the shared credential primitive: the API middleware tries it
    /// before the API-token path on every Basic-auth package-manager request,
    /// and the OCI and conda handlers reach it too. It does **not** pay the
    /// bcrypt timing pad — see [`TimingPad`]. Use
    /// [`Self::authenticate_for_login`] for the unauthenticated login
    /// endpoint.
    pub async fn authenticate(&self, username: &str, password: &str) -> Result<(User, TokenPair)> {
        self.authenticate_with_reason(username, password)
            .await
            .map_err(|failure| failure.error)
    }

    /// [`Self::authenticate`], keeping the server-side rejection reason so a
    /// caller can count the failure (#4676). Same entry point: no pad, no log.
    pub async fn authenticate_with_reason(
        &self,
        username: &str,
        password: &str,
    ) -> std::result::Result<(User, TokenPair), LoginFailure> {
        self.authenticate_inner(username, password, AuthEntry::Shared)
            .await
    }

    /// Authenticate for `POST /api/v1/auth/login` (#3504).
    ///
    /// Same credential logic as [`Self::authenticate`], with three additions
    /// the unauthenticated login surface needs and the machine-to-machine
    /// callers must not pay for:
    ///
    /// * the bcrypt timing pad, so an arm that never reaches a stored hash
    ///   costs the same as a wrong password;
    /// * a WARN under the `security` target naming the arm; and
    /// * a [`LoginFailure`] carrying the server-side `reason`, so the handler
    ///   can record on the audit event what the response no longer says.
    ///
    /// `pad` comes from the source IP's remaining failed-login budget, which
    /// the login rate-limit middleware computes. With [`TimingPad::Off`] the
    /// hashless arms return without bcrypt — the timing oracle is back for
    /// that IP — while an account that *has* a stored hash is still verified
    /// normally. That is the deliberate trade: it bounds an attacker's bcrypt
    /// amplification per IP per window without ever refusing a correct login.
    pub async fn authenticate_for_login(
        &self,
        username: &str,
        password: &str,
        pad: TimingPad,
    ) -> std::result::Result<(User, TokenPair), LoginFailure> {
        self.authenticate_inner(username, password, AuthEntry::Login { pad })
            .await
    }

    /// HTTP Basic `username:password` for the auth middleware (#5640).
    ///
    /// [`Self::authenticate_with_reason`] plus, with [`TimingPad::On`], the
    /// bcrypt timing pad on every rejection arm, so an unknown username costs
    /// the same as a wrong password against a real account. See
    /// [`AuthEntry::Basic`] for when the caller turns it off.
    pub async fn authenticate_basic_with_reason(
        &self,
        username: &str,
        password: &str,
        pad: TimingPad,
    ) -> std::result::Result<(User, TokenPair), LoginFailure> {
        self.authenticate_inner(username, password, AuthEntry::Basic { pad })
            .await
    }

    async fn authenticate_inner(
        &self,
        username: &str,
        password: &str,
        entry: AuthEntry,
    ) -> std::result::Result<(User, TokenPair), LoginFailure> {
        // Fetch user from database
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
            WHERE username = $1 AND is_active = true
            "#,
            username
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Resolve which credential-level arm this is before verifying
        // anything. Every one of them answers with the same message; which one
        // it was only ever reaches the security log and the audit reason
        // (#3504). The no-row arm covers an unknown username *and* an inactive
        // account, because the query filters on `is_active`; the federated arm
        // is reachable only for a username that exists and is active, which is
        // why answering "Use SSO provider to authenticate" confirmed both the
        // account and its identity source in a single anonymous request.
        let rejection = match user.as_ref() {
            None => Some(LoginRejection::UnknownOrInactive),
            Some(u) if u.auth_provider != AuthProvider::Local => {
                Some(LoginRejection::Federated(u.auth_provider))
            }
            Some(u) if u.password_hash.is_none() => Some(LoginRejection::NoPasswordHash),
            Some(_) => None,
        };

        // Capture whether the account is currently locked, but do NOT
        // short-circuit on it here. The lockout must not lock out the
        // legitimate owner: a caller presenting the CORRECT password always
        // authenticates and clears the lock (the success branch below resets
        // failed_login_attempts and locked_until). Only a WRONG password is
        // rejected, and the lock is recorded in the security log while it
        // holds (see `failed_attempt_is_locked`). This removes the
        // unauthenticated DoS where 5 wrong guesses for a known username would
        // bar even the owner's correct password.
        let now = Utc::now();
        let already_locked = user
            .as_ref()
            .is_some_and(|u| Self::is_account_locked(u.locked_until, now));

        // Unpadded callers reject here, before any bcrypt work — the fast arm
        // `authenticate` has always had, the one the package-manager paths
        // depend on, and the one the login endpoint falls back to once its
        // source IP has burned its failed-login budget (see [`AuthEntry`]).
        if let Some(reason) = rejection {
            if entry.pad() == TimingPad::Off {
                return Err(Self::reject_login(username, reason, entry));
            }
        }

        // ONE `verify_password` for every arm that reaches here. An arm with
        // no stored hash of its own substitutes `dummy_bcrypt_hash()`, so the
        // code path, the error type and the status are identical by
        // construction rather than by inspection. The shared `?` is the point: `verify_password` yields
        // `ServiceUnavailable` when the auth semaphore is saturated, and
        // swallowing that on the padded arms only would answer 401 for an
        // absent username while a real account answered 503 — a one-request
        // oracle in place of the message one.
        let hash_to_verify = match user.as_ref().and_then(|u| u.password_hash.as_deref()) {
            Some(hash) if rejection.is_none() => hash,
            _ => Self::dummy_bcrypt_hash(),
        };
        let password_matches = Self::verify_password(password, hash_to_verify).await?;

        if let Some(reason) = rejection {
            return Err(Self::reject_login(username, reason, entry));
        }

        // `rejection` is `None`, which the match above produces only for a
        // present, active, local row that has a password hash.
        let user = user.expect("a login with no rejection has a user row");

        if !password_matches && !entry.records_failure_for(password) {
            // An issued-token-shaped secret that is not this account's
            // password: reject without touching the lockout columns (#5640).
            return Err(Self::reject_login(
                username,
                LoginRejection::InvalidPassword,
                entry,
            ));
        }

        if !password_matches {
            // Record failed attempt
            let new_count = user.failed_login_attempts + 1;
            let lock_until = Self::should_lock(
                new_count,
                self.config.account_lockout_threshold,
                self.config.account_lockout_duration_minutes,
                now,
            );

            sqlx::query!(
                r#"
                UPDATE users
                SET failed_login_attempts = $2,
                    locked_until = $3,
                    last_failed_login_at = $4
                WHERE id = $1
                "#,
                user.id,
                new_count,
                lock_until,
                now
            )
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            // The lockout state is recorded and logged, but no longer told to
            // the caller (#3504). An unknown username has no row to lock, so
            // it can never produce a lockout message; surfacing one therefore
            // confirmed the account's existence to anyone willing to send
            // `account_lockout_threshold` requests. Operators keep the signal
            // in the security log and in the audit event's `reason`, where a
            // brute-force sweep is visible across accounts rather than only to
            // the attacker driving it.
            let reason = if Self::failed_attempt_is_locked(lock_until.is_some(), already_locked) {
                LoginRejection::Locked
            } else {
                LoginRejection::InvalidPassword
            };
            // Login endpoint only. `AuthEntry::Shared` reaches this arm on
            // every Basic-auth request that carries an API token in the
            // password field (the middleware tries `authenticate` first), so
            // an unconditional WARN here is one log line per `cargo`/`pip`
            // request — see [`AuthEntry`].
            if entry.logs_rejections() {
                tracing::warn!(
                    target: "security",
                    username = %username,
                    user_id = %user.id,
                    failed_login_attempts = new_count,
                    newly_locked = lock_until.is_some(),
                    already_locked,
                    reason = reason.audit_reason(),
                    "rejected local login with a wrong password"
                );
            }

            return Err(Self::reject_login(username, reason, entry));
        }

        // Successful login: reset lockout counters and record last login.
        // last_login_at is throttled to once per 5 minutes (display-only field,
        // #2107), but the lockout counters MUST always be reset on a valid
        // login, so the row is still written whenever any counter is non-clean.
        sqlx::query!(
            r#"
            UPDATE users
            SET last_login_at = CASE
                    WHEN last_login_at IS NULL
                         OR last_login_at < NOW() - INTERVAL '5 minutes'
                    THEN NOW() ELSE last_login_at
                END,
                failed_login_attempts = 0,
                locked_until = NULL,
                last_failed_login_at = NULL
            WHERE id = $1
              AND (
                last_login_at IS NULL
                OR last_login_at < NOW() - INTERVAL '5 minutes'
                OR failed_login_attempts > 0
                OR locked_until IS NOT NULL
                OR last_failed_login_at IS NOT NULL
              )
            "#,
            user.id
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Check password expiration for local users
        let mut user = user;
        if !user.must_change_password && self.password_expired_for(&user) {
            user.must_change_password = true;

            // Persist the flag so it survives across requests
            sqlx::query!(
                r#"
            UPDATE users
            SET must_change_password = true, setup_pending = false
            WHERE id = $1
            "#,
                user.id
            )
            .execute(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            info!(user_id = %user.id, "password expired, forcing change on next login");
        }

        // Generate tokens and persist the refresh `jti` for replay detection.
        // Only `POST /auth/login` mints an interactive session; the shared
        // and Basic entries serve credential checks on machine paths.
        let tokens = if matches!(entry, AuthEntry::Login { .. }) {
            self.generate_session_tokens(&user)?
        } else {
            self.generate_tokens(&user)?
        };
        self.persist_session_refresh_jti(&tokens, &user).await?;

        Ok((user, tokens))
    }

    /// Generate access and refresh tokens for a user.
    ///
    /// Mints fresh `jti` and `family_id` for the refresh token. The `family_id`
    /// is what links rotated tokens to a single login event; on detected
    /// replay (see [`AuthService::refresh_tokens`]) every row in the family
    /// gets revoked. Callers that perform rotation (rather than a new login)
    /// must use [`AuthService::generate_tokens_with_family`] to preserve the
    /// existing family. The DB row for the refresh token is **not** inserted
    /// here; callers persist it through
    /// [`AuthService::persist_session_refresh_jti`] after generation.
    pub fn generate_tokens(&self, user: &User) -> Result<TokenPair> {
        self.generate_tokens_with_family_and_scope(user, Uuid::new_v4(), None, None, false)
    }

    /// [`Self::generate_tokens`] for an interactive sign-in: the pair carries
    /// the `session` claim (see [`Claims::session`]). Only the login, TOTP
    /// and SSO paths call this; credential exchanges never do.
    pub fn generate_session_tokens(&self, user: &User) -> Result<TokenPair> {
        self.generate_tokens_with_family_and_scope(user, Uuid::new_v4(), None, None, true)
    }

    /// Generate access and refresh tokens for a user, restricting the access
    /// token to a specific repository allow-list when provided.
    pub fn generate_tokens_with_repo_scope(
        &self,
        user: &User,
        allowed_repo_ids: Option<Vec<Uuid>>,
    ) -> Result<TokenPair> {
        self.generate_tokens_with_family_and_scope(
            user,
            Uuid::new_v4(),
            allowed_repo_ids,
            None,
            false,
        )
    }

    /// Generate tokens carrying an action-scope ceiling copied from the
    /// presenting API token (#2430).
    ///
    /// Used by the credential-exchange endpoints (Conan / OCI `/v2/token`) that
    /// mint a JWT in return for an API token: the minted JWT inherits both the
    /// token's repository allow-list AND its action-scope allowlist, so a
    /// read-only token can never be laundered into a write/delete-capable JWT.
    /// Pass `scopes = None` for action-unrestricted (interactive) mints.
    pub fn generate_tokens_with_scope(
        &self,
        user: &User,
        scopes: Option<Vec<String>>,
        allowed_repo_ids: Option<Vec<Uuid>>,
    ) -> Result<TokenPair> {
        self.generate_tokens_with_family_and_scope(
            user,
            Uuid::new_v4(),
            allowed_repo_ids,
            scopes,
            false,
        )
    }

    /// Like [`AuthService::generate_tokens_with_scope`], but caps the minted
    /// ACCESS token's `exp` at `credential_exp` — the expiry of the credential
    /// (API token or presented JWT) this pair is being exchanged from (#3460).
    ///
    /// Without the cap, `/v2/token` lets a holder renew indefinitely: exchange
    /// the credential for a 30-minute bearer, then swap that bearer for a
    /// fresh one before each expiry, never re-presenting the underlying
    /// credential. Capping makes the chain monotonically non-increasing, so
    /// access dies with the credential that anchored it. `None` = the
    /// credential does not expire; the base TTL stands.
    pub fn generate_tokens_with_scope_capped(
        &self,
        user: &User,
        scopes: Option<Vec<String>>,
        allowed_repo_ids: Option<Vec<Uuid>>,
        credential_exp: Option<DateTime<Utc>>,
    ) -> Result<TokenPair> {
        self.generate_exchange_tokens(user, scopes, allowed_repo_ids, credential_exp, None)
    }

    /// [`AuthService::generate_tokens_with_scope_capped`] for a credential
    /// exchange. The pair gets a family of its own, and `root_family_id`
    /// names the credential at the root of the exchange chain: the presented
    /// API token's id, or the presented JWT's [`Claims::exchange_root`]
    /// (`None` for a password).
    ///
    /// The root ties the minted JWT to that credential: logging out that
    /// session, or revoking that API token, refuses the minted JWT and every
    /// JWT exchanged from it (GHSA-r977-7gg9-r3gc), on top of the expiry cap.
    /// A logout presenting the minted JWT revokes only its own family.
    pub fn generate_exchange_tokens(
        &self,
        user: &User,
        scopes: Option<Vec<String>>,
        allowed_repo_ids: Option<Vec<Uuid>>,
        credential_exp: Option<DateTime<Utc>>,
        root_family_id: Option<Uuid>,
    ) -> Result<TokenPair> {
        self.generate_token_pair_capped(
            user,
            Uuid::new_v4(),
            allowed_repo_ids,
            scopes,
            "refresh",
            credential_exp,
            None,
            false,
            root_family_id,
        )
    }

    /// Like [`AuthService::generate_tokens_with_scope`], but the ACCESS token
    /// lives exactly `access_ttl` instead of the configured
    /// `jwt_access_token_expiry_minutes`.
    ///
    /// For a CI OIDC exchange (#5054), whose lifetime is set per provider and
    /// bounded there. The caller owns the bound; this method applies no cap.
    pub fn generate_tokens_with_scope_ttl(
        &self,
        user: &User,
        scopes: Option<Vec<String>>,
        allowed_repo_ids: Option<Vec<Uuid>>,
        access_ttl: Duration,
    ) -> Result<TokenPair> {
        self.generate_token_pair_capped(
            user,
            Uuid::new_v4(),
            allowed_repo_ids,
            scopes,
            "refresh",
            None,
            Some(access_ttl),
            false,
            None,
        )
    }

    /// Generate tokens with a specific `family_id` (refresh rotation path).
    /// See [`AuthService::generate_tokens`] for the new-login case.
    pub fn generate_tokens_with_family(&self, user: &User, family_id: Uuid) -> Result<TokenPair> {
        self.generate_tokens_with_family_and_scope(user, family_id, None, None, false)
    }

    /// Generate tokens with a specific refresh-token family, optional
    /// access-token repository allow-list, and optional action-scope ceiling.
    ///
    /// `scopes = None` mints an action-unrestricted (interactive/CI) token;
    /// `Some(list)` stamps the exact action-scope allowlist onto BOTH the
    /// access and refresh claims so the ceiling survives a refresh (#2430).
    fn generate_tokens_with_family_and_scope(
        &self,
        user: &User,
        family_id: Uuid,
        allowed_repo_ids: Option<Vec<Uuid>>,
        scopes: Option<Vec<String>>,
        session: bool,
    ) -> Result<TokenPair> {
        // Web/interactive refresh tokens carry the bare "refresh" type. The
        // registry offline path uses `generate_registry_offline_token`
        // (REGISTRY_REFRESH_TOKEN_TYPE) instead so the two token classes are
        // never interchangeable across the two refresh endpoints (#2487).
        self.generate_token_pair_typed(
            user,
            family_id,
            allowed_repo_ids,
            scopes,
            "refresh",
            session,
        )
    }

    /// Core token-pair minter. `refresh_token_type` stamps the refresh JWT's
    /// `token_type` claim: `"refresh"` for the interactive web-session path
    /// (single-use rotation via [`refresh_tokens`]) or
    /// [`REGISTRY_REFRESH_TOKEN_TYPE`] for the reusable, non-rotating OCI
    /// registry path (#2487). The access claims are identical either way.
    fn generate_token_pair_typed(
        &self,
        user: &User,
        family_id: Uuid,
        allowed_repo_ids: Option<Vec<Uuid>>,
        scopes: Option<Vec<String>>,
        refresh_token_type: &str,
        session: bool,
    ) -> Result<TokenPair> {
        self.generate_token_pair_capped(
            user,
            family_id,
            allowed_repo_ids,
            scopes,
            refresh_token_type,
            None,
            None,
            session,
            None,
        )
    }

    /// [`AuthService::generate_token_pair_typed`] with an optional exchange
    /// cap on the access token's expiry (see
    /// [`AuthService::generate_tokens_with_scope_capped`]) and an optional
    /// access-token TTL replacing the configured one (see
    /// [`AuthService::generate_tokens_with_scope_ttl`]), and the
    /// `root_family_id` of a credential exchange (see
    /// [`AuthService::generate_exchange_tokens`]).
    #[allow(clippy::too_many_arguments)]
    fn generate_token_pair_capped(
        &self,
        user: &User,
        family_id: Uuid,
        allowed_repo_ids: Option<Vec<Uuid>>,
        scopes: Option<Vec<String>>,
        refresh_token_type: &str,
        credential_exp: Option<DateTime<Utc>>,
        access_ttl: Option<Duration>,
        session: bool,
        root_family_id: Option<Uuid>,
    ) -> Result<TokenPair> {
        // The refresh claims carry the same repository allow-list and
        // action-scope ceiling as the access token: `refresh_tokens` and
        // `mint_access_from_registry_refresh` re-mint from them, so leaving
        // either off would widen the grant on refresh (#4261, #2430).
        // The access token carries the session's `family_id` too, so a
        // logout presenting only the access token can still revoke this
        // session's refresh-token family (#4831).
        let access = self.mint_access_token(
            user,
            allowed_repo_ids.clone(),
            scopes.clone(),
            credential_exp,
            access_ttl,
            Some(family_id),
            session,
            root_family_id,
        )?;
        let refresh_exp = access.now + Duration::days(self.config.jwt_refresh_token_expiry_days);

        let refresh_jti = Uuid::new_v4();
        let refresh_claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            allowed_repo_ids,
            iat: access.iat_secs,
            iat_ms: Some(access.iat_ms),
            exp: refresh_exp.timestamp(),
            token_type: refresh_token_type.to_string(),
            jti: Some(refresh_jti),
            family_id: Some(family_id),
            root_family_id,
            scan_pull_repo: None,
            scopes,
            session,
        };

        let refresh_token = encode(&Header::default(), &refresh_claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("Token encoding failed: {}", e)))?;

        Ok(TokenPair {
            access_token: access.token.access_token,
            refresh_token,
            expires_in: access.token.expires_in,
        })
    }

    /// Mint an ACCESS token only, with the same expiry cap and claims as the
    /// access half of [`AuthService::generate_tokens_with_scope_capped`], and
    /// no refresh token at all.
    ///
    /// For exchanges whose credential must not be renewable, such as a
    /// Kubernetes CI OIDC exchange whose result a kubelet caches on a node:
    /// no refresh JWT is signed, so there is nothing to persist, leak or
    /// replay, rather than one minted and then discarded.
    pub fn generate_access_token_capped(
        &self,
        user: &User,
        scopes: Option<Vec<String>>,
        allowed_repo_ids: Option<Vec<Uuid>>,
        credential_exp: Option<DateTime<Utc>>,
    ) -> Result<AccessToken> {
        Ok(self
            .mint_access_token(
                user,
                allowed_repo_ids,
                scopes,
                credential_exp,
                None,
                None,
                false,
                None,
            )?
            .token)
    }

    /// The access half of every token mint: claims, the exchange cap on
    /// `exp`, and the `iat`/`iat_ms` anchor a paired refresh token shares.
    ///
    /// `family_id` is the paired refresh token's family (`None` for an
    /// access-only mint), so logout can revoke the session from the access
    /// token alone (#4831). `root_family_id` is set by a credential exchange
    /// only (see [`Claims::root_family_id`]).
    #[allow(clippy::too_many_arguments)]
    fn mint_access_token(
        &self,
        user: &User,
        allowed_repo_ids: Option<Vec<Uuid>>,
        scopes: Option<Vec<String>>,
        credential_exp: Option<DateTime<Utc>>,
        access_ttl: Option<Duration>,
        family_id: Option<Uuid>,
        session: bool,
        root_family_id: Option<Uuid>,
    ) -> Result<MintedAccess> {
        let now = Utc::now();
        // Capture the millisecond instant once so access and refresh tokens
        // share the exact same `iat_ms` ordering anchor.
        let mut now_ms = now.timestamp_millis();
        // A token minted after an in-process invalidation must postdate it
        // (#3946). A first federated/CI login stamps the watermark from
        // `apply_role_mapping` and mints a few sub-millisecond statements
        // later, so both can land on the same millisecond and the sync `<=`
        // rule in `is_token_invalidated` would reject the token we just
        // handed out. Nudge past the watermark instead; the `<=` rule for
        // genuinely older same-millisecond tokens is unchanged.
        if let Some(watermark_ms) = invalidation_watermark_ms(user.id) {
            if watermark_ms >= now_ms {
                now_ms = watermark_ms.saturating_add(1);
            }
        }
        // Keep the whole-second `iat` consistent with `iat_ms` so a legacy
        // reader's `effective_iat_ms` fallback (`iat * 1000`) never orders
        // ahead of the real millisecond stamp.
        let iat_secs = now_ms.div_euclid(1000);
        let access_exp = crate::services::token_expiry_policy::cap_access_expiry(
            now + access_ttl
                .unwrap_or_else(|| Duration::minutes(self.config.jwt_access_token_expiry_minutes)),
            credential_exp,
        );

        let access_claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            allowed_repo_ids,
            iat: iat_secs,
            iat_ms: Some(now_ms),
            exp: access_exp.timestamp(),
            token_type: "access".to_string(),
            jti: None,
            family_id,
            root_family_id,
            scan_pull_repo: None,
            scopes,
            session,
        };

        let access_token = encode(&Header::default(), &access_claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("Token encoding failed: {}", e)))?;

        Ok(MintedAccess {
            token: AccessToken {
                access_token,
                // Reflect the (possibly capped) real expiry so exchange
                // clients schedule renewal correctly.
                expires_in: (access_exp - now).num_seconds().max(0) as u64,
            },
            now,
            iat_secs,
            iat_ms: now_ms,
        })
    }

    /// Mint a short-lived, single-repository *pull* token for the scanner
    /// service account (#2093).
    ///
    /// Unlike [`generate_tokens`], this returns a bare access-token string
    /// carrying a `scan_pull_repo` claim that pins the token to exactly one
    /// repository routing key. `oci_v2::enforce_scan_pull_scope` rejects any
    /// blob/manifest read whose repository key does not match, so a leaked
    /// scan token cannot be used to pull *other* private repositories — it is
    /// narrower than a normal JWT, never wider.
    ///
    /// * `ttl_seconds` is a hard, short expiry (config `scan_token_ttl_seconds`,
    ///   default 300s) — far below the 30-minute interactive access-token TTL.
    /// * `is_admin` mirrors the passed identity (the scanner account is a
    ///   non-admin service account) — an admin claim would bypass the per-repo
    ///   gate, so this MUST never be forced to `true`.
    /// * No refresh token is issued and the result is NEVER logged.
    /// * Only the OCI Bearer paths accept it
    ///   (`validate_registry_access_token_live`);
    ///   every other validator refuses it (GHSA-6cjp-mm5w-47wx).
    pub fn generate_scan_token(
        &self,
        user: &User,
        repo_key: &str,
        ttl_seconds: i64,
    ) -> Result<String> {
        self.generate_scan_token_capped(user, repo_key, ttl_seconds, None)
            .map(|(token, _)| token)
    }

    /// [`generate_scan_token`](Self::generate_scan_token) whose expiry is
    /// also capped at `not_after`, returning the token and its real lifetime
    /// in seconds. The `/v2/token` swap of a scan token passes the presented
    /// token's own `exp`, so a swap never extends a scan token's lifetime
    /// (#3460, GHSA-6cjp-mm5w-47wx).
    pub fn generate_scan_token_capped(
        &self,
        user: &User,
        repo_key: &str,
        ttl_seconds: i64,
        not_after: Option<DateTime<Utc>>,
    ) -> Result<(String, u64)> {
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let full = now + Duration::seconds(ttl_seconds);
        let exp = not_after.map_or(full, |cap| cap.min(full));

        let claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: Some(now_ms),
            exp: exp.timestamp(),
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: Some(repo_key.to_string()),
            scopes: None,
            session: false,
        };

        let token = encode(&Header::default(), &claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("Token encoding failed: {}", e)))?;
        Ok((token, (exp - now).num_seconds().max(0) as u64))
    }

    /// Persist a refresh-token `jti` so future presentations can detect
    /// replay (`consumed_at IS NOT NULL`) and admin-revocations can sweep
    /// the whole family. Idempotent: a duplicate `jti` is a no-op because
    /// of the primary-key conflict.
    ///
    /// The exact `jti` / `family_id` / `iat` / `exp` values come from the
    /// claims encoded into the refresh JWT itself, so callers should decode
    /// the JWT they just generated and pass the embedded values in.
    ///
    /// For seeding rows in tests, see [`Self::persist_refresh_jti_from_pair`].
    #[cfg(test)]
    pub(crate) async fn record_refresh_token_jti(
        &self,
        jti: Uuid,
        user_id: Uuid,
        family_id: Uuid,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut conn = self
            .db
            .acquire()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Self::insert_refresh_token_jti(&mut conn, jti, user_id, family_id, issued_at, expires_at)
            .await
    }

    async fn insert_refresh_token_jti(
        conn: &mut sqlx::PgConnection,
        jti: Uuid,
        user_id: Uuid,
        family_id: Uuid,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query!(
            r#"
            INSERT INTO refresh_token_jti (jti, user_id, family_id, issued_at, expires_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (jti) DO NOTHING
            "#,
            jti,
            user_id,
            family_id,
            issued_at,
            expires_at,
        )
        .execute(conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }

    /// Decode the refresh JWT we just generated and persist its `jti` row.
    /// Convenience wrapper around [`AuthService::record_refresh_token_jti`]
    /// for the common case where the caller has a `TokenPair` in hand.
    ///
    /// Tests only. It checks nothing about the account, so a sign-in or refresh
    /// that used it would drop the check of
    /// [`AuthService::persist_session_refresh_jti`]; this way it does not build.
    #[cfg(test)]
    pub(crate) async fn persist_refresh_jti_from_pair(
        &self,
        tokens: &TokenPair,
        user_id: Uuid,
    ) -> Result<()> {
        let Some((jti, family_id, issued_at, expires_at)) = self.refresh_jti_row(tokens)? else {
            return Ok(());
        };
        self.record_refresh_token_jti(jti, user_id, family_id, issued_at, expires_at)
            .await
    }

    /// Persist the refresh `jti` in `tokens` for a session that rests on
    /// `user` as the caller read it, before it checked a credential. Refused
    /// when the account was deactivated or its password or second factor
    /// changed since: the sweep of that change
    /// ([`Self::revoke_all_refresh_token_families`]) may already have run, and
    /// the session would outlive it.
    ///
    /// The insert shares the user's lock. A sweep that takes it later sees the
    /// new row; for one that took it earlier, its change is committed and seen
    /// here. That needs each caller of the sweep to commit its change first.
    pub async fn persist_session_refresh_jti(&self, tokens: &TokenPair, user: &User) -> Result<()> {
        let Some((jti, family_id, issued_at, expires_at)) = self.refresh_jti_row(tokens)? else {
            return Ok(());
        };
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        share_refresh_lock(&mut tx, &refresh_user_lock(user.id)).await?;
        let unchanged: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND is_active \
             AND password_changed_at = $2 \
             AND totp_verified_at IS NOT DISTINCT FROM $3 \
             AND (NOT must_change_password OR $4))",
        )
        .bind(user.id)
        .bind(user.password_changed_at)
        .bind(user.totp_verified_at)
        .bind(user.must_change_password)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        if !unchanged {
            // Answered like a wrong password: naming the change would confirm
            // that the replaced password was right.
            return Err(AppError::Authentication(
                LOCAL_AUTH_FAILURE_MESSAGE.to_string(),
            ));
        }
        Self::insert_refresh_token_jti(&mut tx, jti, user.id, family_id, issued_at, expires_at)
            .await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Refuse to continue from `claims` when the password of `user` changed
    /// after they were issued: a sign-in step or a refresh that started before
    /// a reset must not end in a session dated after it.
    pub(crate) fn reject_if_password_changed_since(user: &User, claims: &Claims) -> Result<()> {
        let changed = apply_db_clock_skew_tolerance(user.password_changed_at.timestamp_millis());
        if claims.effective_iat_ms() < changed {
            return Err(AppError::Authentication(
                "Token invalidated by credential change".to_string(),
            ));
        }
        Ok(())
    }

    /// The `refresh_token_jti` row (`jti`, family, issue and expiry time) of
    /// the refresh JWT in `tokens`. `None` when it carries no `jti`.
    #[allow(clippy::type_complexity)]
    fn refresh_jti_row(
        &self,
        tokens: &TokenPair,
    ) -> Result<Option<(Uuid, Uuid, DateTime<Utc>, DateTime<Utc>)>> {
        let token_data = self.decode_token(&tokens.refresh_token)?;
        let claims = &token_data.claims;
        let (Some(jti), Some(family_id)) = (claims.jti, claims.family_id) else {
            return Ok(None);
        };
        let issued_at = DateTime::<Utc>::from_timestamp(claims.iat, 0)
            .ok_or_else(|| AppError::Internal("Invalid iat in minted refresh token".to_string()))?;
        let expires_at = DateTime::<Utc>::from_timestamp(claims.exp, 0)
            .ok_or_else(|| AppError::Internal("Invalid exp in minted refresh token".to_string()))?;
        Ok(Some((jti, family_id, issued_at, expires_at)))
    }

    /// Borrow the underlying database pool. Used by middleware that needs
    /// to issue queries through the same connection pool the auth service uses
    /// (e.g. download-ticket fallback in the auth middleware chain).
    pub fn db(&self) -> &PgPool {
        &self.db
    }

    /// Validate an access JWT.
    ///
    /// Synchronous fast-path: only consults the in-memory invalidation map.
    /// For replica-safe credential-change rejection (across multiple pods),
    /// use [`AuthService::validate_access_token_async`].
    pub fn validate_access_token(&self, token: &str) -> Result<Claims> {
        let token_data = self.decode_token(token)?;

        if token_data.claims.token_type != "access" {
            return Err(AppError::Authentication("Invalid token type".to_string()));
        }
        refuse_scan_token(&token_data.claims)?;

        if is_token_invalidated(token_data.claims.sub, token_data.claims.effective_iat_ms()) {
            return Err(AppError::Authentication(
                "Token invalidated by credential change".to_string(),
            ));
        }

        // Sessions signed out on this replica (#4883). The DB-backed half of
        // the check lives in `validate_access_token_async`.
        if token_data
            .claims
            .session_families()
            .any(is_session_family_revoked_in_cache)
        {
            return Err(AppError::Authentication(
                SESSION_SIGNED_OUT_MESSAGE.to_string(),
            ));
        }

        Ok(token_data.claims)
    }

    /// Refuse a token whose refresh-token family was revoked by a sign-out or
    /// by refresh-token replay detection (#4883), or, on an exchanged JWT,
    /// whose root family was signed out or is a revoked or expired API token
    /// (GHSA-r977-7gg9-r3gc). Tokens without either family (access-only
    /// mints, scanner tokens, tokens minted before #4831) are not
    /// session-bound and pass.
    ///
    /// Composes with [`reject_if_invalidated_replica_safe`](Self::reject_if_invalidated_replica_safe):
    /// that one covers user-wide events (password change or reset, TOTP
    /// toggle, privilege change, deactivation), this one covers a single
    /// session. Costs at most one primary-key lookup per family per cache
    /// miss ([`is_session_family_revoked`]).
    async fn reject_if_session_family_revoked(&self, claims: &Claims) -> Result<()> {
        for family_id in claims.session_families() {
            if is_session_family_revoked(&self.db, family_id).await? {
                return Err(AppError::Authentication(
                    SESSION_SIGNED_OUT_MESSAGE.to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Record that the session `family_id` is revoked so its access tokens
    /// are refused on every replica (#4883). Marks this replica's cache
    /// first (fail-secure: if the insert fails, this replica still refuses),
    /// then upserts the `session_family_revocations` row. The row outlives
    /// the longest token the family can hold (refresh lifetime, which bounds
    /// the access lifetime too, plus a margin) and is then pruned by
    /// [`cleanup_expired_refresh_token_jti`](Self::cleanup_expired_refresh_token_jti).
    async fn record_session_family_revocation(
        &self,
        family_id: Uuid,
        reason: SessionRevocationReason,
    ) -> Result<()> {
        mark_session_family_revoked(family_id);
        const MAX_MINUTES: i64 = 10 * 366 * 24 * 60;
        let token_minutes = self
            .config
            .jwt_access_token_expiry_minutes
            .max(
                self.config
                    .jwt_refresh_token_expiry_days
                    .saturating_mul(24 * 60),
            )
            .clamp(0, MAX_MINUTES);
        let expires_at = Utc::now()
            + Duration::minutes(token_minutes + SESSION_FAMILY_REVOCATION_MARGIN_MINUTES);
        sqlx::query(
            r#"
            INSERT INTO session_family_revocations (family_id, reason, expires_at)
            VALUES ($1, $2, $3)
            ON CONFLICT (family_id) DO UPDATE
                SET expires_at = GREATEST(session_family_revocations.expires_at, EXCLUDED.expires_at)
            "#,
        )
        .bind(family_id)
        .bind(reason.as_str())
        .bind(expires_at)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }

    /// Shared replica-safe credential-change gate for the three DB-backed
    /// token validators ([`validate_access_token_async`](Self::validate_access_token_async),
    /// [`refresh_tokens`](Self::refresh_tokens) and
    /// [`mint_access_from_registry_refresh`](Self::mint_access_from_registry_refresh)),
    /// which carried three byte-identical copies of it.
    ///
    /// Consults [`is_token_invalidated_replica_safe`] with the token's
    /// millisecond issued-at ([`Claims::effective_iat_ms`]) and returns the
    /// same `Token invalidated by credential change` 401 those copies did.
    /// The sync [`validate_access_token`](Self::validate_access_token) keeps
    /// its own in-memory [`is_token_invalidated`] check and does NOT route
    /// through here — the `<=` vs strict-`<` distinction between the two
    /// planes is load-bearing (#1248).
    async fn reject_if_invalidated_replica_safe(&self, claims: &Claims) -> Result<()> {
        if is_token_invalidated_replica_safe(&self.db, claims.sub, claims.effective_iat_ms())
            .await?
        {
            return Err(AppError::Authentication(
                "Token invalidated by credential change".to_string(),
            ));
        }
        Ok(())
    }

    /// Replica-safe variant of [`AuthService::validate_access_token`].
    ///
    /// Consults the DB-backed credential-change watermark
    /// (`password_changed_at` / `totp_verified_at` / `updated_at`) as the
    /// source of truth, with a short in-memory cache to absorb bursts.
    /// Required for paths that issue or rotate tokens (refresh, OCI
    /// token-exchange) so a credential change on replica A is honored on
    /// replica B (#1173).
    ///
    /// Refuses a per-scan token (GHSA-6cjp-mm5w-47wx): see
    /// `validate_registry_access_token_live`.
    pub async fn validate_access_token_async(&self, token: &str) -> Result<Claims> {
        Ok(self.validate_access_token_live(token).await?.0)
    }

    /// [`Self::validate_access_token_async`], also returning the live
    /// [`LiveUserAuthz`] row it read, so a caller that needs the account's
    /// `must_change_password` does not read the row again.
    pub(crate) async fn validate_access_token_live(
        &self,
        token: &str,
    ) -> Result<(Claims, LiveUserAuthz)> {
        self.validate_access_claims(token, false).await
    }

    /// [`Self::validate_access_token_live`] that also accepts a per-scan
    /// token ([`generate_scan_token`](Self::generate_scan_token)).
    ///
    /// Only for the OCI Bearer paths (`oci_v2`, and the guest-access guard in
    /// front of them), whose read gates enforce the scan token's
    /// `scan_pull_repo` pin. Anywhere else a scan token would be an unpinned
    /// session for the scanner account (GHSA-6cjp-mm5w-47wx).
    pub(crate) async fn validate_registry_access_token_live(
        &self,
        token: &str,
    ) -> Result<(Claims, LiveUserAuthz)> {
        self.validate_access_claims(token, true).await
    }

    async fn validate_access_claims(
        &self,
        token: &str,
        accept_scan_token: bool,
    ) -> Result<(Claims, LiveUserAuthz)> {
        let mut token_data = self.decode_token(token)?;

        if token_data.claims.token_type != "access" {
            return Err(AppError::Authentication("Invalid token type".to_string()));
        }
        if !accept_scan_token {
            refuse_scan_token(&token_data.claims)?;
        }

        self.reject_if_invalidated_replica_safe(&token_data.claims)
            .await?;

        // A signed-out session's access token is refused even though its
        // signature and expiry are still good (#4883).
        self.reject_if_session_family_revoked(&token_data.claims)
            .await?;

        // Re-derive live authorization flags from the DB. JWT claims are
        // client-supplied and must not be the authorization source of truth; a
        // forged/stale `is_admin:true` must not grant admin. Carrying
        // `is_service_account` here lets registry rate limiting honor the
        // service-account exemption without an extra users lookup per OCI
        // request (#6401 review). A missing active row means the subject is
        // gone/deactivated — fail authentication rather than trust the claim.
        match fetch_live_user_authz(&self.db, token_data.claims.sub).await? {
            Some(authz) => {
                token_data.claims.is_admin = authz.is_admin;
                token_data.claims.is_service_account = authz.is_service_account;
                Ok((token_data.claims, authz))
            }
            None => Err(AppError::Authentication(
                "Token subject is no longer an active user".to_string(),
            )),
        }
    }

    /// Refresh-token rotation per RFC 6819 §5.2.2.3 / RFC 9700 §2.2.2.
    ///
    /// Validates the presented refresh JWT, then consults `refresh_token_jti`
    /// keyed by the embedded `jti`:
    ///
    ///   * No row exists  -> token never recorded (issued before #1174 landed
    ///     or against a different family) -> accept but record a row so
    ///     subsequent replays of the same JWT are caught.
    ///   * Row already consumed (`consumed_at IS NOT NULL`) -> reuse detected.
    ///     Revoke every other token in the same `family_id`, emit a
    ///     structured security event, and return 401 to the caller. This
    ///     matches the OAuth 2.0 Security BCP guidance.
    ///   * Row revoked  -> reject.
    ///   * Otherwise    -> mark consumed, mint a new pair with the same
    ///     `family_id`, persist the new `jti`.
    ///
    /// Also enforces the replica-safe credential-change check (#1173).
    pub async fn refresh_tokens(&self, refresh_token: &str) -> Result<(User, TokenPair)> {
        let token_data = self.decode_token(refresh_token)?;

        if token_data.claims.token_type != "refresh" {
            return Err(AppError::Authentication("Invalid token type".to_string()));
        }

        self.reject_if_invalidated_replica_safe(&token_data.claims)
            .await?;

        // Reuse/replay detection per RFC 6819. Only enforced when the
        // refresh JWT carries a `jti` (every token minted after #1174
        // landed does; older tokens predating the migration skip this
        // path and continue to rotate normally).
        if let (Some(jti), Some(family_id)) = (token_data.claims.jti, token_data.claims.family_id) {
            // Consume-and-rotate is a single READ COMMITTED transaction so two
            // concurrent refreshes of the SAME jti can no longer both read
            // `consumed_at IS NULL`, both mark it consumed, and both mint a
            // successor family (the lost-update race, GHSA-qxxr). The atomic
            // conditional `UPDATE ... RETURNING` is the gate: exactly one
            // caller flips the row from unconsumed to consumed and receives a
            // row back; every other concurrent caller receives zero rows and is
            // classified out of band below.
            let mut tx = self
                .db
                .begin()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            // A revocation running at the same time then waits for the
            // successor row below and revokes it too, or runs first and
            // leaves nothing to consume.
            share_refresh_lock(&mut tx, &refresh_user_lock(token_data.claims.sub)).await?;
            share_refresh_lock(&mut tx, &refresh_family_lock(family_id)).await?;

            let consumed = sqlx::query!(
                r#"
                UPDATE refresh_token_jti
                SET consumed_at = NOW()
                WHERE jti = $1 AND consumed_at IS NULL AND revoked_at IS NULL
                RETURNING family_id
                "#,
                jti,
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            if consumed.is_some() {
                // WINNER: this call atomically consumed the presented jti.
                // Mint the successor in the SAME family, preserving the
                // presenting token's action-scope ceiling and repo allow-list
                // so a refresh can never widen the grant of a token minted from
                // a scoped API token (#2430, defense-in-depth). The successor
                // row insert and the parent's `superseded_by` link both run on
                // the transaction, so the consume and the mint commit as one
                // unit — a crash mid-rotation leaves the parent unconsumed.
                // Read on the transaction: a second connection would be waited
                // for while the locks above are held.
                let user = Self::load_refreshable_user_on(&mut tx, token_data.claims.sub).await?;
                // The check at the start may have used a cached value, and a
                // sweep that failed is only logged. The successor would be
                // dated after the change, so nothing later would refuse it.
                Self::reject_if_password_changed_since(&user, &token_data.claims)?;
                self.refuse_expired_password_refresh(&user)?;
                let tokens = self.generate_tokens_with_family_and_scope(
                    &user,
                    family_id,
                    token_data.claims.allowed_repo_ids.clone(),
                    token_data.claims.scopes.clone(),
                    token_data.claims.session,
                )?;

                // Decode the successor jti from the freshly-minted refresh JWT
                // (same source of truth as persist_session_refresh_jti) and
                // record its row on the tx, then link the parent to it.
                let succ = self.decode_token(&tokens.refresh_token)?;
                if let (Some(succ_jti), Some(succ_family)) =
                    (succ.claims.jti, succ.claims.family_id)
                {
                    let issued_at = DateTime::<Utc>::from_timestamp(succ.claims.iat, 0)
                        .ok_or_else(|| {
                            AppError::Internal("Invalid iat in minted refresh token".to_string())
                        })?;
                    let expires_at = DateTime::<Utc>::from_timestamp(succ.claims.exp, 0)
                        .ok_or_else(|| {
                            AppError::Internal("Invalid exp in minted refresh token".to_string())
                        })?;
                    sqlx::query!(
                        r#"
                        INSERT INTO refresh_token_jti
                            (jti, user_id, family_id, issued_at, expires_at)
                        VALUES ($1, $2, $3, $4, $5)
                        ON CONFLICT (jti) DO NOTHING
                        "#,
                        succ_jti,
                        user.id,
                        succ_family,
                        issued_at,
                        expires_at,
                    )
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;

                    sqlx::query!(
                        r#"
                        UPDATE refresh_token_jti
                        SET superseded_by = $2
                        WHERE jti = $1
                        "#,
                        jti,
                        succ_jti,
                    )
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                }

                tx.commit()
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                return Ok((user, tokens));
            }

            // LOSER: the presented jti was NOT flipped by us — it was already
            // consumed or revoked (or no row exists). Write nothing: roll the
            // empty transaction back, then run ONE classifying read of the
            // presented row (joined to its recorded successor) to decide the
            // outcome. All time comparisons happen in the DB (NOW() vs
            // consumed_at) so replica clock skew cannot flip the verdict.
            // Awaited, not dropped: the replay branch takes the family lock
            // exclusively on another connection.
            tx.rollback()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

            let row = sqlx::query!(
                r#"
                SELECT
                    r.consumed_at,
                    r.revoked_at,
                    r.family_id,
                    (r.consumed_at IS NOT NULL
                        AND r.consumed_at < NOW() - ($2::bigint * INTERVAL '1 second'))
                        AS "consumed_past_grace!",
                    (s.jti IS NOT NULL) AS "successor_exists!",
                    s.consumed_at AS successor_consumed_at,
                    s.revoked_at AS successor_revoked_at
                FROM refresh_token_jti r
                LEFT JOIN refresh_token_jti s ON s.jti = r.superseded_by
                WHERE r.jti = $1
                "#,
                jti,
                REFRESH_REPLAY_BENIGN_GRACE_SECS,
            )
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            let Some(row) = row else {
                // (a) Row missing -> token predates the jti table (issued before
                // #1174) or its family row was pruned. Rotate normally in the
                // presented family and record a fresh row so any future replay
                // of the NEW token IS detected. Behaviour unchanged from the
                // pre-fix legacy branch, except that a family signed out
                // without any jti row (#4883) does not rotate.
                self.reject_if_session_family_revoked(&token_data.claims)
                    .await?;
                let user = self.load_refreshable_user(token_data.claims.sub).await?;
                Self::reject_if_password_changed_since(&user, &token_data.claims)?;
                self.refuse_expired_password_refresh(&user)?;
                let tokens = self.generate_tokens_with_family_and_scope(
                    &user,
                    family_id,
                    token_data.claims.allowed_repo_ids.clone(),
                    token_data.claims.scopes.clone(),
                    token_data.claims.session,
                )?;
                self.persist_session_refresh_jti(&tokens, &user).await?;
                return Ok((user, tokens));
            };

            // (b) Explicitly revoked (logout, deactivation sweep, admin family
            // revocation) -> reject, unchanged.
            if row.revoked_at.is_some() {
                tracing::warn!(
                    user_id = %token_data.claims.sub,
                    jti = %jti,
                    family_id = %row.family_id,
                    "Refresh token rejected: family revoked",
                );
                return Err(AppError::Authentication(
                    "Refresh token has been revoked".to_string(),
                ));
            }

            // (c) Already consumed. Distinguish a genuine token-theft replay
            // from a benign in-flight double-submit:
            //
            //   * GENUINE REPLAY (revoke the whole family) iff the recorded
            //     successor is missing or itself already consumed/revoked, OR
            //     the parent was consumed longer than the benign grace ago. In
            //     all these cases a live rotation chain has already moved past
            //     this token, so a fresh presentation is reuse.
            //   * BENIGN RACE (reject with a plain 401, DO NOT revoke) iff the
            //     successor still exists and is live AND the parent was consumed
            //     within the grace — i.e. two requests raced the same rotation
            //     and this one simply lost.
            if row.consumed_at.is_some() {
                let successor_spent =
                    row.successor_consumed_at.is_some() || row.successor_revoked_at.is_some();
                let genuine_replay =
                    row.consumed_past_grace || !row.successor_exists || successor_spent;

                if genuine_replay {
                    // Reuse detected. Revoke the entire family so neither the
                    // attacker nor the legitimate user can refresh again with
                    // any sibling token; both sides are forced back to a full
                    // re-auth.
                    let mut tx = self
                        .begin_refresh_revocation(&refresh_family_lock(row.family_id))
                        .await?;
                    sqlx::query!(
                        r#"
                        UPDATE refresh_token_jti
                        SET revoked_at = NOW()
                        WHERE family_id = $1 AND revoked_at IS NULL
                        "#,
                        row.family_id,
                    )
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                    tx.commit()
                        .await
                        .map_err(|e| AppError::Database(e.to_string()))?;

                    // The family's access tokens go with it (#4883). Best
                    // effort: the caller gets the replay 401 either way, and
                    // this replica's cache is marked before the insert.
                    if let Err(e) = self
                        .record_session_family_revocation(
                            row.family_id,
                            SessionRevocationReason::RefreshReplay,
                        )
                        .await
                    {
                        tracing::warn!(
                            user_id = %token_data.claims.sub,
                            family_id = %row.family_id,
                            error = %e,
                            "Failed to record the replayed session family as revoked",
                        );
                    }

                    tracing::warn!(
                        user_id = %token_data.claims.sub,
                        jti = %jti,
                        family_id = %row.family_id,
                        security_event = "refresh_token_replay",
                        "Refresh-token replay detected; revoking entire token family",
                    );
                    return Err(AppError::Authentication(
                        "Refresh token replay detected".to_string(),
                    ));
                }

                // Benign concurrent double-submit: the winner is still live.
                tracing::debug!(
                    user_id = %token_data.claims.sub,
                    jti = %jti,
                    family_id = %row.family_id,
                    "Refresh token already consumed by an in-flight rotation; rejecting the loser without revoking the family",
                );
                return Err(AppError::Authentication(
                    "Refresh token already used".to_string(),
                ));
            }

            // Neither consumed nor revoked yet a conditional UPDATE matched no
            // row: a concurrent writer touched the row between our UPDATE and
            // this read. Treat as an in-flight race — reject without revoking.
            return Err(AppError::Authentication(
                "Refresh token already used".to_string(),
            ));
        }

        // Legacy path: refresh JWT has no jti (predates #1174). Rotate but
        // open a new family so subsequent rotations get replay detection.
        // Still preserve the action-scope ceiling and repo allow-list (#2430).
        let user = self.load_refreshable_user(token_data.claims.sub).await?;
        Self::reject_if_password_changed_since(&user, &token_data.claims)?;
        self.refuse_expired_password_refresh(&user)?;
        let tokens = self.generate_tokens_with_family_and_scope(
            &user,
            Uuid::new_v4(),
            token_data.claims.allowed_repo_ids.clone(),
            token_data.claims.scopes.clone(),
            token_data.claims.session,
        )?;
        self.persist_session_refresh_jti(&tokens, &user).await?;
        Ok((user, tokens))
    }

    /// Non-rotating refresh for the OCI registry flow (`/v2/token` with
    /// `grant_type=refresh_token`, #2477).
    ///
    /// Per the [Docker Distribution OAuth2 spec](https://distribution.github.io/distribution/spec/auth/oauth/),
    /// the offline token is a long-lived **reusable** credential: the Docker
    /// daemon stores it once and presents the SAME token every time its
    /// short-lived access token expires. Running that flow through
    /// [`AuthService::refresh_tokens`] (single-use rotation +
    /// replay-family-revocation per RFC 9700 §2.2.2) mis-classified the
    /// second presentation as a replay, revoked the whole family, and broke
    /// every subsequent pull with `invalid username or password` (#2477).
    /// Rotation is an interactive web-session semantic
    /// (`POST /api/v1/auth/refresh`); the registry grant uses this dedicated
    /// path instead.
    ///
    /// The reusable token remains fully bounded:
    ///   * signature + expiry via [`decode_token`](Self::decode_token) and
    ///     the [`REGISTRY_REFRESH_TOKEN_TYPE`] discriminator check — a
    ///     web-session refresh token (bare `token_type == "refresh"`, even one
    ///     already consumed/rotated) is rejected here (#2487), so this
    ///     non-consuming path can never be used as a replay oracle for the
    ///     interactive single-use rotation family;
    ///   * the replica-safe credential-change watermark (password change,
    ///     TOTP toggle, privilege change since issuance) via
    ///     [`is_token_invalidated_replica_safe`] → 401;
    ///   * explicit revocation: `refresh_token_jti.revoked_at` on the
    ///     presented `jti` (logout, deactivation sweep, admin family
    ///     revocation) → 401;
    ///   * account state: `users.is_active = true` via
    ///     [`load_active_user`](Self::load_active_user) → 401.
    ///
    /// It does NOT consume the `jti` and does NOT revoke the family on
    /// reuse. The minted access token preserves the presenting token's
    /// `allowed_repo_ids` and action-scope ceiling so a refresh can never
    /// widen the grant (#2430). The returned `TokenPair.refresh_token` is
    /// the presented token, unchanged.
    pub async fn mint_access_from_registry_refresh(
        &self,
        refresh_token: &str,
    ) -> Result<(User, TokenPair)> {
        let token_data = self.decode_token(refresh_token)?;

        // REQUIRE the registry marker. A bare web-session refresh token
        // (`token_type == "refresh"`) must NOT be accepted on this
        // non-consuming path, or it would bypass the single-use rotation +
        // replay-family-revocation that contains web token theft (#2487).
        if token_data.claims.token_type != REGISTRY_REFRESH_TOKEN_TYPE {
            return Err(AppError::Authentication("Invalid token type".to_string()));
        }

        self.reject_if_invalidated_replica_safe(&token_data.claims)
            .await?;

        // Honor explicit revocation WITHOUT consuming the row: reuse is
        // expected on this path, so `consumed_at` is neither set nor checked
        // here. Tokens minted before the jti table existed have no row and
        // fall through to the watermark + is_active bounds above/below.
        if let Some(jti) = token_data.claims.jti {
            let row = sqlx::query!(
                r#"
                SELECT revoked_at
                FROM refresh_token_jti
                WHERE jti = $1
                "#,
                jti
            )
            .fetch_optional(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            if row.is_some_and(|r| r.revoked_at.is_some()) {
                tracing::warn!(
                    user_id = %token_data.claims.sub,
                    jti = %jti,
                    "Registry refresh token rejected: revoked",
                );
                return Err(AppError::Authentication(
                    "Refresh token has been revoked".to_string(),
                ));
            }
        }

        let user = self.load_refreshable_user(token_data.claims.sub).await?;

        // Mint a fresh short-lived access token under the presenting token's
        // repo allow-list, action-scope ceiling (#2430), and expiry ceiling.
        // A refresh grant near its own expiry must not mint an access token
        // that stays valid after the credential that authorized it. The
        // refresh JWT that `generate_token_pair_capped` also mints is
        // discarded here — never returned to any caller and never persisted
        // to `refresh_token_jti` — so this path cannot spawn additional
        // refresh credentials: the client keeps exactly the token it
        // presented.
        let credential_exp = DateTime::<Utc>::from_timestamp(token_data.claims.exp, 0)
            .ok_or_else(|| AppError::Authentication("Invalid token expiry".to_string()))?;
        let minted = self.generate_token_pair_capped(
            &user,
            token_data.claims.family_id.unwrap_or_else(Uuid::new_v4),
            token_data.claims.allowed_repo_ids.clone(),
            token_data.claims.scopes.clone(),
            "refresh",
            Some(credential_exp),
            None,
            false,
            None,
        )?;

        Ok((
            user,
            TokenPair {
                access_token: minted.access_token,
                refresh_token: refresh_token.to_string(),
                expires_in: minted.expires_in,
            },
        ))
    }

    /// Mint a reusable OCI registry offline refresh token (#2477/#2487).
    ///
    /// Stamps the refresh JWT with [`REGISTRY_REFRESH_TOKEN_TYPE`] so it is
    /// accepted ONLY by [`mint_access_from_registry_refresh`] (the
    /// non-rotating `/v2/token` path) and rejected by [`refresh_tokens`] (the
    /// interactive `/api/v1/auth/refresh` path). Persists the `jti` so
    /// logout / deactivation / admin family-revocation still bound it exactly
    /// like a web-session token. `allowed_repo_ids` / `scopes` carry the
    /// presenting credential's ceiling forward (#2430).
    ///
    /// Never pass an API token's scopes (GHSA-756c-4f93-5cmr): the persisted
    /// `jti` registers a refresh family, and `is_refresh_session`
    /// treats a scoped JWT of a registered family as an interactive session
    /// whose mints are unbounded. Production callers pass `None` scopes, and
    /// `every_request_api_token_mint_passes_its_presenter` fails otherwise.
    ///
    /// Returns the bare refresh-token string; the access token minted
    /// alongside it is discarded (the OCI handler returns its own access
    /// token from the password/credential grant), so this never spawns an
    /// extra usable access credential.
    pub async fn generate_registry_offline_token(
        &self,
        user: &User,
        allowed_repo_ids: Option<Vec<Uuid>>,
        scopes: Option<Vec<String>>,
    ) -> Result<String> {
        let pair = self.generate_token_pair_typed(
            user,
            Uuid::new_v4(),
            allowed_repo_ids,
            scopes,
            REGISTRY_REFRESH_TOKEN_TYPE,
            false,
        )?;
        self.persist_session_refresh_jti(&pair, user).await?;
        Ok(pair.refresh_token)
    }

    /// [`AuthService::load_active_user`] for the two refresh paths
    /// ([`AuthService::refresh_tokens`] and
    /// [`AuthService::mint_access_from_registry_refresh`]), refusing a CI OIDC
    /// service account (#5054).
    ///
    /// A CI exchange persists a refresh JTI (so logout and the deactivation
    /// sweep can revoke the session) but never hands the refresh JWT out. Its
    /// session must end when the access token minted by the exchange expires,
    /// within the provider's `token_ttl_secs` (at most one hour); a pipeline
    /// that needs longer exchanges a fresh CI assertion. Refusing here keeps
    /// that true even if a refresh JWT for such an account were ever exposed.
    async fn load_refreshable_user(&self, user_id: Uuid) -> Result<User> {
        let mut conn = self
            .db
            .acquire()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Self::load_refreshable_user_on(&mut conn, user_id).await
    }

    /// [`Self::load_refreshable_user`] on a connection the caller holds.
    async fn load_refreshable_user_on(
        conn: &mut sqlx::PgConnection,
        user_id: Uuid,
    ) -> Result<User> {
        let user = Self::load_active_user_on(conn, user_id).await?;
        refuse_ci_session_refresh(user.auth_provider)?;
        Ok(user)
    }

    /// Fetch a user row by id, rejecting deactivated accounts. Shared by the
    /// refresh flow and any other path that needs the "currently-active"
    /// view of a user.
    pub(crate) async fn load_active_user(&self, user_id: Uuid) -> Result<User> {
        let mut conn = self
            .db
            .acquire()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Self::load_active_user_on(&mut conn, user_id).await
    }

    async fn load_active_user_on(conn: &mut sqlx::PgConnection, user_id: Uuid) -> Result<User> {
        sqlx::query_as!(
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
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::Authentication("User not found".to_string()))
    }

    /// Load the dedicated, non-login scanner service account (`_ak_scanner`,
    /// migration 138) used to mint per-repository scan pull tokens (#2093).
    ///
    /// Returns `Ok(None)` when the account has not been seeded yet (e.g. before
    /// migrations run), in which case image scans fall back to anonymous pulls
    /// (public repositories only) rather than failing. The lookup is pinned to
    /// `is_service_account = true` so it can never resolve a same-named human
    /// account.
    pub async fn load_scanner_identity(&self) -> Result<Option<User>> {
        sqlx::query_as!(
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
            WHERE username = '_ak_scanner'
              AND is_service_account = true
              AND is_active = true
            "#
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Revoke every refresh token in every active family for `user_id`. Called
    /// alongside [`invalidate_user_tokens`] on password reset, deactivation,
    /// or any other "kill all sessions" operation so that even refresh JWTs
    /// already in flight stop working immediately on every replica.
    pub async fn revoke_all_refresh_token_families(&self, user_id: Uuid) -> Result<u64> {
        let mut tx = self
            .begin_refresh_revocation(&refresh_user_lock(user_id))
            .await?;
        let result = sqlx::query!(
            r#"
            UPDATE refresh_token_jti
            SET revoked_at = NOW()
            WHERE user_id = $1 AND revoked_at IS NULL
            "#,
            user_id,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(result.rows_affected())
    }

    /// A transaction that holds `lock`, for revoking refresh tokens. The
    /// `UPDATE` that follows starts after any rotation holding the lock has
    /// committed, so it sees the successor that rotation inserted.
    async fn begin_refresh_revocation(
        &self,
        lock: &str,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(lock)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(tx)
    }

    /// Revoke just the refresh-token family carried by `refresh_token` (the
    /// session being logged out). Unlike [`revoke_all_refresh_token_families`]
    /// this is scoped to a single `family_id`, so logging out one session does
    /// not tear down the user's other concurrent sessions (#1807).
    ///
    /// Returns the number of jti rows revoked (0 if the token carries no
    /// `family_id` -- e.g. tokens predating the replay table -- or is already
    /// revoked). Decode failures bubble up so callers can ignore a malformed
    /// token without revoking anything.
    pub async fn revoke_refresh_token_family_for(&self, refresh_token: &str) -> Result<u64> {
        let token_data = self.decode_token(refresh_token)?;
        if token_data.claims.token_type != "refresh" {
            return Err(AppError::Authentication("Invalid token type".to_string()));
        }
        let Some(family_id) = token_data.claims.family_id else {
            return Ok(0);
        };
        self.revoke_refresh_token_family(family_id).await
    }

    /// Sign out one login session: revoke every unrevoked refresh-token jti
    /// row in `family_id` and record the family in
    /// `session_family_revocations`, so the session's access tokens, which
    /// carry the same `family_id` (#4831), are refused too (#4883). Used by
    /// logout, from the presented refresh token or from the access token
    /// alone. Returns the number of jti rows revoked; the family is recorded
    /// even when that is 0 (no jti row, or rows already revoked by a
    /// user-wide sweep).
    pub async fn revoke_refresh_token_family(&self, family_id: Uuid) -> Result<u64> {
        let recorded = self
            .record_session_family_revocation(family_id, SessionRevocationReason::Logout)
            .await;
        let mut tx = self
            .begin_refresh_revocation(&refresh_family_lock(family_id))
            .await?;
        let result = sqlx::query(
            r#"
            UPDATE refresh_token_jti
            SET revoked_at = NOW()
            WHERE family_id = $1 AND revoked_at IS NULL
            "#,
        )
        .bind(family_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        recorded?;
        Ok(result.rows_affected())
    }

    /// Delete refresh-token jti rows whose underlying JWT expired more than
    /// `grace` ago. Called by the scheduler janitor (#1174 cleanup).
    /// Returns the number of jti rows removed.
    ///
    /// Also prunes `session_family_revocations` rows past their `expires_at`
    /// by the same grace (#4883): no token of those families can still be
    /// valid. That count is logged, not returned.
    pub async fn cleanup_expired_refresh_token_jti(db: &PgPool, grace: Duration) -> Result<u64> {
        let cutoff = Utc::now() - grace;
        let result = sqlx::query!(
            "DELETE FROM refresh_token_jti WHERE expires_at < $1",
            cutoff,
        )
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let families = sqlx::query("DELETE FROM session_family_revocations WHERE expires_at < $1")
            .bind(cutoff)
            .execute(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        if families.rows_affected() > 0 {
            tracing::debug!(
                "Pruned {} expired session_family_revocations rows",
                families.rows_affected()
            );
        }
        Ok(result.rows_affected())
    }

    /// Prune consumed TOTP pending-token `jti` rows whose underlying JWT has
    /// been expired longer than `grace`. Mirrors
    /// [`AuthService::cleanup_expired_refresh_token_jti`] for the single-use
    /// pending-token table (#1820).
    pub async fn cleanup_expired_totp_pending_jti(db: &PgPool, grace: Duration) -> Result<u64> {
        let cutoff = Utc::now() - grace;
        let result = sqlx::query("DELETE FROM totp_pending_jti WHERE expires_at < $1")
            .bind(cutoff)
            .execute(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(result.rows_affected())
    }

    /// Test-only: the claims of a per-scan token, which every access-token
    /// validator but the registry one refuses (GHSA-6cjp-mm5w-47wx).
    #[cfg(test)]
    pub(crate) fn scan_token_claims(&self, token: &str) -> Result<Claims> {
        let claims = self.decode_token(token)?.claims;
        if claims.token_type != "access" || claims.scan_pull_repo.is_none() {
            return Err(AppError::Authentication("not a scan token".to_string()));
        }
        Ok(claims)
    }

    fn decode_token(&self, token: &str) -> Result<TokenData<Claims>> {
        decode::<Claims>(token, &self.decoding_key, &self_minted_validation())
            .map_err(|e| AppError::Authentication(format!("Invalid token: {}", e)))
    }

    /// Hash a password
    pub async fn hash_password(password: &str) -> Result<String> {
        // Hold a process-wide auth-concurrency permit while bcrypt runs so
        // hash() also participates in the load-shed cap (signup, password
        // change, API-token creation all call this).
        let pwd = password.to_string();
        run_bcrypt_under_permit(move || {
            hash(&pwd, bcrypt_cost())
                .map_err(|e| AppError::Internal(format!("Password hashing failed: {}", e)))
        })
        .await
    }

    /// Verify a password against a hash
    ///
    /// Acquires a permit from the process-wide auth-concurrency semaphore
    /// before invoking the (CPU-bound, ~100-300 ms) bcrypt verify. On
    /// saturation this returns `AppError::ServiceUnavailable` immediately,
    /// fast-shedding load so the rest of the API does not starve the
    /// blocking-thread pool (#991, #1088).
    ///
    /// A stored `$pbkdf2-sha256$` / `$pbkdf2-sha512$` hash is verified with
    /// PBKDF2 instead, on the same blocking path under the same permit
    /// (#6730, see [`password_pbkdf2`]). Nothing writes one yet; a later
    /// FIPS build will, and every build must be able to read it back. Every
    /// other hash goes to bcrypt exactly as before.
    pub async fn verify_password(password: &str, hash: &str) -> Result<bool> {
        #[cfg(test)]
        bcrypt_verify_counter().fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pwd = password.to_string();
        let h = hash.to_string();
        run_bcrypt_under_permit(move || {
            if password_pbkdf2::is_pbkdf2(&h) {
                return password_pbkdf2::verify(&pwd, &h);
            }
            verify(&pwd, &h)
                .map_err(|e| AppError::Internal(format!("Password verification failed: {}", e)))
        })
        .await
    }

    /// Returns a dummy bcrypt hash generated once at runtime, at the same cost
    /// factor as real stored hashes ([`bcrypt_cost`]). Running bcrypt verify
    /// against this ensures all rejection paths take the same wall-clock time,
    /// preventing timing side-channel leaks.
    ///
    /// The cost must track [`bcrypt_cost`] rather than being pinned: bcrypt
    /// reads its work factor out of the hash it is verifying, so a dummy at a
    /// *different* cost from real hashes would make the "not found" path take
    /// visibly different time from the "wrong password" path — reintroducing
    /// exactly the oracle the dummy exists to close.
    fn dummy_bcrypt_hash() -> &'static str {
        static DUMMY: OnceLock<String> = OnceLock::new(); //NOSONAR - intentional dummy hash for constant-time rejection
        DUMMY.get_or_init(|| {
            hash("__dummy_timing_pad__", bcrypt_cost())
                .expect("bcrypt hash generation must not fail")
        })
    }

    /// The `token_prefix` lookup key of an API token: its first 8 bytes.
    ///
    /// `None` when the token is shorter than 8 bytes, or when byte 8 falls
    /// inside a multibyte character (#5525). Such a token cannot match any
    /// stored prefix, which is always 8 ASCII hex digits, so callers treat
    /// `None` like any other malformed token. Slicing with `&token[..8]`
    /// instead panicked on a Basic password such as `1234567é`, and that
    /// panic dropped the connection.
    pub fn api_token_prefix(token: &str) -> Option<&str> {
        token.get(..8)
    }

    /// Validate API token and return user with scopes and repository restrictions.
    pub async fn validate_api_token(&self, token: &str) -> Result<ApiTokenValidation> {
        // Accept the separator-less token spelling classic conda's URL regex
        // can carry (#5642). Restoring the canonical form here, before the
        // shape check, the cache key and the bcrypt comparison, means both
        // spellings resolve to the same row and share one cache entry.
        let canonical;
        let token = match canonical_api_token(token) {
            Some(token) => {
                canonical = token;
                canonical.as_str()
            }
            None => token,
        };
        // Hash the raw token before using it as cache key so plaintext tokens
        // are never stored in memory.
        let cache_key = api_token_cache_key(token.as_bytes());

        if let Some(hit) = self.cached_api_token(&cache_key).await {
            return Self::record_validated_api_token(hit);
        }

        // #6215: single-flight the validation per token. Without it, every
        // request that arrives while the first validation is still running
        // misses the cache and runs its own bcrypt under
        // `AUTH_MAX_CONCURRENCY`, so a burst larger than the cap carrying one
        // valid token is partly answered `503 at capacity`. Requests for the
        // same token now queue behind the first one and share its verdict.
        // Each request still returns its own `Result`, so the callers'
        // failure and lockout accounting sees one outcome per request, as
        // before; the cap still bounds every bcrypt that does run.
        //
        // Refuse a malformed credential before joining a flight: it costs no
        // bcrypt, so there is nothing to share.
        if !is_api_token_shape(token) {
            return Err(AppError::Authentication("Invalid API token".to_string()));
        }
        let flight = self.join_token_flight(&cache_key);
        let mut slot = flight.lock().await;
        match slot.clone() {
            Some(TokenFlightState::Valid {
                validation,
                token_id,
                started,
            }) => {
                drop(slot);
                if shared_validation_is_stale(&validation, token_id, started) {
                    // Revoked, deactivated or expired while the leader was
                    // validating: decide from the DB, as without the flight.
                    let outcome = self.validate_api_token_uncached(token, &cache_key).await;
                    return Self::record_validated_api_token(outcome);
                }
                return Self::record_validated_api_token(Ok((*validation, token_id)));
            }
            Some(TokenFlightState::Refused(msg)) => {
                return Err(AppError::Authentication(msg));
            }
            Some(TokenFlightState::Bypass) => {
                drop(slot);
                let outcome = match self.cached_api_token(&cache_key).await {
                    Some(hit) => hit,
                    None => self.validate_api_token_uncached(token, &cache_key).await,
                };
                return Self::record_validated_api_token(outcome);
            }
            None => {}
        }
        // The leader. `started` precedes the DB read, so any revocation or
        // deactivation the read could have missed lands after it.
        let started = Instant::now();
        // Look again: a flight that finished between our cache miss and
        // joining has already cached its success.
        let outcome = match self.cached_api_token(&cache_key).await {
            Some(hit) => hit,
            None => self.validate_api_token_uncached(token, &cache_key).await,
        };
        *slot = Some(TokenFlightState::from_outcome(&outcome, started));
        // Requests arriving from now on start a new flight: a success is in
        // the cache, a refusal is shared only with the requests that were
        // already waiting, and after a bypass they validate on their own.
        self.leave_token_flight(&cache_key, &flight);
        drop(slot);
        Self::record_validated_api_token(outcome)
    }

    /// The cached validation for `cache_key`, if one is fresh, with the
    /// repositories of a selector token resolved now. The bcrypt verdict can
    /// be reused for the cache TTL, but a repository that stopped matching the
    /// selector (a removed label, a rename) must not stay reachable that long.
    /// Only selector tokens pay for the lookup. A failed one is an error, not
    /// a fall back to the cached set.
    async fn cached_api_token(&self, cache_key: &str) -> Option<ApiTokenOutcome> {
        let entry = match self.cached_api_token_entry(cache_key)? {
            Ok(entry) => entry,
            Err(e) => return Some(Err(e)),
        };
        let mut validation = entry.validation;
        if let Some(selector) = entry.repo_selector.as_ref() {
            use crate::services::repo_selector_service::RepoSelectorService;
            // With a selector the explicit list and the restriction marker
            // are not read, so they are not kept in the entry.
            match RepoSelectorService::new(self.db.clone())
                .resolve_token_scope(Some(selector), Vec::new(), true)
                .await
            {
                Ok(resolved) => {
                    validation.allowed_repo_ids = AccessScope::from(resolved.allowed_repo_ids);
                }
                Err(e) => return Some(Err(e)),
            }
        }
        Some(Ok((validation, entry.token_id)))
    }

    /// The cache entry for `cache_key`, if one is fresh. `Some(Err)` when the
    /// entry shows the token expired; `None` (validate against the database)
    /// when the user's API tokens were invalidated since.
    fn cached_api_token_entry(&self, cache_key: &str) -> Option<Result<CachedApiTokenEntry>> {
        // Check in-memory cache before the expensive bcrypt verification.
        // Package managers like cargo send credentials on every request (index
        // lookups, downloads, etc.), so without caching every request pays the
        // full bcrypt cost (~100-500 ms), which compounds across the many
        // parallel requests in a single build.
        let cache = self.token_cache.read().ok()?;
        let (entry, cached_at) = cache.get(cache_key)?;
        // A revoked entry (Bug #1) goes back to the DB: a re-minted
        // token may carry the same caller-supplied value.
        if cached_at.elapsed().as_secs() >= API_TOKEN_CACHE_TTL_SECS
            || is_api_token_revoked_in_cache(entry.token_id)
        {
            return None;
        }
        // Reject if the token has since expired (Bug #2).
        if let Some(exp) = entry.expires_at {
            if exp < Utc::now() {
                return Some(Err(AppError::Authentication(
                    "API token expired".to_string(),
                )));
            }
        }
        // Do not answer from an entry cached at or before the user's last
        // invalidation (deactivation, delete, or a change of `is_admin`): go
        // back to the database, which refuses an inactive user and reads the
        // current `is_admin`. Without this check a cached validation would
        // keep answering for up to `API_TOKEN_CACHE_TTL_SECS` (5 min) after
        // the change. The fresh validation replaces the entry.
        if is_user_api_tokens_invalidated_after(entry.validation.user.id, *cached_at) {
            return None;
        }
        Some(Ok(entry.clone()))
    }

    /// #4987: audit rows written for this request name the token.
    fn record_validated_api_token(outcome: ApiTokenOutcome) -> Result<ApiTokenValidation> {
        outcome.map(|(validation, token_id)| {
            crate::api::middleware::request_span::record_api_token(token_id);
            validation
        })
    }

    /// The in-flight validation for `cache_key`, joined or started (#6215).
    fn join_token_flight(&self, cache_key: &str) -> Arc<TokenFlight> {
        let mut flights = self
            .token_flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Drop flights nobody holds any more (every request on them was
        // cancelled before a leader finished). Clones
        // are only taken under this lock, so a count of 1 cannot grow back.
        flights.retain(|_, flight| Arc::strong_count(flight) > 1);
        flights.entry(cache_key.to_string()).or_default().clone()
    }

    /// Retire `flight` so later requests for `cache_key` start afresh.
    fn leave_token_flight(&self, cache_key: &str, flight: &Arc<TokenFlight>) {
        let mut flights = self
            .token_flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if flights
            .get(cache_key)
            .is_some_and(|current| Arc::ptr_eq(current, flight))
        {
            flights.remove(cache_key);
        }
    }

    /// The full validation of a token the cache did not answer: DB lookup,
    /// bcrypt, user and repository scope. Caches a success.
    async fn validate_api_token_uncached(&self, token: &str, cache_key: &str) -> ApiTokenOutcome {
        // Before the token row is read, see `store_api_token`.
        let flushes = api_token_cache_flushes();
        // API tokens have format: prefix_secret (or the separator-less
        // spelling conda can carry, restored above).
        // We store hash of full token and prefix for lookup.
        //
        // Every rejection that can be decided without the secret is decided
        // BEFORE the bcrypt verify, so it never takes a permit from the
        // process-wide auth-concurrency cap (#5633). A burst of expired JWTs,
        // garbage, or dead API tokens used to run one cost-12 bcrypt each
        // (against `dummy_bcrypt_hash()` when nothing matched), saturate the
        // cap, and answer `503 Authentication service is at capacity` instead
        // of 401 — which clients retry, turning one expired credential into a
        // retry storm.
        //
        // Nothing secret leaks by answering these early. The token shape is
        // public. The `token_prefix` is a non-secret lookup key: it is shown
        // in every token listing, and knowing that a prefix exists, or is
        // revoked or expired, gets an attacker no closer to the 128-bit
        // secret that follows it. Revocation was already reported before the
        // hash comparison (`check_token_validation_result`). Only a live row
        // whose prefix matches pays for the bcrypt, and that comparison is
        // the one that genuinely needs the secret.
        if !is_api_token_shape(token) {
            return Err(AppError::Authentication("Invalid API token".to_string()));
        }
        let Some(prefix) = Self::api_token_prefix(token) else {
            // Unreachable for a token-shaped (ASCII) credential; kept so the
            // #5525 boundary guard stays the single slicing point.
            return Err(AppError::Authentication("Invalid API token".to_string()));
        };

        // Find token by prefix (includes revoked_at and last_used_at for
        // revocation check and debounced usage tracking). Live row first, a
        // revoked one can share the prefix of a re-minted supplied value.
        let stored_token_opt = sqlx::query!(
            r#"
            SELECT at.id, at.token_hash, at.user_id, at.scopes, at.expires_at,
                   at.repo_selector, at.revoked_at, at.last_used_at,
                   at.repository_restricted
            FROM api_tokens at
            WHERE at.token_prefix = $1
            ORDER BY at.revoked_at IS NOT NULL
            LIMIT 1
            "#,
            prefix
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Unknown prefix or revoked row: rejected without bcrypt (see above).
        // `hash_matches = true` here only means "not yet compared"; the
        // comparison itself runs below for a live row.
        check_token_validation_result(
            stored_token_opt.is_some(),
            stored_token_opt
                .as_ref()
                .is_some_and(|t| t.revoked_at.is_some()),
            true,
        )?;
        // Unwrap is safe: `check_token_validation_result` refused `None`.
        let stored_token = stored_token_opt.unwrap();

        // Check expiration, also before bcrypt.
        if let Some(expires_at) = stored_token.expires_at {
            if expires_at < Utc::now() {
                return Err(AppError::Authentication("API token expired".to_string()));
            }
        }

        // The only arm that needs the secret: a live, unexpired row whose
        // prefix matches.
        let hash_matches = Self::verify_password(token, &stored_token.token_hash).await?;
        check_token_validation_result(true, false, hash_matches)?;

        // Debounced usage analytics: only update last_used_at if it has been
        // more than 5 minutes since the last recorded use (or never used).
        let should_update = should_debounce_usage_update(stored_token.last_used_at);

        if should_update {
            let token_id = stored_token.id;
            let db = self.db.clone();
            // Deliberately not `db_read_retry::spawn_write`: the read retry
            // does not see this spawned write, and a replayed GET may run it
            // twice, which is harmless (it only sets last_used_at to now).
            // Counting it as a write would stop a GET authenticated with an
            // API token from being replayed whenever the debounce lets the
            // update through.
            tokio::spawn(async move {
                let _ = sqlx::query("UPDATE api_tokens SET last_used_at = NOW() WHERE id = $1")
                    .bind(token_id)
                    .execute(&db)
                    .await;
            });
        }

        // The cache entry is dated from BEFORE the user is read, not from when
        // it is inserted. An invalidation that lands after the change commits
        // (the handler's own, or the cross-replica notification) is then
        // always at or after this instant for any validation that could have
        // read the pre-change row, so `is_user_api_tokens_invalidated_after`
        // rejects the entry. Dated at insert, an entry built from the old row
        // could look newer than the invalidation and live its whole TTL.
        let read_started = Instant::now();

        // Fetch user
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
            stored_token.user_id
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::Authentication("User not found".to_string()))?;

        // Fetch repository restrictions for this token.
        // If a repo_selector is set, resolve it dynamically. Otherwise fall
        // back to the explicit api_token_repositories join table.
        use crate::services::repo_selector_service::{RepoSelectorService, TokenScopeError};
        let explicit = if stored_token.repo_selector.is_none() {
            sqlx::query!(
                "SELECT repo_id FROM api_token_repositories WHERE token_id = $1",
                stored_token.id
            )
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .into_iter()
            .map(|row| row.repo_id)
            .collect()
        } else {
            Vec::new()
        };
        // An explicitly empty selector (`{}` or only empty criteria)
        // keeps its legacy meaning of unrestricted. Every mint now
        // refuses one, so only rows written before that carry it.
        let resolved = RepoSelectorService::new(self.db.clone())
            .resolve_token_scope(
                stored_token.repo_selector.as_ref(),
                explicit,
                stored_token.repository_restricted,
            )
            .await?;
        match resolved.scope_error {
            // Fail closed (#4226): a stored selector that does not parse,
            // or that carries a key `RepoSelector` does not know, used to
            // become an empty selector here, i.e. unrestricted. It now
            // grants no repository at all.
            Some(TokenScopeError::InvalidSelector) => {
                tracing::warn!(
                    token_id = %stored_token.id,
                    error = %resolved.selector_error.as_deref().unwrap_or("invalid selector"),
                    "API token has an unparseable repo_selector; denying all repositories"
                );
            }
            // #4228: the join rows are `ON DELETE CASCADE`, so an empty
            // set has two meanings -- "never restricted" and "restricted
            // at mint, every repository since deleted". The marker
            // written at pin time tells them apart: a restricted token
            // whose allow-list emptied out denies every repository
            // (`Restricted(vec![])`, deny-by-default) instead of falling
            // open to the whole instance. Deleting repositories can only
            // ever narrow a token, never widen it.
            Some(TokenScopeError::DeletedPinnedRepositories) => {
                tracing::warn!(
                    token_id = %stored_token.id,
                    "API token's repository allow-list is empty (repositories deleted); denying all repositories"
                );
            }
            _ => {}
        }
        let allowed_repo_ids = resolved.allowed_repo_ids;

        let validation = ApiTokenValidation {
            user,
            scopes: stored_token.scopes,
            allowed_repo_ids: AccessScope::from(allowed_repo_ids),
            expires_at: stored_token.expires_at,
            token_id: stored_token.id,
        };

        let entry = CachedApiTokenEntry {
            validation: validation.clone(),
            token_id: stored_token.id,
            expires_at: stored_token.expires_at,
            repo_selector: stored_token.repo_selector,
        };
        self.store_api_token(cache_key, entry, read_started, flushes);

        Ok((validation, stored_token.id))
    }

    /// Cache a validation dated `read_started`; evict stale entries to keep
    /// memory bounded. Nothing is stored when every cache was flushed since
    /// `flushes` was noted: the validation may have read the token or user
    /// from before a change whose notification this replica missed.
    fn store_api_token(
        &self,
        cache_key: &str,
        entry: CachedApiTokenEntry,
        read_started: Instant,
        flushes: u64,
    ) {
        if let Ok(mut cache) = self.token_cache.write() {
            cache.retain(|_, (_, at)| at.elapsed().as_secs() < API_TOKEN_CACHE_TTL_SECS);
            if api_token_cache_flushes() == flushes {
                cache.insert(cache_key.to_string(), (entry, read_started));
            }
        }
    }

    /// Generate a new API token that no presenting credential bounds
    /// ([`MintPresenter::UNBOUNDED`]): for a token the server issues for its
    /// own use, such as an image build's push token. A token minted on behalf
    /// of a request goes through [`Self::generate_api_token_with_policy`]
    /// with the request's presenter.
    pub async fn generate_api_token(
        &self,
        user_id: Uuid,
        name: &str,
        scopes: Vec<String>,
        expires_in_days: Option<i64>,
    ) -> Result<(String, Uuid)> {
        let minted = self
            .generate_api_token_with_policy(
                user_id,
                name,
                scopes,
                expires_in_days,
                MintPresenter::UNBOUNDED,
            )
            .await?;
        Ok((minted.token, minted.id))
    }

    /// Mint an API token, enforcing the instance's token expiration policy
    /// (#3460) at this single choke-point so no handler can mint around it.
    ///
    /// The policy is resolved from the `API_TOKEN_EXPIRATION_*` env pin when
    /// present, else the stored `security.api_token_expiry_policy` setting.
    /// It applies only to NEW mints — rows already in `api_tokens` are never
    /// retroactively expired (see `token_expiry_policy` module docs for the
    /// upgrade-safety rationale).
    ///
    /// The result is then capped at the presenting credential's expiry and
    /// linked to the presenting API token (`presenter`, GHSA-756c-4f93-5cmr).
    pub async fn generate_api_token_with_policy(
        &self,
        user_id: Uuid,
        name: &str,
        scopes: Vec<String>,
        expires_in_days: Option<i64>,
        presenter: MintPresenter,
    ) -> Result<MintedApiToken> {
        self.generate_api_token_with_value(user_id, name, scopes, expires_in_days, None, presenter)
            .await
    }

    /// [`Self::generate_api_token_with_policy`] with an optional caller-chosen
    /// token value, so the secret can live in an external store (Vault) and
    /// rotate there. Stored hashed like a generated one.
    pub async fn generate_api_token_with_value(
        &self,
        user_id: Uuid,
        name: &str,
        scopes: Vec<String>,
        expires_in_days: Option<i64>,
        value: Option<String>,
        presenter: MintPresenter,
    ) -> Result<MintedApiToken> {
        if scopes.len() > 50 {
            return Err(AppError::Validation("Too many scopes (max 50)".to_string()));
        }
        if scopes.iter().any(|s| s.len() > 256) {
            return Err(AppError::Validation(
                "Scope name too long (max 256 characters)".to_string(),
            ));
        }
        // Defense-in-depth: reject scopes outside the canonical vocabulary at
        // the single mint choke-point, so no handler can persist arbitrary or
        // unknown scope strings even if it forgets the per-endpoint validation
        // (#2996). Bare action parents (`read`/`write`/`delete`) are not in
        // `ALLOWED_SCOPES`, so they become un-mintable here — which matters
        // because `scopes_grant_access` treats a held bare parent as covering
        // every colon-form child of that action (#2989).
        crate::services::token_service::validate_scopes_pure(&scopes)
            .map_err(AppError::Validation)?;

        let token = match value {
            Some(value) => {
                validate_supplied_token(&value)?;
                // Lookup is by prefix, so two live tokens must never share one.
                let taken: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM api_tokens WHERE token_prefix = $1 AND revoked_at IS NULL)",
                )
                .bind(&value[..8])
                .fetch_one(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                if taken {
                    return Err(AppError::Conflict(
                        "token starts with the same 8 characters as a live token, use another value"
                            .to_string(),
                    ));
                }
                value
            }
            None => format!(
                "{}_{}",
                &Uuid::new_v4().to_string()[..8],
                Uuid::new_v4().to_string().replace("-", "")
            ),
        };
        let prefix = &token[..8];
        let token_hash = Self::hash_password(&token).await?;

        // Resolve the requested expiry against the instance policy (#3460).
        // The service-account lookup is skipped while the policy is inert so
        // the (overwhelmingly common) unenforced mint costs no extra query.
        let (policy, _source) = crate::services::token_expiry_policy::effective_policy(
            &self.db,
            self.config.api_token_expiry_policy,
        )
        .await;
        let resolved = if policy.require_expiration {
            let is_service_account: bool =
                sqlx::query_scalar("SELECT is_service_account FROM users WHERE id = $1")
                    .bind(user_id)
                    .fetch_optional(&self.db)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?
                    .unwrap_or(false);
            crate::services::token_expiry_policy::resolve_expiry(
                &policy,
                expires_in_days,
                is_service_account,
            )
            .map_err(AppError::Validation)?
        } else {
            crate::services::token_expiry_policy::ResolvedExpiry {
                expires_in_days,
                policy_applied: false,
            }
        };

        let expires_at = resolved.expires_in_days.map(|days| {
            // Cap at ~10 years
            let clamped = days.clamp(
                1,
                crate::services::token_expiry_policy::ABSOLUTE_MAX_EXPIRY_DAYS,
            );
            Utc::now() + Duration::days(clamped)
        });
        // A token never outlives the credential that minted it
        // (GHSA-756c-4f93-5cmr).
        let expires_at = crate::services::token_expiry_policy::cap_api_token_expiry(
            expires_at,
            presenter.expires_at,
        );

        // The row records the presenting API token as its parent, and is
        // written only while that parent is live. `FOR SHARE` holds the
        // parent until this insert commits, so a concurrent revocation of the
        // parent either comes first (no row is written) or waits and then
        // finds this row as a child (`revoke_descendants`).
        let id: Option<Uuid> = sqlx::query_scalar(
            r#"
            WITH parent AS (
                SELECT id FROM api_tokens
                WHERE id = $7 AND revoked_at IS NULL
                  AND (expires_at IS NULL OR expires_at > NOW())
                FOR SHARE
            )
            INSERT INTO api_tokens
                (user_id, name, token_hash, token_prefix, scopes, expires_at, parent_token_id)
            SELECT $1, $2, $3, $4, $5, $6, $7
            WHERE $7::uuid IS NULL OR EXISTS (SELECT 1 FROM parent)
            RETURNING id
            "#,
        )
        .bind(user_id)
        .bind(name)
        .bind(&token_hash)
        .bind(prefix)
        .bind(&scopes)
        .bind(expires_at)
        .bind(presenter.parent_token_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        let Some(id) = id else {
            return Err(AppError::Authentication(
                "The API token presented for this request is no longer valid".to_string(),
            ));
        };

        Ok(MintedApiToken {
            token,
            id,
            expires_at,
            policy_applied: resolved.policy_applied,
        })
    }

    /// The [`MintPresenter`] of an API-token mint by `user_id` presenting
    /// `secret`, the credential the auth middleware authenticated the request
    /// with (GHSA-756c-4f93-5cmr):
    /// - an API token: its `expires_at` caps the new token, and it is
    ///   recorded as the new token's parent;
    /// - a JWT exchanged from an API token (`scopes: Some`, no refresh
    ///   session): its `exp` caps the new token, with no parent;
    /// - a JWT of an interactive session: unbounded. That is a login JWT
    ///   (`scopes: None`), or a scoped JWT whose family has a live refresh
    ///   session: the device grant mints a scoped pair and registers its
    ///   refresh `jti` (`device::mint_device_tokens`), while an exchange
    ///   never hands out or registers a refresh token.
    ///
    /// A credential that does not validate, or belongs to another user, is
    /// refused, so a mint never goes ahead unbounded for a bounded credential.
    pub async fn mint_presenter_for_credential(
        &self,
        secret: &str,
        user_id: Uuid,
    ) -> Result<MintPresenter> {
        let unresolved = || {
            AppError::Authentication(
                "The credential presented for this request cannot mint an API token".to_string(),
            )
        };
        if is_jwt_shape(secret) {
            let claims = self
                .validate_access_token(secret)
                .map_err(|_| unresolved())?;
            if claims.sub != user_id {
                return Err(unresolved());
            }
            if claims.scopes.is_none() || self.is_refresh_session(&claims).await? {
                return Ok(MintPresenter::UNBOUNDED);
            }
            let exp = DateTime::<Utc>::from_timestamp(claims.exp, 0).ok_or_else(unresolved)?;
            return Ok(MintPresenter {
                expires_at: Some(exp),
                parent_token_id: None,
            });
        }
        let validation = self.validate_api_token(secret).await?;
        if validation.user.id != user_id {
            return Err(unresolved());
        }
        Ok(MintPresenter {
            expires_at: validation.expires_at,
            parent_token_id: Some(validation.token_id),
        })
    }

    /// Whether `claims` belong to a refresh session: their family has a live
    /// row in `refresh_token_jti` (a login, the device grant, TOTP or CI
    /// OIDC). A JWT exchanged from an API token never has one.
    ///
    /// Invariant: a refresh family registered with `scopes: Some` must come
    /// from an interactive grant (today only the device grant). Registering
    /// a family for a scoped credential derived from an API token would let
    /// that token mint unbounded, unlinked tokens through its JWTs. See
    /// [`AuthService::generate_registry_offline_token`], whose callers pass
    /// `None` scopes (pinned by `every_request_api_token_mint_passes_its_presenter`).
    async fn is_refresh_session(&self, claims: &Claims) -> Result<bool> {
        let Some(family_id) = claims.family_id else {
            return Ok(false);
        };
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM refresh_token_jti \
             WHERE user_id = $1 AND family_id = $2 AND revoked_at IS NULL)",
        )
        .bind(claims.sub)
        .bind(family_id)
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))
    }

    /// Revoke an API token (soft-revoke: sets revoked_at instead of deleting),
    /// and every token minted with it as the presenting credential
    /// ([`revoke_descendants`], GHSA-756c-4f93-5cmr). The cascade's audit
    /// rows name `user_id` as the actor; a request handler that revokes on
    /// behalf of a caller uses [`AuthService::revoke_api_token_as`].
    ///
    /// A token of `user_id` that is already revoked is not an error: its
    /// cascade runs again, so a revocation whose cascade failed partway (the
    /// root committed, then a database error) is finished by retrying it. A
    /// token that does not exist or belongs to another user is `NotFound`.
    pub async fn revoke_api_token(&self, token_id: Uuid, user_id: Uuid) -> Result<()> {
        self.revoke_api_token_as(token_id, user_id, user_id, None)
            .await
            .map(|_| ())
    }

    /// [`AuthService::revoke_api_token`] for a token owned by `owner`,
    /// revoked by `actor` (the authenticated caller, who may be an
    /// administrator or the creator of a repository token). The cascade's
    /// audit rows name `actor`. Returns true when this call revoked the root,
    /// false when it was already revoked and only the cascade ran.
    ///
    /// With `root_surface`, the root's own `API_TOKEN_REVOKED` row (actor
    /// `actor`, that surface) is written here, once, by the call that
    /// revokes the root, right after the root commits and before the
    /// cascade. A cascade error after that point still returns `Err`, and
    /// the retry it invites finds the root already revoked; written by the
    /// handler after this returned, the row was lost on that path
    /// (GHSA-756c-4f93-5cmr review round 3).
    pub async fn revoke_api_token_as(
        &self,
        token_id: Uuid,
        owner: Uuid,
        actor: Uuid,
        root_surface: Option<&'static str>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(token_id)
        .bind(owner)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let root_revoked = result.rows_affected() > 0;
        if let (true, Some(surface)) = (root_revoked, root_surface) {
            crate::services::audit_service::audit_fire_and_forget(
                self.db.clone(),
                crate::services::audit_service::api_token_audit_entry(
                    crate::services::audit_service::AuditAction::ApiTokenRevoked,
                    actor,
                    token_id,
                    None,
                    surface,
                ),
            )
            .await;
        }
        if !root_revoked {
            let owned: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM api_tokens WHERE id = $1 AND user_id = $2)",
            )
            .bind(token_id)
            .bind(owner)
            .fetch_one(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
            if !owned {
                return Err(AppError::NotFound("API token not found".to_string()));
            }
        }

        // Immediately mark the token as revoked in the global in-memory set so
        // that any cached validation for this token is rejected without waiting
        // for the cache TTL to expire.
        mark_api_token_revoked(token_id);
        // JWTs exchanged from this token carry its id as their family: refuse
        // them on this replica now (other replicas within the family-check
        // cache TTL, through `api_tokens.revoked_at`).
        mark_session_family_revoked(token_id);
        revoke_descendants(&self.db, vec![token_id], Some(actor), "parent_revoked").await?;

        Ok(root_revoked)
    }

    /// Drop every cached API-token validation entry that belongs to `user_id`
    /// from this `AuthService` instance's per-instance cache.
    ///
    /// This is a memory-cleanup helper: the global
    /// [`invalidate_user_token_cache_entries`] function already rejects stale
    /// hits across every `AuthService` instance, but this method also frees
    /// the entries from the long-lived shared instance so they don't sit in
    /// memory until the TTL elapses.
    ///
    /// Returns the number of cache entries removed.
    pub fn flush_user_token_cache_entries(&self, user_id: Uuid) -> usize {
        if let Ok(mut cache) = self.token_cache.write() {
            let before = cache.len();
            cache.retain(|_, (entry, _)| entry.validation.user.id != user_id);
            before - cache.len()
        } else {
            0
        }
    }

    /// Authenticate a federated user after successful SSO (OIDC/SAML).
    ///
    /// This is called after the SSO flow completes with validated credentials.
    pub async fn authenticate_federated(
        &self,
        provider: AuthProvider,
        credentials: FederatedCredentials,
    ) -> Result<(User, TokenPair)> {
        self.authenticate_federated_with_scope(provider, credentials, None)
            .await
    }

    /// Authenticate a federated user after successful SSO (OIDC/SAML), with
    /// an optional repository allow-list embedded into the issued access token.
    pub async fn authenticate_federated_with_scope(
        &self,
        provider: AuthProvider,
        credentials: FederatedCredentials,
        allowed_repo_ids: Option<Vec<Uuid>>,
    ) -> Result<(User, TokenPair)> {
        // Sync or create the user based on federated credentials
        let user = self.sync_federated_user(provider, &credentials).await?;

        // No caller may receive tokens for a deactivated account. CI and LDAP
        // keep `is_active` across a federated sync (an admin disable is a kill
        // switch, not something a successful login may undo); the other
        // providers still reactivate on login at their identity provider.
        if !user.is_active {
            return Err(AppError::Authentication(
                "This account has been deactivated. Ask an administrator to reactivate it."
                    .to_string(),
            ));
        }

        // Update last login. Throttled to at most once per 5 minutes per user
        // (display-only field, #2107) to avoid needless WAL churn on re-auth.
        sqlx::query!(
            "UPDATE users SET last_login_at = NOW() \
             WHERE id = $1 \
               AND (last_login_at IS NULL OR last_login_at < NOW() - INTERVAL '5 minutes')",
            user.id
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // SSO (OIDC, SAML, LDAP form) sign-in: an interactive session.
        let tokens = self.generate_tokens_with_family_and_scope(
            &user,
            Uuid::new_v4(),
            allowed_repo_ids,
            None,
            true,
        )?;
        self.persist_session_refresh_jti(&tokens, &user).await?;
        Ok((user, tokens))
    }

    // =========================================================================
    // T056: Group-to-Role Mapping
    // =========================================================================

    /// Map federated group claims to local roles and admin status.
    ///
    /// This method takes the groups from an identity provider and maps them
    /// to the application's role system. Configuration for mapping is stored
    /// in the application config.
    ///
    /// # Default Mapping Rules (configurable via config):
    /// - Groups containing "admin" or "administrators" -> is_admin = true
    /// - Groups containing "readonly" -> read-only role
    /// - All authenticated users get "user" role
    ///
    /// # Arguments
    /// * `groups` - List of group names/DNs from the identity provider
    ///
    /// # Returns
    /// * `RoleMapping` - The mapped roles and admin status
    pub fn map_groups_to_roles(
        groups: &[String],
        required_admin_group: Option<&str>,
    ) -> RoleMapping {
        let mut mapping = RoleMapping::default();

        // Normalize groups to lowercase for case-insensitive role matching below.
        let normalized_groups: Vec<String> = groups.iter().map(|g| g.to_lowercase()).collect();

        // Admin is granted ONLY when a provider has an explicit admin group
        // configured and a claim matches it by exact, case-insensitive
        // equality. There is deliberately no implicit pattern-based fallback:
        // when no admin group is configured, `mapping.is_admin` stays `None`,
        // which the COALESCE-based apply preserves any operator-set is_admin
        // and never grants admin from a self-asserted group claim. Blank text,
        // which older releases stored for a cleared field, is no admin group.
        if let Some(ag) = required_admin_group.filter(|g| !g.trim().is_empty()) {
            if groups.iter().any(|g| g.eq_ignore_ascii_case(ag)) {
                mapping.is_admin = Some(true);
                mapping.roles.push("admin".to_string());
            } else {
                mapping.is_admin = Some(false);
            }
        }

        // Map other groups to roles
        // In a production system, this would read from a config table
        let role_mappings = [
            ("developers", "developer"),
            ("readonly", "reader"),
            ("deployers", "deployer"),
            ("artifact-publishers", "publisher"),
        ];

        for group in &normalized_groups {
            for (pattern, role) in &role_mappings {
                if group.contains(pattern) && !mapping.roles.contains(&role.to_string()) {
                    mapping.roles.push(role.to_string());
                }
            }
        }

        // All authenticated users get at least the "user" role
        if !mapping.roles.contains(&"user".to_string()) {
            mapping.roles.push("user".to_string());
        }

        mapping
    }

    /// Apply role mapping to a user in the database.
    ///
    /// Updates the user's is_admin flag and assigns roles based on the mapping.
    ///
    /// ak-4q87: the is_admin update, the wipe of existing roles, and the
    /// reinstall of mapped roles all run in a single transaction so a mid-
    /// way failure (e.g. a duplicate-key race on user_roles, or a connection
    /// drop after the DELETE) cannot leave the user with no roles and no
    /// is_admin update applied. The whole rebuild is atomic.
    pub async fn apply_role_mapping(&self, user_id: Uuid, mapping: &RoleMapping) -> Result<()> {
        let mut tx = self
            .db
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Update is_admin flag (only if admin group mapping is configured).
        //
        // #1821: an SSO role-set re-sync is a privilege change. Bump
        // `privileges_changed_at` whenever the resolved `is_admin` differs from
        // the stored value or the assigned role set changes, so pre-change JWTs
        // (whose `is_admin` claim is baked in at mint time) are invalidated by
        // `fetch_credential_change_watermark`. We compare the resolved value
        // against the current row to avoid bumping the watermark on a no-op
        // re-sync (which would needlessly log the user out on every login).
        let privilege_changed: bool = sqlx::query_scalar(
            r#"
            WITH prev AS (
                SELECT is_admin AS was_admin,
                       ARRAY(
                           -- roles.name is VARCHAR(255); without the cast the
                           -- IS DISTINCT FROM below is varchar[] vs text[],
                           -- which Postgres has no operator for.
                           SELECT r.name::text FROM user_roles ur
                           JOIN roles r ON r.id = ur.role_id
                           WHERE ur.user_id = $1
                           ORDER BY r.name
                       ) AS prev_roles
                FROM users WHERE id = $1
            )
            SELECT
                COALESCE($2, prev.was_admin) IS DISTINCT FROM prev.was_admin
                OR prev.prev_roles IS DISTINCT FROM $3::text[]
            FROM prev
            "#,
        )
        .bind(user_id)
        .bind(mapping.is_admin)
        .bind({
            let mut roles: Vec<String> = mapping.roles.clone();
            roles.sort();
            roles
        })
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .unwrap_or(false);

        sqlx::query!(
            "UPDATE users SET is_admin = COALESCE($2, is_admin), \
             privileges_changed_at = CASE WHEN $3 THEN NOW() ELSE privileges_changed_at END, \
             updated_at = NOW() WHERE id = $1",
            user_id,
            mapping.is_admin,
            privilege_changed
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Clear existing role assignments and add new ones
        // First, remove all current roles (for federated users, roles come from provider)
        sqlx::query!("DELETE FROM user_roles WHERE user_id = $1", user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Assign new roles based on mapping
        for role_name in &mapping.roles {
            // Look up role by name and assign if it exists
            let role = sqlx::query!("SELECT id FROM roles WHERE name = $1", role_name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

            if let Some(role) = role {
                sqlx::query!(
                    "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    user_id,
                    role.id
                )
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // #1821: same-replica fast-path. When the privilege set changed we
        // bumped `privileges_changed_at`; mirror that into the in-memory
        // invalidation map so this replica rejects pre-change JWTs on the very
        // next request without waiting for the DB-cache TTL to lapse.
        //
        // This is an **invalidate-then-mint** flow: `authenticate_federated`
        // calls `generate_tokens` immediately after this, in the same request.
        // With millisecond `iat_ms`, the freshly-minted JWT is stamped a few
        // microseconds AFTER this invalidation, so its `iat_ms` is strictly
        // greater than the full-millisecond watermark and survives the strict
        // `<` check, while every pre-change token (minted earlier in real time)
        // has `iat_ms < watermark` and is rejected (#1911 OIDC
        // self-invalidation guard). No floored-second watermark is needed.
        if privilege_changed {
            invalidate_user_tokens(user_id);
            // API tokens carry `is_admin` in the validation cache, which the
            // JWT watermark above does not reach.
            invalidate_user_token_cache_entries(user_id);
        }

        Ok(())
    }

    // =========================================================================
    // T060: Federated User Sync and Deactivation
    // =========================================================================

    /// Sync a federated user from an identity provider.
    ///
    /// This method creates a new user or updates an existing user based on
    /// credentials received from a federated identity provider (LDAP, OIDC, SAML).
    ///
    /// # Arguments
    /// * `provider` - The authentication provider type
    /// * `credentials` - User information from the identity provider
    ///
    /// # Returns
    /// * `Ok(User)` - The created or updated user
    /// * `Err(AppError)` - If sync fails
    pub async fn sync_federated_user(
        &self,
        provider: AuthProvider,
        credentials: &FederatedCredentials,
    ) -> Result<User> {
        // Map groups to roles
        let role_mapping = Self::map_groups_to_roles(
            &credentials.groups,
            credentials.required_admin_group.as_deref(),
        );

        // Find the account by subject, then by the provider it is bound to
        // (#5483): the same subject at another provider of this type is a
        // different account. Runtime query: `auth_provider_id` is not part of
        // the `.sqlx` cache.
        let candidates: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, auth_provider_id FROM users \
             WHERE external_id = $1 AND auth_provider = $2 \
             ORDER BY created_at, id",
        )
        .bind(&credentials.external_id)
        .bind(provider)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let existing_user = match match_federated_account(&candidates, credentials.provider_id) {
            FederatedAccountMatch::Existing(id) => Some(id),
            FederatedAccountMatch::New => None,
            FederatedAccountMatch::Unlinked(user_id) => {
                self.audit_unlinked_federated_account(provider, credentials, user_id)
                    .await;
                return Err(federated_account_unlinked_error());
            }
        };

        // #2057: honour the provider's "Auto Create Users" switch. A brand-new
        // federated principal may only be provisioned when auto-create is on;
        // otherwise the login is rejected rather than silently creating a user.
        guard_federated_provisioning(existing_user.is_some(), credentials.auto_create_users)?;

        // What `is_admin` was before this sign-in rewrites it from the
        // provider's mapping, to tell a real change from a repeat of the same
        // value.
        let was_admin: Option<bool> = match existing_user {
            Some(existing_id) => sqlx::query_scalar("SELECT is_admin FROM users WHERE id = $1")
                .bind(existing_id)
                .fetch_optional(&self.db)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?,
            None => None,
        };

        let user = if let Some(existing_id) = existing_user {
            // Update existing user with latest information from provider.
            //
            // A CI service account keeps its `is_active` (#4031): it is
            // deactivated when its identity mapping is deleted, or by an
            // administrator as a kill switch, and a pipeline exchange must
            // never switch it back on. An LDAP account keeps it for the same
            // reason (#4933): the Basic-auth passthrough already refuses a
            // deactivated directory user, so the web LDAP login must agree
            // instead of quietly undoing an admin disable. Other federated
            // accounts are reactivated by a successful login at their
            // identity provider, as before.
            // Runtime query (not `query_as!`) so this change does not need a
            // `.sqlx` cache regeneration for the shared database. The column
            // list and `sqlx::Type` mapping on `AuthProvider` keep it aligned
            // with the other `User` reads.
            sqlx::query_as::<_, User>(
                r#"
                UPDATE users
                SET
                    username = $2,
                    email = $3,
                    display_name = $4,
                    is_admin = COALESCE($5, is_admin),
                    is_active = CASE WHEN auth_provider IN ('ci', 'ldap') THEN is_active ELSE true END,
                    updated_at = NOW()
                WHERE id = $1
                RETURNING
                    id, username, email, password_hash, display_name,
                    auth_provider,
                    external_id, is_admin, is_active, is_service_account, must_change_password,
                    totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                    failed_login_attempts, locked_until, last_failed_login_at,
                    password_changed_at, last_login_at, created_at, updated_at
                "#,
            )
            .bind(existing_id)
            .bind(&credentials.username)
            .bind(&credentials.email)
            .bind(credentials.display_name.as_deref())
            .bind(role_mapping.is_admin)
            .fetch_one(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
        } else {
            // Create new user from federated credentials, bound to the
            // provider it came through (#5483). Runtime query for the same
            // `.sqlx` reason as the UPDATE above.
            sqlx::query_as::<_, User>(
                r#"
                INSERT INTO users (
                    username, email, display_name, auth_provider,
                    external_id, is_admin, is_active, is_service_account, must_change_password,
                    auth_provider_id
                )
                VALUES ($1, $2, $3, $4, $5, $6, true, false, false, $7)
                RETURNING
                    id, username, email, password_hash, display_name,
                    auth_provider,
                    external_id, is_admin, is_active, is_service_account, must_change_password,
                    totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                    failed_login_attempts, locked_until, last_failed_login_at,
                    password_changed_at, last_login_at, created_at, updated_at
                "#,
            )
            .bind(&credentials.username)
            .bind(&credentials.email)
            .bind(credentials.display_name.as_deref())
            .bind(provider)
            .bind(&credentials.external_id)
            .bind(role_mapping.is_admin.unwrap_or(false))
            .bind(credentials.provider_id)
            .fetch_one(&self.db)
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("duplicate key") {
                    if msg.contains("username") {
                        AppError::Conflict("Username already exists".to_string())
                    } else if msg.contains("email") {
                        AppError::Conflict("Email already exists".to_string())
                    } else {
                        AppError::Conflict("User already exists".to_string())
                    }
                } else {
                    AppError::Database(msg)
                }
            })?
        };

        // The write above has already set `is_admin` from the provider's
        // mapping, so `apply_role_mapping` sees no change of it and marks
        // nothing when the role set is the same. Mark here, after that write,
        // when it changed the value: this replica must not wait for the
        // notification to stop serving a demoted administrator's cached API
        // tokens. A sign-in that leaves `is_admin` as it was marks nothing, so
        // an ordinary login costs the user's cached tokens nothing.
        if federated_sign_in_changed_admin(was_admin, user.is_admin) {
            invalidate_user_token_cache_entries(user.id);
        }

        // Apply role mapping
        self.apply_role_mapping(user.id, &role_mapping).await?;

        Ok(user)
    }

    /// Record a federated sign-in refused because the only account with its
    /// subject is not bound to a provider (#5483), naming the account and
    /// the provider the sign-in came through so an administrator can link it.
    async fn audit_unlinked_federated_account(
        &self,
        provider: AuthProvider,
        credentials: &FederatedCredentials,
        user_id: Uuid,
    ) {
        use crate::services::audit_service::{
            audit_fire_and_forget, federated_login_details, AuditAction, AuditEntry, ResourceType,
        };
        tracing::warn!(
            user_id = %user_id,
            provider = ?provider,
            provider_id = ?credentials.provider_id,
            "Refused a federated sign-in: the account is not linked to an identity provider (#5483)"
        );
        let provider_label = format!("{provider:?}").to_ascii_lowercase();
        let entry = AuditEntry::new(AuditAction::LoginFailed, ResourceType::User)
            .resource(user_id)
            .actor_name(credentials.username.clone())
            .details(federated_login_details(
                &provider_label,
                serde_json::json!({
                    "username": credentials.username,
                    "reason": FEDERATED_ACCOUNT_UNLINKED,
                    "provider_id": credentials.provider_id,
                }),
            ))
            .with_request_client_ip();
        audit_fire_and_forget(self.db.clone(), entry).await;
    }

    /// Deactivate users who no longer exist in the federated provider.
    ///
    /// This method is typically called during a periodic sync job. It compares
    /// the list of active users from the provider with local users and deactivates
    /// any that are no longer present.
    ///
    /// # Arguments
    /// * `provider` - The authentication provider type
    /// * `active_external_ids` - List of external IDs that are still active in the provider
    ///
    /// # Returns
    /// * `Ok(u64)` - Number of users deactivated
    /// * `Err(AppError)` - If deactivation fails
    pub async fn deactivate_missing_users(
        &self,
        provider: AuthProvider,
        active_external_ids: &[String],
    ) -> Result<u64> {
        // Deactivate users that:
        // 1. Are from the specified provider
        // 2. Have an external_id that is NOT in the active list
        // 3. Are currently active
        //
        // Federated SSO sync is the offboarding reaper: when an upstream
        // account is removed (LDAP/SAML/OIDC), this method flips
        // `is_active=false` locally. We MUST invalidate the API-token cache
        // for each deactivated user, otherwise a compromised credential
        // would still authenticate against the cache for up to
        // `API_TOKEN_CACHE_TTL_SECS` (5 min) after the upstream removal.
        // Issue #931.
        let deactivated_ids: Vec<Uuid> = sqlx::query_scalar!(
            r#"
            UPDATE users
            SET is_active = false, updated_at = NOW()
            WHERE auth_provider = $1
              AND is_active = true
              AND external_id IS NOT NULL
              AND external_id != ALL($2)
            RETURNING id
            "#,
            provider as AuthProvider,
            active_external_ids
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        self.revoke_deactivated_federated_users(&deactivated_ids)
            .await;
        Ok(deactivated_ids.len() as u64)
    }

    /// Deactivate specific federated users the directory reconcile found
    /// gone (#3830), with the same credential revocation as
    /// [`Self::deactivate_missing_users`]. Only rows still active and still
    /// owned by `provider` are touched; returns the ids actually deactivated.
    pub async fn deactivate_federated_users(
        &self,
        provider: AuthProvider,
        user_ids: &[Uuid],
    ) -> Result<Vec<Uuid>> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        let deactivated_ids: Vec<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE users
            SET is_active = false, updated_at = NOW()
            WHERE id = ANY($1) AND auth_provider = $2 AND is_active = true
            RETURNING id
            "#,
        )
        .bind(user_ids)
        .bind(provider)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        self.revoke_deactivated_federated_users(&deactivated_ids)
            .await;
        Ok(deactivated_ids)
    }

    /// Revoke every credential of freshly deactivated federated users: the
    /// API-token cache, access tokens, and refresh-token families.
    async fn revoke_deactivated_federated_users(&self, deactivated_ids: &[Uuid]) {
        for user_id in deactivated_ids {
            invalidate_user_token_cache_entries(*user_id);
            invalidate_user_tokens(*user_id);

            // DB-backed refresh-token family revocation (#1174 / PR #1190 review):
            // SSO offboarding must invalidate refresh tokens across every
            // replica, not just the one that ran the sync.
            if let Err(e) = self.revoke_all_refresh_token_families(*user_id).await {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "Failed to revoke refresh-token families during SSO sync deactivation",
                );
            }
        }
    }

    /// Reactivate a previously deactivated federated user.
    ///
    /// This is called when a user who was deactivated (e.g., left the company)
    /// returns and authenticates again via the federated provider.
    pub async fn reactivate_federated_user(
        &self,
        external_id: &str,
        provider: AuthProvider,
    ) -> Result<User> {
        let user = sqlx::query_as!(
            User,
            r#"
            UPDATE users
            SET is_active = true, updated_at = NOW()
            WHERE external_id = $1 AND auth_provider = $2
            RETURNING
                id, username, email, password_hash, display_name,
                auth_provider as "auth_provider: AuthProvider",
                external_id, is_admin, is_active, is_service_account, must_change_password,
                totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                failed_login_attempts, locked_until, last_failed_login_at,
                password_changed_at, last_login_at, created_at, updated_at
            "#,
            external_id,
            provider as AuthProvider
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("User not found".to_string()))?;

        Ok(user)
    }

    /// List all users from a specific provider that need sync verification.
    ///
    /// Returns users who haven't been verified against the provider recently.
    pub async fn list_users_for_sync(&self, provider: AuthProvider) -> Result<Vec<User>> {
        let users = sqlx::query_as!(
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
            WHERE auth_provider = $1 AND is_active = true
            ORDER BY username
            "#,
            provider as AuthProvider
        )
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(users)
    }

    // =========================================================================
    // TOTP 2FA Support
    // =========================================================================

    /// Generate a short-lived token for TOTP verification pending state.
    ///
    /// Carries a fresh `jti` so the token is single-use: the first
    /// `/auth/totp/verify` that presents it claims the `jti` via
    /// [`AuthService::consume_totp_pending_jti`], and every later
    /// presentation of the same token is rejected. Without this an attacker
    /// holding the password could replay one pending token to brute-force the
    /// 6-digit second factor (and race backup-code consumption) (#1820).
    pub fn generate_totp_pending_token(&self, user: &User) -> Result<String> {
        let now = Utc::now();
        let exp = now + Duration::minutes(5);
        let claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: Some(now.timestamp_millis()),
            exp: exp.timestamp(),
            token_type: "totp_pending".to_string(),
            jti: Some(Uuid::new_v4()),
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        encode(&Header::default(), &claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("Token encoding failed: {}", e)))
    }

    /// Generate a short-lived *enrollment* ticket for the forced-enrollment
    /// flow introduced by the 2FA policy (#2805).
    ///
    /// Distinct from [`AuthService::generate_totp_pending_token`] in two ways
    /// that matter:
    ///
    /// * A different `token_type` (`totp_enroll`), so an enrollment ticket can
    ///   never be presented to `/auth/totp/verify` (which would let a user who
    ///   has *not* proven possession of a second factor obtain a session), and a
    ///   verify ticket can never be presented to the enrollment endpoints.
    /// * A slightly longer life (10 minutes rather than 5) because enrolling
    ///   means installing/scanning a QR code, not typing a code you already
    ///   have. It is still far shorter than a session.
    ///
    /// The `jti` is claimed by the *completing* call only
    /// ([`AuthService::consume_totp_pending_jti`], shared table): the ticket
    /// authorizes `/auth/totp/enroll/setup` any number of times (regenerating a
    /// secret is harmless and idempotent) but yields a session exactly once.
    pub fn generate_totp_enrollment_token(&self, user: &User) -> Result<String> {
        let now = Utc::now();
        let exp = now + Duration::minutes(10);
        let claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: user.is_service_account,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: Some(now.timestamp_millis()),
            exp: exp.timestamp(),
            token_type: TOTP_ENROLLMENT_TOKEN_TYPE.to_string(),
            jti: Some(Uuid::new_v4()),
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        encode(&Header::default(), &claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("Token encoding failed: {}", e)))
    }

    /// Validate a TOTP enrollment ticket and return its claims.
    ///
    /// Rejects any other `token_type` — in particular a full access token, so
    /// the enrollment endpoints cannot be used as an unauthenticated
    /// "enroll on behalf of" oracle with a leaked session token, and a
    /// `totp_pending` ticket, so the verify and enroll flows stay disjoint.
    pub fn validate_totp_enrollment_token(&self, token: &str) -> Result<Claims> {
        let token_data = self.decode_token(token)?;
        if token_data.claims.token_type != TOTP_ENROLLMENT_TOKEN_TYPE {
            return Err(AppError::Authentication("Invalid token type".to_string()));
        }
        Ok(token_data.claims)
    }

    /// Validate a TOTP pending token and return claims.
    ///
    /// Verifies the JWT signature/expiry and that `token_type == "totp_pending"`.
    /// Single-use enforcement is handled separately by
    /// [`AuthService::consume_totp_pending_jti`], which the verify handler
    /// calls before issuing real tokens.
    pub fn validate_totp_pending_token(&self, token: &str) -> Result<Claims> {
        let token_data = self.decode_token(token)?;
        if token_data.claims.token_type != "totp_pending" {
            return Err(AppError::Authentication("Invalid token type".to_string()));
        }
        Ok(token_data.claims)
    }

    /// Atomically claim a TOTP pending token's `jti`, enforcing single use.
    ///
    /// The first caller for a given `jti` inserts a row and gets `Ok(())`;
    /// any later caller hits the primary-key conflict (zero rows inserted) and
    /// gets an authentication error. This collapses the brute-force window
    /// (#1820) and serializes concurrent backup-code verifies (#1822) at the
    /// token layer. Tokens minted before this change carry `jti = None` and
    /// are rejected here so they cannot bypass consumption.
    ///
    /// The token stands for a verified password, so one minted before a
    /// credential change is refused (GHSA-6xq2-hhr6-v5wg).
    pub async fn consume_totp_pending_jti(&self, claims: &Claims) -> Result<()> {
        self.reject_if_invalidated_replica_safe(claims).await?;
        let jti = claims
            .jti
            .ok_or_else(|| AppError::Authentication("Invalid TOTP token".to_string()))?;
        let expires_at = DateTime::<Utc>::from_timestamp(claims.exp, 0)
            .ok_or_else(|| AppError::Authentication("Invalid TOTP token".to_string()))?;
        let inserted = sqlx::query(
            r#"
            INSERT INTO totp_pending_jti (jti, user_id, expires_at)
            VALUES ($1, $2, $3)
            ON CONFLICT (jti) DO NOTHING
            "#,
        )
        .bind(jti)
        .bind(claims.sub)
        .bind(expires_at)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected();
        if inserted == 0 {
            return Err(AppError::Authentication(
                "TOTP token already used".to_string(),
            ));
        }
        Ok(())
    }
}

/// Determine whether a token's `last_used_at` timestamp is old enough
/// to warrant a database update. Uses a 5-minute debounce window to
/// avoid writing to the database on every single token use.
pub(crate) fn should_debounce_usage_update(last_used_at: Option<DateTime<Utc>>) -> bool {
    match last_used_at {
        None => true,
        Some(lu) => Utc::now() - lu > Duration::minutes(5),
    }
}

/// `<8 hex>_<32 hex>`: the shape of every API token Artifact Keeper mints
/// (see [`AuthService::generate_api_token_with_policy`]: the first 8 hex digits
/// of a UUID, `_`, then a dash-less UUID).
///
/// A pure, credential-independent check, so a caller may branch on it before
/// any database lookup or bcrypt work without leaking anything: the shape is
/// public (#5640).
pub(crate) fn is_api_token_shape(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 41
        && bytes[8] == b'_'
        && bytes[..8].iter().all(u8::is_ascii_hexdigit)
        && bytes[9..].iter().all(u8::is_ascii_hexdigit)
}

/// The canonical `<8 hex>_<32 hex>` spelling of a token carried without its
/// separator, or `None` for every other value.
///
/// Classic conda reads a channel token out of the URL path with
/// `re.search(r"/t/([a-zA-Z0-9-]*)", url)` (`conda/common/url.py`). `_` is not
/// in that alphabet, so conda stops at the separator inside an Artifact Keeper
/// token, drops the rest of the credential into the channel path, and the
/// request 401s (#5642). A conda user therefore writes the token without the
/// separator (`/conda/t/<40 hex>/<repo>`); those 40 hex digits are the same
/// 8-digit prefix and 32-digit secret, so re-inserting the separator yields
/// exactly the token Artifact Keeper minted.
///
/// The mapping is bijective: a canonical token has `_` at index 8, which is
/// never a hex digit, so a 40-hex-digit value can only be the separator-less
/// spelling. The credential space is unchanged, so accepting it widens no
/// secret.
pub(crate) fn canonical_api_token(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    if bytes.len() == 40 && bytes.iter().all(u8::is_ascii_hexdigit) {
        Some(format!("{}_{}", &token[..8], &token[8..]))
    } else {
        None
    }
}

/// Three non-empty base64url segments with a JSON header: a compact JWS.
pub(crate) fn is_jwt_shape(value: &str) -> bool {
    let mut segments = value.split('.');
    let (Some(header), Some(payload), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };
    let base64url = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    header.starts_with("eyJ") && base64url(header) && base64url(payload) && base64url(signature)
}

/// Whether a Basic password is a credential Artifact Keeper itself issues.
pub(crate) fn looks_like_issued_token(password: &str) -> bool {
    is_api_token_shape(password) || is_jwt_shape(password)
}

/// Evaluate token validation state after bcrypt verification has completed.
/// Separated from the async method so all branches can be unit-tested
/// without a database.
fn check_token_validation_result(
    token_exists: bool,
    is_revoked: bool,
    hash_matches: bool,
) -> Result<()> {
    if !token_exists {
        return Err(AppError::Authentication("Invalid API token".to_string()));
    }
    if is_revoked {
        return Err(AppError::Unauthorized("Token has been revoked".to_string()));
    }
    if !hash_matches {
        return Err(AppError::Authentication("Invalid API token".to_string()));
    }
    Ok(())
}

/// A supplied value must have the shape of a generated token, since
/// `validate_api_token` refuses anything else before the lookup (#5640).
///
/// The shape alone accepts `00000000_000…0`, so the secret part must also use
/// at least [`SUPPLIED_TOKEN_MIN_DISTINCT_DIGITS`] different hex digits. A
/// random 32-digit value falls under that with probability around 1e-8, so
/// this refuses only hand-typed or patterned values, not real random ones.
pub(crate) fn validate_supplied_token(token: &str) -> Result<()> {
    if !is_api_token_shape(token) {
        return Err(AppError::Validation(
            "token must be 8 hex digits, '_' and 32 hex digits, the shape of a generated token"
                .to_string(),
        ));
    }
    let distinct = token.as_bytes()[9..]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect::<std::collections::HashSet<_>>()
        .len();
    if distinct < SUPPLIED_TOKEN_MIN_DISTINCT_DIGITS {
        return Err(AppError::Validation(
            "token secret looks hand-made (too few different hex digits); supply a random value"
                .to_string(),
        ));
    }
    Ok(())
}

/// Minimum number of different hex digits in the 32-digit secret of a
/// caller-supplied token (#5864).
pub(crate) const SUPPLIED_TOKEN_MIN_DISTINCT_DIGITS: usize = 8;

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // API-token prefix on a multibyte credential (#5525)
    // -----------------------------------------------------------------------

    /// `x:1234567é` as a Basic password lands the `é` across byte 8. The
    /// prefix lookup must answer `None` there, not panic, and must still be
    /// the plain first 8 bytes for every real token.
    #[test]
    fn api_token_prefix_refuses_a_non_boundary_byte_8_5525() {
        // The issue's credential: 7 ASCII bytes then a two-byte `é`.
        assert_eq!(AuthService::api_token_prefix("1234567é"), None);
        // Longer password with the same boundary problem.
        assert_eq!(AuthService::api_token_prefix("1234567éabcdef"), None);
        // Too short.
        assert_eq!(AuthService::api_token_prefix("1234567"), None);
        assert_eq!(AuthService::api_token_prefix(""), None);
        // Multibyte before the boundary is fine: byte 8 is a boundary.
        assert_eq!(AuthService::api_token_prefix("123456é9"), Some("123456é"));
        // A real token: `<8 hex>_<32 hex>`.
        let token = format!("0123abcd_{}", "f".repeat(32));
        assert_eq!(AuthService::api_token_prefix(&token), Some("0123abcd"));
    }

    /// #5642: classic conda's URL-token regex has no `_` in its alphabet, so a
    /// conda token channel carries the token without the separator. Restoring
    /// it must reproduce the minted token, and every other value (including a
    /// canonical token) must be left to the caller untouched.
    #[test]
    fn canonical_api_token_restores_condas_separator_less_spelling_5642() {
        let secret = "0123456789abcdef0123456789abcdef";
        // The separator-less spelling conda can carry, 40 hex digits.
        assert_eq!(
            canonical_api_token(&format!("0123abcd{secret}")),
            Some(format!("0123abcd_{secret}"))
        );
        // The canonical spelling is already canonical: no rewrite.
        assert_eq!(canonical_api_token(&format!("0123abcd_{secret}")), None);
        // Not a token: wrong length, non-hex digits, or a separator elsewhere.
        assert_eq!(canonical_api_token("0123abcd"), None);
        assert_eq!(canonical_api_token(&"f".repeat(41)), None);
        assert_eq!(canonical_api_token(&"z".repeat(40)), None);
        assert_eq!(
            canonical_api_token("0123456_0123456789abcdef0123456789abcdef"),
            None
        );
    }

    /// The real path: the credential from #5485 finding 2 used to panic in
    /// `validate_api_token` before any lookup; it is now a plain 401.
    #[tokio::test]
    async fn validate_api_token_rejects_a_multibyte_credential_5525() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let err = svc
            .validate_api_token("1234567é")
            .await
            .expect_err("a non-boundary credential is refused, not a panic");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected Authentication, got {err:?}"
        );

        let token_svc = crate::services::token_service::TokenService::new(
            pool,
            Arc::new(Config::test_config()),
        );
        let validation = token_svc.validate_token("1234567é").await;
        assert!(!validation.is_valid);
        let err = token_svc
            .has_scope("1234567é", "read")
            .await
            .expect_err("has_scope refuses the same credential");
        assert!(matches!(err, AppError::Authentication(_)), "{err:?}");
    }

    /// #5642: a token minted in the canonical `<8 hex>_<32 hex>` shape also
    /// validates with the separator removed, the spelling classic conda's
    /// URL-token regex can carry. Both spellings resolve to the same row.
    #[tokio::test]
    async fn validate_api_token_accepts_condas_separator_less_spelling_5642() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, _id) = svc
            .generate_api_token(
                user_id,
                "conda-5642",
                vec!["read:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint API token");

        let canonical = svc
            .validate_api_token(&token)
            .await
            .expect("the canonical token validates");
        let conda_spelling = format!("{}{}", &token[..8], &token[9..]);
        assert!(!conda_spelling.contains('_'));
        let via_conda = svc
            .validate_api_token(&conda_spelling)
            .await
            .expect("the separator-less token validates");
        assert_eq!(canonical.user.id, user_id);
        assert_eq!(via_conda.user.id, user_id);
    }

    /// #6215: a burst of requests carrying one valid token, larger than the
    /// auth cap, all succeed on a cold cache. Each request used to miss the
    /// cache and run its own bcrypt under `AUTH_MAX_CONCURRENCY`, so with a
    /// production-cost hash the tail of the queue waited out
    /// `AUTH_PERMIT_WAIT` and was shed with `503 at capacity`. The burst now
    /// runs one bcrypt and every request shares its result.
    ///
    /// Installs a one-slot cap; nextest's process-per-test isolation keeps
    /// the `OnceLock` (and `bcrypt_verify_counter`) private to this test.
    #[tokio::test]
    async fn burst_with_one_valid_token_beyond_the_cap_all_succeed_6215() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::sync::atomic::Ordering;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let sem = Arc::new(Semaphore::new(1));
        install_global_auth_semaphore(Some(sem.clone()));
        let installed = installed_global_auth_semaphore().expect("a cap is installed");
        assert!(
            Arc::ptr_eq(&installed, &sem),
            "another cap was installed first in this process"
        );

        let (user_id, _username) = tdh::create_user(&pool).await;
        let minter = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, token_id) = minter
            .generate_api_token(user_id, "burst-6215", vec!["read:artifacts".into()], None)
            .await
            .expect("mint API token");
        // A production-cost hash, so a burst that verified once per request
        // would queue for longer than `AUTH_PERMIT_WAIT` behind the cap.
        let slow_hash = bcrypt::hash(&token, bcrypt::DEFAULT_COST).expect("hash");
        sqlx::query("UPDATE api_tokens SET token_hash = $1 WHERE id = $2")
            .bind(&slow_hash)
            .bind(token_id)
            .execute(&pool)
            .await
            .expect("store the production-cost hash");

        // A fresh service: its token cache is cold.
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        const BURST: usize = 32;
        let before = bcrypt_verify_counter().load(Ordering::Relaxed);
        let results =
            futures::future::join_all((0..BURST).map(|_| svc.validate_api_token(&token))).await;
        let verifies = bcrypt_verify_counter().load(Ordering::Relaxed) - before;

        for (i, result) in results.into_iter().enumerate() {
            let validation = result.unwrap_or_else(|e| panic!("request {i} failed: {e:?}"));
            assert_eq!(validation.user.id, user_id);
        }
        assert_eq!(
            verifies, 1,
            "one valid token must cost one bcrypt per cache period, whatever the fan-out"
        );
        assert_eq!(sem.available_permits(), 1, "the cap is intact afterwards");
    }

    /// #6215: a refusal is shared only with the requests already waiting on
    /// the validation that produced it, and is never cached: each request
    /// still gets its own `Err` (so per-request failure accounting is
    /// unchanged), and a later attempt verifies afresh.
    #[tokio::test]
    async fn burst_with_a_wrong_secret_shares_the_refusal_but_does_not_cache_it_6215() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::sync::atomic::Ordering;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, _id) = svc
            .generate_api_token(user_id, "wrong-6215", vec!["read:artifacts".into()], None)
            .await
            .expect("mint API token");
        // Same live prefix, different secret: only bcrypt can refuse it.
        let last = if token.ends_with('0') { "1" } else { "0" };
        let wrong = format!("{}{last}", &token[..token.len() - 1]);
        assert!(is_api_token_shape(&wrong));

        let verifies = || bcrypt_verify_counter().load(Ordering::Relaxed);
        let before = verifies();
        let results =
            futures::future::join_all((0..8).map(|_| svc.validate_api_token(&wrong))).await;
        assert_eq!(
            verifies() - before,
            1,
            "the in-flight burst shares one verify"
        );
        for result in results {
            assert!(
                matches!(result, Err(AppError::Authentication(_))),
                "every request is refused on its own: {result:?}"
            );
        }

        let before = verifies();
        let again = svc.validate_api_token(&wrong).await;
        assert!(matches!(again, Err(AppError::Authentication(_))));
        assert_eq!(verifies() - before, 1, "a refusal is not cached");
        assert!(
            svc.token_flights.lock().unwrap().is_empty(),
            "finished flights are retired"
        );

        // The valid token is unaffected and validates.
        assert_eq!(
            svc.validate_api_token(&token).await.unwrap().user.id,
            user_id
        );
    }

    /// #6215 review: a request that joined a flight must not take a `Valid`
    /// verdict the leader reached before the token was revoked. The leader
    /// reads the row, the token is revoked while it is still in bcrypt, and a
    /// second request joins: it re-validates against the DB and is refused,
    /// as its own lookup would have been without the flight.
    #[tokio::test]
    async fn waiter_refuses_a_token_revoked_mid_flight_6215() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::sync::atomic::Ordering;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, token_id) = svc
            .generate_api_token(user_id, "revoke-6215", vec!["read:artifacts".into()], None)
            .await
            .expect("mint API token");
        // A production-cost hash keeps the leader in bcrypt long enough to
        // revoke and join behind it.
        let slow_hash = bcrypt::hash(&token, bcrypt::DEFAULT_COST).expect("hash");
        sqlx::query("UPDATE api_tokens SET token_hash = $1 WHERE id = $2")
            .bind(&slow_hash)
            .bind(token_id)
            .execute(&pool)
            .await
            .expect("store the production-cost hash");

        let verifies = || bcrypt_verify_counter().load(Ordering::Relaxed);
        let before = verifies();
        let leader = svc.validate_api_token(&token);
        let late = async {
            // The leader has read the row and is in bcrypt.
            while verifies() == before {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            svc.revoke_api_token(token_id, user_id)
                .await
                .expect("revoke");
            assert_eq!(
                svc.token_flights.lock().unwrap().len(),
                1,
                "the leader is still in flight, so this request joins it"
            );
            svc.validate_api_token(&token).await
        };
        let (leader_result, late_result) = tokio::join!(leader, late);

        assert!(
            leader_result.is_ok(),
            "the leader read the row before the revocation: {leader_result:?}"
        );
        // The DB lookup's revoked-row refusal, exactly what this request got
        // on main.
        assert!(
            matches!(&late_result, Err(AppError::Unauthorized(msg)) if msg.contains("revoked")),
            "a request that joined after the revocation is refused: {late_result:?}"
        );
        assert_eq!(
            verifies() - before,
            1,
            "the re-validation refuses the revoked row before bcrypt"
        );
    }

    /// #6215 review: the checks a waiter applies to a shared `Valid` verdict
    /// are the cache path's: revocation, user invalidation after the leader
    /// started, and expiry.
    #[test]
    fn shared_validation_staleness_mirrors_the_cache_checks_6215() {
        let validation = |expires_at| ApiTokenValidation {
            user: make_test_user(),
            scopes: vec!["read:artifacts".to_string()],
            allowed_repo_ids: AccessScope::from(None::<Vec<Uuid>>),
            expires_at,
            token_id: uuid::Uuid::nil(),
        };

        let fresh = validation(None);
        let started = Instant::now();
        assert!(!shared_validation_is_stale(&fresh, Uuid::new_v4(), started));

        let revoked_id = Uuid::new_v4();
        mark_api_token_revoked(revoked_id);
        assert!(shared_validation_is_stale(&fresh, revoked_id, started));

        let deactivated = validation(None);
        let started = Instant::now();
        invalidate_user_token_cache_entries(deactivated.user.id);
        assert!(shared_validation_is_stale(
            &deactivated,
            Uuid::new_v4(),
            started
        ));

        let expired = validation(Some(Utc::now() - Duration::seconds(1)));
        assert!(shared_validation_is_stale(
            &expired,
            Uuid::new_v4(),
            Instant::now()
        ));
        let unexpired = validation(Some(Utc::now() + Duration::hours(1)));
        assert!(!shared_validation_is_stale(
            &unexpired,
            Uuid::new_v4(),
            Instant::now()
        ));
    }

    /// #6215 review: when the leader fails with an error that is not a
    /// verdict on the token (here a `503` from a saturated auth cap), the
    /// requests that waited on it validate in parallel, as without the flight,
    /// instead of taking the lock one by one and each waiting out
    /// `AUTH_PERMIT_WAIT` in turn.
    ///
    /// Installs a one-slot cap; nextest's process-per-test isolation keeps
    /// the `OnceLock` private to this test.
    #[tokio::test]
    async fn waiters_bypass_a_leader_shed_by_the_cap_in_parallel_6215() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let sem = Arc::new(Semaphore::new(1));
        install_global_auth_semaphore(Some(sem.clone()));
        let installed = installed_global_auth_semaphore().expect("a cap is installed");
        assert!(
            Arc::ptr_eq(&installed, &sem),
            "another cap was installed first in this process"
        );

        let (user_id, _username) = tdh::create_user(&pool).await;
        let minter = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, _id) = minter
            .generate_api_token(user_id, "bypass-6215", vec!["read:artifacts".into()], None)
            .await
            .expect("mint API token");

        // Saturate the cap for the whole burst.
        let held = sem.clone().acquire_owned().await.expect("permit");
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        const BURST: usize = 9;
        let t0 = Instant::now();
        let results =
            futures::future::join_all((0..BURST).map(|_| svc.validate_api_token(&token))).await;
        let elapsed = t0.elapsed();
        drop(held);

        for result in results {
            assert!(
                matches!(result, Err(AppError::ServiceUnavailable(_))),
                "every request is shed by the saturated cap: {result:?}"
            );
        }
        // The leader waits out one permit-wait, then the waiters wait out
        // theirs side by side: two waits, where queueing one by one took
        // BURST of them.
        assert!(
            elapsed < AUTH_PERMIT_WAIT * 3,
            "waiters behind a failed leader must not serialize: {elapsed:?}"
        );
        assert!(
            svc.token_flights.lock().unwrap().is_empty(),
            "the bypassed flight is retired"
        );
    }

    // -----------------------------------------------------------------------
    // last_login_at write throttling (#2107)
    //
    // These DB-backed tests no-op cleanly when DATABASE_URL is unset. CI
    // provisions Postgres + migrations before `cargo test --lib`, so they run
    // for real there.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_password_login_throttles_last_login_but_always_resets_lockout() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));

        let id = Uuid::new_v4();
        let username = format!("throttle_pw_{id}");
        let password = "Correct!Horse9Battery";
        let hash = AuthService::hash_password(password).await.unwrap();
        sqlx::query!(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, is_active, is_admin) \
             VALUES ($1, $2, $3, $4, 'local', true, false)",
            id,
            username,
            format!("{username}@example.com"),
            hash
        )
        .execute(&pool)
        .await
        .unwrap();

        // (1) First successful login records last_login_at.
        svc.authenticate(&username, password).await.unwrap();
        let t1: Option<DateTime<Utc>> =
            sqlx::query_scalar!("SELECT last_login_at FROM users WHERE id = $1", id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(t1.is_some(), "first login must set last_login_at");

        // (2) A second login inside the 5-minute window does NOT advance it.
        svc.authenticate(&username, password).await.unwrap();
        let t2: Option<DateTime<Utc>> =
            sqlx::query_scalar!("SELECT last_login_at FROM users WHERE id = $1", id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(t1, t2, "last_login_at must not advance within 5 minutes");

        // (3) SECURITY: even inside the throttle window, a valid login MUST
        // still clear lockout counters, or a user stays locked after logging
        // in with the correct password.
        sqlx::query!(
            "UPDATE users \
             SET failed_login_attempts = 3, \
                 locked_until = NOW() + INTERVAL '10 minutes', \
                 last_failed_login_at = NOW() \
             WHERE id = $1",
            id
        )
        .execute(&pool)
        .await
        .unwrap();

        svc.authenticate(&username, password).await.unwrap();
        let row = sqlx::query!(
            "SELECT failed_login_attempts, locked_until, last_failed_login_at, last_login_at \
             FROM users WHERE id = $1",
            id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row.failed_login_attempts, 0,
            "lockout counter must reset on valid login even within throttle window"
        );
        assert!(row.locked_until.is_none(), "locked_until must clear");
        assert!(
            row.last_failed_login_at.is_none(),
            "last_failed_login_at must clear"
        );
        assert_eq!(
            row.last_login_at, t1,
            "last_login_at still throttled inside the window"
        );

        sqlx::query!("DELETE FROM users WHERE id = $1", id)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_password_hashing() {
        let password = "test_password_123";
        let hash = AuthService::hash_password(password).await.unwrap();
        assert!(AuthService::verify_password(password, &hash).await.unwrap());
        assert!(!AuthService::verify_password("wrong_password", &hash)
            .await
            .unwrap());
    }

    // -----------------------------------------------------------------------
    // Password hashing edge cases
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_password_hashing_empty_string() {
        let hash = AuthService::hash_password("").await.unwrap();
        assert!(AuthService::verify_password("", &hash).await.unwrap());
        assert!(!AuthService::verify_password("non-empty", &hash)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_password_hashing_unicode() {
        let password = "\u{1F600}password\u{00E9}\u{00FC}";
        let hash = AuthService::hash_password(password).await.unwrap();
        assert!(AuthService::verify_password(password, &hash).await.unwrap());
    }

    #[tokio::test]
    async fn test_password_hashing_long_password() {
        // bcrypt typically truncates at 72 bytes; verify the function works
        let password = "a".repeat(100);
        let hash = AuthService::hash_password(&password).await.unwrap();
        assert!(AuthService::verify_password(&password, &hash)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_password_hash_different_each_time() {
        let password = "same_password";
        let hash1 = AuthService::hash_password(password).await.unwrap();
        let hash2 = AuthService::hash_password(password).await.unwrap();
        // bcrypt uses random salts, so hashes should differ
        assert_ne!(hash1, hash2);
        // But both should verify correctly
        assert!(AuthService::verify_password(password, &hash1)
            .await
            .unwrap());
        assert!(AuthService::verify_password(password, &hash2)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_verify_password_invalid_hash() {
        // An invalid bcrypt hash should return an error, not panic
        let result = AuthService::verify_password("password", "not-a-valid-hash").await;
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Global bcrypt-bound auth-concurrency cap (#991, #1088)
    // -----------------------------------------------------------------------
    //
    // The pure `try_acquire_permit_from` helper is what `verify_password` /
    // `hash_password` delegate to once they have resolved the global cell.
    // Exercising it directly avoids the test-binary OnceLock contention that
    // would otherwise make these regression assertions order-dependent.

    #[test]
    fn test_acquire_permit_returns_none_when_no_cap_installed() {
        // The legacy "uncapped" mode must not surface as a 503.
        assert!(try_acquire_permit_from(None)
            .expect("must succeed")
            .is_none());
    }

    #[test]
    fn test_acquire_permit_returns_some_when_slot_available() {
        let sem = Arc::new(Semaphore::new(2));
        let permit = try_acquire_permit_from(Some(&sem)).expect("must succeed");
        assert!(permit.is_some(), "expected a permit when slot is free");
    }

    #[test]
    fn test_acquire_permit_sheds_to_503_when_saturated() {
        // This is the regression that the original PR was missing: the cap
        // is now enforced at the bcrypt chokepoint, so EVERY bcrypt path
        // (login, validate_api_token, basic-auth fallback) participates
        // in the shed. When the cap is saturated, the helper must surface
        // `ServiceUnavailable`, which `IntoResponse` maps to 503 +
        // `Retry-After: 1`.
        let sem = Arc::new(Semaphore::new(1));
        let _held = sem
            .clone()
            .try_acquire_owned()
            .expect("first permit must succeed");
        match try_acquire_permit_from(Some(&sem)) {
            Err(AppError::ServiceUnavailable(_)) => {}
            other => panic!("expected ServiceUnavailable, got {:?}", other),
        }
    }

    #[test]
    fn test_acquire_permit_releases_on_permit_drop() {
        let sem = Arc::new(Semaphore::new(1));
        {
            let _p = try_acquire_permit_from(Some(&sem))
                .expect("must succeed")
                .expect("must yield a permit");
            // While `_p` is alive, the second acquire sheds.
            assert!(matches!(
                try_acquire_permit_from(Some(&sem)),
                Err(AppError::ServiceUnavailable(_))
            ));
        }
        // After drop, the permit is back in the pool and the next acquire
        // succeeds. This guarantees no permit leaks on bcrypt panic / error.
        assert!(try_acquire_permit_from(Some(&sem))
            .expect("must succeed")
            .is_some());
    }

    // -----------------------------------------------------------------------
    // #1437 / #1442: bounded-wait permit acquisition. The fast path must
    // not yield, the queued path must drain when a slot frees, and the
    // shed path must surface 503 after the wait elapses. Together these
    // turn a burst of N basic-auth requests at cap=K into K-by-K drain
    // instead of `N - K` instant 503 failures, which was the dominant
    // failure shape in the stress-tests behind #1437.
    // -----------------------------------------------------------------------

    /// #5485: cancelling a request mid-bcrypt must not hand its permit back
    /// while the blocking verify is still running. Before the fix the permit
    /// lived in the async frame, so dropping the future released it at once
    /// and `AUTH_MAX_CONCURRENCY` stopped bounding the bcrypt work in flight.
    ///
    /// Installs a one-slot cap; nextest's process-per-test isolation keeps
    /// the `OnceLock` private to this test.
    #[tokio::test]
    async fn cancelled_verify_holds_its_permit_until_bcrypt_ends_5485() {
        let sem = Arc::new(Semaphore::new(1));
        install_global_auth_semaphore(Some(sem.clone()));
        let installed = installed_global_auth_semaphore().expect("a cap is installed");
        assert!(
            Arc::ptr_eq(&installed, &sem),
            "another cap was installed first in this process"
        );
        // A production-cost hash (hundreds of ms of bcrypt), computed here
        // without a permit, so the verify is certainly still running when the
        // future is dropped a few milliseconds after it started.
        let slow_hash = bcrypt::hash("the-real-password", 12).expect("hash");

        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(5),
            AuthService::verify_password("a-wrong-guess", &slow_hash),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "the verify must still be running at 5 ms"
        );
        assert_eq!(
            sem.available_permits(),
            0,
            "the cancelled verify's bcrypt is still running, so its permit must still be held"
        );

        // The permit comes back once the detached bcrypt finishes.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while sem.available_permits() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the permit was never released after the blocking verify ended"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(sem.available_permits(), 1);

        // And a normal, uncancelled verify still releases it on completion.
        let fast_hash = bcrypt::hash("pw", 4).expect("hash");
        assert!(AuthService::verify_password("pw", &fast_hash)
            .await
            .expect("verify"));
        assert_eq!(sem.available_permits(), 1);
    }

    #[tokio::test]
    async fn test_acquire_permit_fast_path_does_not_wait() {
        let sem = Arc::new(Semaphore::new(2));
        let started = std::time::Instant::now();
        let permit = acquire_permit_from(Some(&sem), std::time::Duration::from_secs(60))
            .await
            .expect("must succeed");
        assert!(permit.is_some());
        // Free slot -> immediate success. 50 ms is generous and accounts
        // for runner jitter.
        assert!(
            started.elapsed() < std::time::Duration::from_millis(50),
            "fast path should not wait, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn test_acquire_permit_waits_for_held_slot_to_free() {
        let sem = Arc::new(Semaphore::new(1));
        let held = sem
            .clone()
            .try_acquire_owned()
            .expect("first slot must succeed");

        // Release the held permit shortly after a queued acquire starts,
        // mimicking a bcrypt verify finishing.
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(held);
        });

        let started = std::time::Instant::now();
        let permit = acquire_permit_from(Some(&sem), std::time::Duration::from_secs(5))
            .await
            .expect("queued acquire must succeed before timeout");
        assert!(permit.is_some());
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(40),
            "should have waited for releaser, elapsed {:?}",
            started.elapsed()
        );
        releaser.await.unwrap();
    }

    #[tokio::test]
    async fn test_acquire_permit_sheds_after_wait_elapses() {
        let sem = Arc::new(Semaphore::new(1));
        let _held = sem
            .clone()
            .try_acquire_owned()
            .expect("first slot must succeed");

        // Nobody will release the permit -> the wait elapses and we shed.
        let result = acquire_permit_from(Some(&sem), std::time::Duration::from_millis(80)).await;
        match result {
            Err(AppError::ServiceUnavailable(_)) => {}
            other => panic!("expected ServiceUnavailable after wait, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_acquire_permit_no_cap_short_circuits() {
        // When the operator opts out (auth_max_concurrency=0), the helper
        // must not block or shed - it returns `None` immediately so bcrypt
        // runs uncapped (legacy behaviour). This preserves the test-binary
        // semantics that #1200 was careful to keep working.
        let started = std::time::Instant::now();
        let permit = acquire_permit_from(None, std::time::Duration::from_secs(60))
            .await
            .expect("must succeed");
        assert!(permit.is_none());
        assert!(started.elapsed() < std::time::Duration::from_millis(50));
    }

    #[tokio::test]
    async fn test_acquire_permit_burst_drains_at_cap() {
        // The end-to-end shape #1437 / #1442 was filed against: 50
        // concurrent acquires at cap=8 must all complete (none shed)
        // when each holder releases promptly. This is the contract that
        // turns flat-line-at-8 stress tests into clean drains.
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sem = Arc::new(Semaphore::new(8));
        let succeeded = Arc::new(AtomicUsize::new(0));
        let shed = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(50);
        for _ in 0..50 {
            let sem = sem.clone();
            let succeeded = succeeded.clone();
            let shed = shed.clone();
            handles.push(tokio::spawn(async move {
                match acquire_permit_from(Some(&sem), std::time::Duration::from_secs(3)).await {
                    Ok(Some(_permit)) => {
                        // Simulate a 30 ms bcrypt verify before releasing.
                        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                        succeeded.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(None) => {
                        // Should not happen with a cap installed.
                        panic!("unexpected None permit with cap installed");
                    }
                    Err(_) => {
                        shed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let ok = succeeded.load(Ordering::Relaxed);
        let bad = shed.load(Ordering::Relaxed);
        // At 50 requests with cap=8 and ~30 ms per slot, the entire burst
        // completes in ~50 * 30 / 8 ≈ 190 ms, well under the 3 s shed
        // boundary. Before this fix the same shape produced 50 - 8 = 42
        // 503 failures (one permit at a time, no queue). We allow up to 5
        // sheds for scheduler jitter on slow runners but the dominant
        // outcome must be ~all succeed.
        assert!(
            ok >= 45,
            "expected at least 45/50 to succeed, got {ok} ok, {bad} shed"
        );
    }

    // -----------------------------------------------------------------------
    // Token generation & validation (no DB needed)
    // -----------------------------------------------------------------------

    fn make_test_config() -> Arc<Config> {
        Arc::new(Config {
            scan_worker_enabled: true,
            scan_queue_enabled: false,
            scan_worker_concurrency: None,
            scan_worker_trivy_adapter_url: None,
            scan_rescan_max_per_day: 0,
            database_url: "postgresql://unused".to_string(),
            bind_address: "0.0.0.0:8080".to_string(),
            log_level: "info".to_string(),
            storage_backend: "filesystem".to_string(),
            environment: "development".to_string(),
            storage_path: "/tmp/test".to_string(),
            s3_bucket: None,
            backup_s3_bucket: None,
            gcs_bucket: None,
            s3_region: None,
            s3_endpoint: None,
            jwt_secret: "super-secret-test-key-for-unit-tests-minimum-length".to_string(),
            signature_expiry_seconds: 604_800,
            signing_key_rotation_overlap_secs: 1_209_600,
            signing_auto_migrate_legacy_keys: false,
            jwt_expiration_secs: 86400,
            jwt_access_token_expiry_minutes: 30,
            jwt_refresh_token_expiry_days: 7,
            oidc_issuer: None,
            oidc_client_id: None,
            oidc_client_secret: None,
            ldap_url: None,
            ldap_base_dn: None,
            trivy_url: None,
            trivy_adapter_url: None,
            incus_scanner_enabled: true,
            trivy_ignore_embedded_pom_declarations: false,
            openscap_url: None,
            openscap_profile: "standard".to_string(),
            opensearch_url: None,
            opensearch_username: None,
            opensearch_password: None,
            opensearch_allow_invalid_certs: false,
            opensearch_index_prefix: String::new(),
            scan_workspace_path: "/tmp".to_string(),
            demo_mode: false,
            guest_access_enabled: true,
            guest_access_env_pinned: false,
            expose_detailed_health: false,
            readyz_require_search: false,
            setup_password_hint: None,
            grpc_reflection_enabled: false,
            swagger_enabled: false,
            plugins_enabled: true,
            terraform_default_repo: None,
            plugins_require_signed: true,
            plugins_require_signed_manifest: false,
            plugins_trusted_pubkey: None,
            conda_attestation_require_verified: true,
            conda_attestation_issuers: Vec::new(),
            conda_attestation_identities: Vec::new(),
            conda_attestation_public_keys: Vec::new(),
            peer_instance_name: "test".to_string(),
            peer_public_endpoint: "http://localhost:8080".to_string(),
            peer_api_key: "test-key".to_string(),
            dependency_track_url: None,
            dependency_track_enabled: false,
            otel_exporter_otlp_endpoint: None,
            otel_service_name: "test".to_string(),
            gc_trash_retention_days: 0,
            gc_schedule: "0 0 * * * *".to_string(),
            storage_stats_schedule: "0 0 */4 * * *".to_string(),
            blob_gc_enabled: false,
            maven_flat_gc_enabled: false,
            blob_gc_sweep_grace_secs: 3600,
            blob_gc_min_age_secs: crate::services::storage_gc_service::MIN_BLOB_AGE_SECS,
            lifecycle_check_interval_secs: 60,
            stuck_scan_threshold_secs: 1800,
            stuck_scan_check_interval_secs: 600,
            stuck_scan_reap_limit: 1000,
            max_upload_size_bytes: 10_737_418_240,
            quotas: Default::default(),
            allow_local_admin_login: false,
            sso_disable_admin_break_glass: false,
            oidc_silent_sso_enabled: true,
            device_auth: Default::default(),
            proxy_upstream: Default::default(),
            totp_policy: None,
            api_token_expiry_policy: None,
            metrics_port: None,
            grpc_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
            metrics_bind_ip: crate::config::DEFAULT_LISTENER_BIND_IP,
            database_max_connections: 20,
            database_min_connections: 5,
            database_acquire_timeout_secs: 30,
            database_request_acquire_wait_ms: None,
            database_probe_connections: 1,
            database_request_concurrency: None,
            database_request_credentialed_reserve_percent: 25,
            database_request_client_share_percent: 25,
            database_idle_timeout_secs: 600,
            database_max_lifetime_secs: 1800,
            database_tcp_keepalives: true,
            auth_max_concurrency: TEST_AUTH_MAX_CONCURRENCY,
            global_max_concurrency: 512,
            global_request_timeout_secs: 120,
            proxy_scan_queue_wait_secs: 60,
            http_header_read_timeout_secs: 10,
            http_keep_alive_timeout_secs: 75,
            http_listen_backlog: 0,
            upload_progress_window_secs: 60,
            upload_min_progress_bytes: 16 * 1024,
            upload_max_in_flight_per_principal: 64,
            rate_limit_enabled: true,
            rate_limit_auth_per_window: 120,
            rate_limit_sso_per_window: 120,
            rate_limit_api_per_window: 5000,
            rate_limit_registry_per_window: 100000,
            rate_limit_registry_per_ip_per_window: 50000,
            rate_limit_search_per_window: 300,
            rate_limit_presign_per_window: 30,

            rate_limit_login_global_per_window: 8192,
            rate_limit_login_per_window: 10,
            rate_limit_login_window_secs: 900,
            rate_limit_login_failed_per_ip_per_window: 30,
            rate_limit_login_failed_per_ip_window_secs: 300,
            rate_limit_password_change_per_window: 5,
            rate_limit_password_change_window_secs: 900,
            rate_limit_window_secs: 60,
            rate_limit_exempt_usernames: Vec::new(),
            rate_limit_exempt_service_accounts: false,
            rate_limit_trusted_cidrs: Vec::new(),
            rate_limit_trusted_proxy_cidrs: Vec::new(),
            xff_trusted_for_authz: false,
            account_lockout_threshold: 5,
            account_lockout_duration_minutes: 30,
            quarantine_enabled: false,
            quarantine_duration_minutes: 60,
            password_history_count: 0,
            password_expiry_days: 0,
            password_expiry_warning_days: vec![1, 7, 14],
            password_expiry_check_interval_secs: 3600,
            password_min_length: 8,
            password_max_length: 128,
            password_require_uppercase: false,
            password_require_lowercase: false,
            password_require_digit: false,
            password_require_special: false,
            password_min_strength: 0,
            presigned_downloads_enabled: false,
            presigned_download_expiry_secs: 300,
            download_verify_checksums: true,
            oci_presign_repair_check_interval_secs: 24 * 60 * 60,
            storage_scrub_interval_secs: 0,
            storage_scrub_max_objects: 500,
            storage_scrub_max_bytes: 2 << 30,
            proxy_singleflight_advisory_locks_enabled: false,
            proxy_singleflight_lock_poll_interval_ms: 200,
            proxy_singleflight_lock_wait_timeout_secs: 65,
            proxy_stale_if_error_grace_secs:
                crate::services::cache_classifier::STALE_IF_ERROR_GRACE_SECS,
            audit_upstream_fetches: Default::default(),
            oci_virtual_negative_cache_ttl_ms:
                crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            npm_virtual_negative_cache_ttl_ms:
                crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
            oci_virtual_negative_cache_max_entries:
                crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            npm_virtual_negative_cache_max_entries:
                crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
            smtp_host: None,
            smtp_port: 587,
            smtp_username: None,
            smtp_password: None,
            smtp_from_address: "noreply@artifact-keeper.local".to_string(),
            smtp_tls_mode: "starttls".to_string(),
            smtp_tls_ca_cert: None,
            smtp_tls_ca_cert_source: None,
            smtp_tls_skip_verify: false,
            npm_packument_cache_enabled: true,
            npm_packument_cache_fresh_ttl_secs: 300,
            npm_packument_cache_stale_max_secs: 86_400,
            npm_packument_cache_redis_url: None,
            npm_attestation_negative_cache_enabled: true,
            npm_attestation_negative_cache_ttl_secs: 86_400,
            npm_upstream_feed_enabled: false,
            upstream_jobs_paused: false,
            npm_upstream_feed_url: crate::services::upstream_feed::NPM_REPLICATION_FEED_DEFAULT_URL
                .into(),
            scan_token_ttl_seconds: 300,
        })
    }

    fn make_test_user() -> User {
        User {
            id: Uuid::new_v4(),
            username: "testuser".to_string(),
            email: "test@example.com".to_string(),
            password_hash: None,
            auth_provider: AuthProvider::Local,
            external_id: None,
            display_name: Some("Test User".to_string()),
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
            password_changed_at: Utc::now(),
            last_login_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// Pins the `ApiTokenValidation.allowed_repo_ids` ctor boundary
    /// (`AccessScope::from` on the resolved `Option<Vec<Uuid>>` local in
    /// `validate_api_token`) to today's authorization semantics: unscoped
    /// tokens reach every repo, allowlisted tokens reach only their repos, and
    /// an empty allowlist denies everything (never falls open).
    #[test]
    fn test_api_token_validation_scope_ctor_preserves_semantics() {
        let repo_a = Uuid::new_v4();
        let repo_b = Uuid::new_v4();

        // 1. Unrestricted (no join rows / empty selector -> None -> Admin):
        //    reaches all repos.
        let unrestricted = ApiTokenValidation {
            user: make_test_user(),
            scopes: vec!["*".to_string()],
            allowed_repo_ids: AccessScope::from(None::<Vec<Uuid>>),
            expires_at: None,
            token_id: uuid::Uuid::nil(),
        };
        assert_eq!(unrestricted.allowed_repo_ids, AccessScope::Admin);
        assert!(unrestricted.allowed_repo_ids.grants(repo_a));
        assert!(unrestricted.allowed_repo_ids.grants(repo_b));

        // 2. Allowlist (N join rows -> Some(ids) -> Restricted(ids)): reaches
        //    only its repos.
        let restricted = ApiTokenValidation {
            user: make_test_user(),
            scopes: vec!["read:artifacts".to_string()],
            allowed_repo_ids: AccessScope::from(Some(vec![repo_a])),
            expires_at: None,
            token_id: uuid::Uuid::nil(),
        };
        assert_eq!(
            restricted.allowed_repo_ids,
            AccessScope::Restricted(vec![repo_a])
        );
        assert!(restricted.allowed_repo_ids.grants(repo_a));
        assert!(!restricted.allowed_repo_ids.grants(repo_b));

        // 3. Empty scope (selector resolves to zero ids -> Some(vec![]) ->
        //    Restricted(vec![])): deny-by-default, reaches nothing.
        let empty = ApiTokenValidation {
            user: make_test_user(),
            scopes: vec!["read:artifacts".to_string()],
            allowed_repo_ids: AccessScope::from(Some(Vec::<Uuid>::new())),
            expires_at: None,
            token_id: uuid::Uuid::nil(),
        };
        assert_eq!(empty.allowed_repo_ids, AccessScope::Restricted(vec![]));
        assert!(!empty.allowed_repo_ids.grants(repo_a));
        assert!(!empty.allowed_repo_ids.grants(repo_b));
    }

    /// A change of `users.is_admin` is broadcast on the cache-invalidation
    /// channel, whoever writes it, so every replica drops the user's cached
    /// API-token validations. Before migration 472 only deactivation and
    /// delete were, and a demoted admin's API tokens stayed admin on the other
    /// replicas for the cache lifetime.
    #[tokio::test]
    async fn admin_change_is_broadcast_for_api_token_caches() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let mut listener = sqlx::postgres::PgListener::connect_with(&pool)
            .await
            .expect("listener");
        listener
            .listen("ak_cache_invalidation_v1")
            .await
            .expect("listen");
        async fn heard(
            listener: &mut sqlx::postgres::PgListener,
            user_id: Uuid,
            wait_ms: u64,
        ) -> bool {
            let needle = user_id.to_string();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
            while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, listener.recv()).await {
                if n.payload().contains(&needle)
                    && n.payload().contains("user_api_tokens_invalidated")
                {
                    return true;
                }
            }
            false
        }
        let set_admin = |value: bool| {
            let pool = pool.clone();
            async move {
                sqlx::query("UPDATE users SET is_admin = $2, updated_at = NOW() WHERE id = $1")
                    .bind(user_id)
                    .bind(value)
                    .execute(&pool)
                    .await
                    .expect("update is_admin");
            }
        };

        set_admin(true).await;
        let promoted = heard(&mut listener, user_id, 3000).await;
        set_admin(false).await;
        let demoted = heard(&mut listener, user_id, 3000).await;
        // Re-applying the same value is not a change and stays silent.
        set_admin(false).await;
        let unchanged = heard(&mut listener, user_id, 300).await;

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        assert!(promoted, "a promotion must be broadcast");
        assert!(demoted, "a demotion must be broadcast");
        assert!(!unchanged, "an unchanged is_admin must not be broadcast");
    }

    /// A selector token loses a repository as soon as the repository stops
    /// matching, also when its validation is cached: after a label is removed
    /// and after a rename. A repository that still matches stays reachable.
    #[tokio::test]
    async fn cached_selector_token_follows_labels_and_keys() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let (repo_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (other_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let tag = format!("sel-{}", Uuid::new_v4().simple());
        for id in [repo_id, other_id] {
            sqlx::query(
                "INSERT INTO repository_labels (repository_id, label_key, label_value) \
                 VALUES ($1, $2, 'a')",
            )
            .bind(id)
            .bind(&tag)
            .execute(&pool)
            .await
            .expect("label the repository");
            sqlx::query("UPDATE repositories SET key = $2 || '-' || id::text WHERE id = $1")
                .bind(id)
                .bind(&tag)
                .execute(&pool)
                .await
                .expect("give the repository a matching key");
        }

        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let mut seen = Vec::new();
        for (change, selector) in [
            (
                "DELETE FROM repository_labels WHERE repository_id = $1",
                serde_json::json!({ "match_labels": { tag.clone(): "a" } }),
            ),
            (
                "UPDATE repositories SET key = 'renamed-' || id::text WHERE id = $1",
                serde_json::json!({ "match_pattern": format!("{tag}-*") }),
            ),
        ] {
            let (token, token_id) = svc
                .generate_api_token(
                    user_id,
                    "selector",
                    vec!["read:artifacts".to_string()],
                    None,
                )
                .await
                .expect("mint API token");
            sqlx::query("UPDATE api_tokens SET repo_selector = $2 WHERE id = $1")
                .bind(token_id)
                .bind(&selector)
                .execute(&pool)
                .await
                .expect("store the selector");
            let before = svc.validate_api_token(&token).await.expect("validates");
            sqlx::query(change)
                .bind(repo_id)
                .execute(&pool)
                .await
                .expect("change the repository");
            let after = svc.validate_api_token(&token).await.expect("validates");
            seen.push((change, before.allowed_repo_ids, after.allowed_repo_ids));
        }
        tdh::cleanup(&pool, other_id, user_id).await;
        tdh::cleanup(&pool, repo_id, user_id).await;

        for (change, before, after) in seen {
            let sorted = |scope: &AccessScope| match scope {
                AccessScope::Restricted(ids) => {
                    let mut ids = ids.clone();
                    ids.sort();
                    ids
                }
                other => panic!("{change}: a selector token must be restricted, got {other:?}"),
            };
            let mut both = vec![repo_id, other_id];
            both.sort();
            assert_eq!(sorted(&before), both, "control: both match ({change})");
            assert_eq!(sorted(&after), vec![other_id], "{change}");
        }
    }

    /// A demotion reaches API tokens already cached as admin, through each of
    /// the ways it arrives: the cross-replica notification (modelled by the
    /// listener's call), and an SSO role sync on the same replica.
    #[tokio::test]
    async fn demoted_admin_api_token_is_not_served_from_cache() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let promote = || async {
            sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("promote");
            invalidate_user_token_cache_entries(user_id);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, _token_id) = svc
            .generate_api_token(user_id, "demotion", vec!["admin".to_string()], None)
            .await
            .expect("mint API token");

        // 1) A validation that read the user before the demotion committed,
        //    followed by the invalidation that arrives after the commit.
        promote().await;
        let racing = svc.validate_api_token(&token).await.expect("validates");
        assert!(racing.user.is_admin, "premise: cached as admin");
        sqlx::query("UPDATE users SET is_admin = false WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("demote");
        invalidate_user_token_cache_entries(user_id);
        let after_notify = svc.validate_api_token(&token).await.expect("validates");

        // 2) SSO role sync demotes on this replica.
        promote().await;
        let cached = svc.validate_api_token(&token).await.expect("validates");
        assert!(cached.user.is_admin, "premise: cached as admin");
        svc.apply_role_mapping(
            user_id,
            &RoleMapping {
                is_admin: Some(false),
                roles: vec![],
            },
        )
        .await
        .expect("role sync");
        let after_role_sync = svc.validate_api_token(&token).await.expect("validates");

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        assert!(
            !after_notify.user.is_admin,
            "the demoted user stays active, so the token still validates, without admin"
        );
        assert!(
            !after_role_sync.user.is_admin,
            "an SSO demotion must drop the cached admin validation"
        );
    }

    /// An entry dated at or before the user's last invalidation is not an
    /// error: the token is validated against the database again. A user who
    /// was only demoted (or whose update failed after the pre-mark) keeps
    /// working; a deactivated one is refused by the query itself.
    #[tokio::test]
    async fn invalidated_cache_entry_falls_back_to_the_database() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, _token_id) = svc
            .generate_api_token(
                user_id,
                "fallback",
                vec!["read:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint API token");
        svc.validate_api_token(&token).await.expect("cached");
        // Date the invalidation after the entry without dropping the entry,
        // which is what a validation in flight during the change leaves.
        if let Ok(mut map) = api_token_user_invalidation_map().write() {
            map.insert(user_id, Instant::now());
        }
        let still_active = svc.validate_api_token(&token).await;

        sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("deactivate");
        if let Ok(mut map) = api_token_user_invalidation_map().write() {
            map.insert(user_id, Instant::now());
        }
        let deactivated = svc.validate_api_token(&token).await;

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        assert!(
            still_active.is_ok(),
            "an active user is re-validated, not refused"
        );
        assert!(deactivated.is_err(), "a deactivated user is refused");
    }

    /// A federated sign-in marks the user's cached API tokens only when it
    /// changed `is_admin`: not for a new account, and not when the provider
    /// repeats the value the account already has.
    #[test]
    fn federated_sign_in_marks_only_a_change_of_admin() {
        assert!(federated_sign_in_changed_admin(Some(true), false));
        assert!(federated_sign_in_changed_admin(Some(false), true));
        assert!(!federated_sign_in_changed_admin(Some(true), true));
        assert!(!federated_sign_in_changed_admin(Some(false), false));
        assert!(!federated_sign_in_changed_admin(None, true));
        assert!(!federated_sign_in_changed_admin(None, false));
    }

    /// #4228: deleting repositories must only ever NARROW a restricted
    /// token, never widen it. `api_token_repositories.repo_id` is
    /// `ON DELETE CASCADE`; before the restriction marker, a token whose
    /// rows all cascaded away looked exactly like a never-restricted token
    /// and became unrestricted.
    ///
    /// DB-backed; no-op when DATABASE_URL is unset (CI seeds Postgres).
    #[tokio::test]
    async fn test_deleted_repositories_never_widen_a_restricted_token() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let (repo_a, _ka, _pa) = tdh::create_repo(&pool, "local", "generic").await;
        let (repo_b, _kb, _pb) = tdh::create_repo(&pool, "local", "generic").await;

        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, token_id) = svc
            .generate_api_token(
                user_id,
                "scoped-4228",
                vec!["read:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint API token");

        // Pin the token to both repositories through the same join-table
        // store the repo-token and service-account mint paths write.
        for repo in [repo_a, repo_b] {
            sqlx::query("INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)")
                .bind(token_id)
                .bind(repo)
                .execute(&pool)
                .await
                .expect("pin token to repo");
        }

        // The trigger must have stamped the restriction marker at pin time.
        let marked: bool =
            sqlx::query_scalar("SELECT repository_restricted FROM api_tokens WHERE id = $1")
                .bind(token_id)
                .fetch_one(&pool)
                .await
                .expect("read restriction marker");
        assert!(marked, "pinning rows must mark the token restricted");

        // A fresh service per validation: `validate_api_token` caches per
        // instance, and the point here is what the STORED state resolves to.
        let fresh = || AuthService::new(pool.clone(), Arc::new(Config::test_config()));

        // The allow-list query has no ORDER BY, so compare as sets.
        let sorted = |scope: &AccessScope| match scope {
            AccessScope::Restricted(ids) => {
                let mut ids = ids.clone();
                ids.sort();
                Some(ids)
            }
            AccessScope::Admin => None,
        };
        let v = fresh().validate_api_token(&token).await.expect("validates");
        let mut expected = vec![repo_a, repo_b];
        expected.sort();
        assert_eq!(sorted(&v.allowed_repo_ids), Some(expected));

        // Deleting ONE repository narrows the token to the survivor...
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_a)
            .execute(&pool)
            .await
            .expect("delete repo A");
        let v = fresh().validate_api_token(&token).await.expect("validates");
        assert_eq!(
            v.allowed_repo_ids,
            AccessScope::Restricted(vec![repo_b]),
            "deleting one repository must narrow the token to the survivor"
        );

        // ...and deleting the LAST one denies everything. This is the
        // regression pin: pre-fix this came back `AccessScope::Admin`.
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_b)
            .execute(&pool)
            .await
            .expect("delete repo B");
        let v = fresh().validate_api_token(&token).await.expect("validates");
        assert_eq!(
            v.allowed_repo_ids,
            AccessScope::Restricted(vec![]),
            "a restricted token whose repositories were all deleted must deny every repository"
        );
        assert!(!v.allowed_repo_ids.grants(Uuid::new_v4()));

        // Control: a never-restricted token (no join rows ever) stays
        // unrestricted -- the marker is what tells the two empty-row cases
        // apart.
        let (open_token, open_id) = svc
            .generate_api_token(
                user_id,
                "unscoped-4228",
                vec!["read:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint unscoped token");
        let v = fresh()
            .validate_api_token(&open_token)
            .await
            .expect("validates");
        assert_eq!(
            v.allowed_repo_ids,
            AccessScope::Admin,
            "a token that never had join rows must stay unrestricted"
        );

        // Cleanup: tokens cascade away with the user; repos are gone.
        sqlx::query("DELETE FROM api_tokens WHERE id = ANY($1)")
            .bind(vec![token_id, open_id])
            .execute(&pool)
            .await
            .ok();
        tdh::cleanup_user(&pool, user_id).await;
    }

    // We cannot create a PgPool without a real database, so for unit tests that
    // need JWT encoding/decoding, we directly use jsonwebtoken's encode/decode
    // with the same keys the AuthService would use.

    /// Build an `AuthService` whose pool never actually connects (`connect_lazy`)
    /// so pure token-minting/validation methods can be unit-tested with no DB.
    fn make_lazy_auth_service() -> AuthService {
        let pool = sqlx::PgPool::connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("connect_lazy never errors on construction");
        AuthService::new(pool, make_test_config())
    }

    #[tokio::test]
    async fn test_generate_scan_token_is_scoped_short_lived_and_validates() {
        let auth = make_lazy_auth_service();
        let user = make_test_user(); // is_admin = false
        let ttl = 300;

        let token = auth
            .generate_scan_token(&user, "docker-private-a", ttl)
            .expect("scan token must mint");

        let claims = auth
            .scan_token_claims(&token)
            .expect("scan token must decode");
        // Refused by the general validators: only the OCI Bearer paths take
        // it, through `validate_registry_access_token_live`
        // (GHSA-6cjp-mm5w-47wx).
        let refused = auth
            .validate_access_token(&token)
            .expect_err("a scan token is not a general access token");
        assert!(
            refused.to_string().contains(SCAN_TOKEN_REFUSED_MESSAGE),
            "{refused}"
        );

        assert_eq!(claims.token_type, "access");
        assert_eq!(claims.scan_pull_repo.as_deref(), Some("docker-private-a"));
        // Must NOT be admin — an admin claim would bypass the per-repo gate.
        assert!(!claims.is_admin, "scan token must not carry admin");
        assert_eq!(claims.sub, user.id);

        // Expiry is bounded by the short scan TTL, far under the 30-minute
        // interactive access-token expiry.
        let lifetime = claims.exp - claims.iat;
        assert!(
            lifetime <= ttl && lifetime >= ttl - 5,
            "scan token lifetime {}s must be ~{}s (well under 30min)",
            lifetime,
            ttl
        );
        assert!(
            lifetime < 30 * 60,
            "scan token must be much shorter than the interactive TTL"
        );
    }

    #[tokio::test]
    async fn test_generate_scan_token_preserves_identity_admin_flag() {
        // A scan token minted for an admin identity keeps is_admin=true (the
        // helper never forces false); the scanner account is seeded non-admin,
        // so in production the gate is real. This guards the identity mapping.
        let auth = make_lazy_auth_service();
        let mut user = make_test_user();
        user.is_admin = true;
        let token = auth.generate_scan_token(&user, "repo-x", 300).unwrap();
        let claims = auth.scan_token_claims(&token).unwrap();
        assert!(claims.is_admin);
        assert_eq!(claims.scan_pull_repo.as_deref(), Some("repo-x"));
    }

    /// The capped mint never outlives `not_after`, and a later `not_after`
    /// does not extend the scan TTL (GHSA-6cjp-mm5w-47wx).
    #[tokio::test]
    async fn test_generate_scan_token_capped_never_extends_lifetime() {
        let auth = make_lazy_auth_service();
        let user = make_test_user();
        let now = Utc::now();
        for (cap, want) in [
            (Some(now + Duration::seconds(40)), 40),
            (Some(now + Duration::seconds(3600)), 300),
            (None, 300),
        ] {
            let (token, expires_in) = auth
                .generate_scan_token_capped(&user, "repo-x", 300, cap)
                .unwrap();
            let claims = auth.scan_token_claims(&token).unwrap();
            let left = claims.exp - now.timestamp();
            assert!(
                (want - 1..=want + 1).contains(&left),
                "cap {cap:?}: exp in {left}s, want ~{want}s"
            );
            assert!(
                (expires_in as i64 - want).abs() <= 1,
                "cap {cap:?}: expires_in {expires_in}, want ~{want}"
            );
            assert_eq!(claims.scan_pull_repo.as_deref(), Some("repo-x"));
        }
    }

    #[tokio::test]
    async fn test_legacy_access_token_without_scan_claim_still_validates() {
        // Backward-compat: a token minted before this change (no
        // scan_pull_repo field on the wire) must deserialize via the serde
        // default to None and remain a valid, unscoped access token.
        let auth = make_lazy_auth_service();
        let user = make_test_user();
        let tokens = auth.generate_tokens(&user).expect("tokens");
        let claims = auth
            .validate_access_token(&tokens.access_token)
            .expect("normal access token must validate");
        assert!(
            claims.scan_pull_repo.is_none(),
            "normal tokens carry no scan scope (no-op for enforcement)"
        );
    }

    /// The access half of a token pair carries its refresh token's
    /// `family_id`, so logout can revoke the session from the access token
    /// alone (#4831). Access-only mints carry none.
    #[tokio::test]
    async fn access_token_carries_family_id_matching_its_refresh_token() {
        let auth = make_lazy_auth_service();
        let user = make_test_user();
        let tokens = auth.generate_tokens(&user).expect("tokens");
        let access = auth
            .validate_access_token(&tokens.access_token)
            .expect("access token must validate");
        let refresh = auth
            .decode_token(&tokens.refresh_token)
            .expect("refresh token must decode")
            .claims;
        assert!(refresh.family_id.is_some(), "refresh token has a family");
        assert_eq!(
            access.family_id, refresh.family_id,
            "access token must carry its refresh token's family_id"
        );
        assert_eq!(access.token_type, "access");
        assert!(access.jti.is_none(), "access tokens keep no jti");

        let access_only = auth
            .generate_access_token_capped(&user, None, None, None)
            .expect("access-only mint");
        let claims = auth
            .validate_access_token(&access_only.access_token)
            .expect("access-only token must validate");
        assert!(
            claims.family_id.is_none(),
            "an access-only mint has no session family"
        );
    }

    /// A credential exchange mints a pair in a family of its own and records
    /// the credential at the root of the chain as `root_family_id`; an
    /// exchange of that JWT keeps the root. Either family being revoked
    /// refuses the JWT (GHSA-r977-7gg9-r3gc).
    #[tokio::test]
    async fn exchange_tokens_get_their_own_family_and_keep_the_root() {
        let auth = make_lazy_auth_service();
        let user = make_test_user();
        let root = Uuid::new_v4();
        let first = auth
            .generate_exchange_tokens(&user, None, None, None, Some(root))
            .expect("exchange");
        let j1 = auth.validate_access_token(&first.access_token).expect("J1");
        let refresh = auth
            .decode_token(&first.refresh_token)
            .expect("refresh")
            .claims;
        assert_eq!(j1.root_family_id, Some(root));
        assert_eq!(refresh.root_family_id, Some(root));
        assert!(j1.family_id.is_some_and(|f| f != root));
        assert_eq!(j1.exchange_root(), Some(root));

        let second = auth
            .generate_exchange_tokens(&user, None, None, None, j1.exchange_root())
            .expect("exchange of J1");
        let j2 = auth
            .validate_access_token(&second.access_token)
            .expect("J2");
        assert_eq!(j2.root_family_id, Some(root), "the root is kept");
        assert_ne!(
            j2.family_id, j1.family_id,
            "each exchange has its own family"
        );

        // Signing out J1's own family ends J1 only.
        mark_session_family_revoked(j1.family_id.unwrap());
        assert!(auth.validate_access_token(&first.access_token).is_err());
        assert!(auth.validate_access_token(&second.access_token).is_ok());
        // Revoking the root ends both.
        mark_session_family_revoked(root);
        assert!(auth.validate_access_token(&second.access_token).is_err());

        // A session JWT roots an exchange in its own family; a password
        // (no root) roots none.
        let session = auth
            .validate_access_token(&auth.generate_tokens(&user).unwrap().access_token)
            .unwrap();
        assert_eq!(session.root_family_id, None);
        assert_eq!(session.exchange_root(), session.family_id);
        let from_password = auth
            .generate_exchange_tokens(&user, None, None, None, None)
            .unwrap();
        let claims = auth
            .validate_access_token(&from_password.access_token)
            .unwrap();
        assert_eq!(claims.root_family_id, None);
        assert_eq!(claims.session_families().count(), 1);
    }

    #[test]
    fn test_generate_tokens_and_validate_access_token() {
        let config = make_test_config();
        let secret = config.jwt_secret.clone();
        let encoding_key = EncodingKey::from_secret(secret.as_bytes());
        let decoding_key = DecodingKey::from_secret(secret.as_bytes());

        let user = make_test_user();
        let now = Utc::now();
        let access_exp = now + Duration::minutes(config.jwt_access_token_expiry_minutes);
        let refresh_exp = now + Duration::days(config.jwt_refresh_token_expiry_days);

        let access_claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: None,
            exp: access_exp.timestamp(),
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };

        let refresh_claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: None,
            exp: refresh_exp.timestamp(),
            token_type: "refresh".to_string(),
            jti: Some(Uuid::new_v4()),
            family_id: Some(Uuid::new_v4()),
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };

        let access_token = encode(&Header::default(), &access_claims, &encoding_key).unwrap();
        let refresh_token = encode(&Header::default(), &refresh_claims, &encoding_key).unwrap();

        // Validate access token
        let decoded = decode::<Claims>(
            &access_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .unwrap();
        assert_eq!(decoded.claims.sub, user.id);
        assert_eq!(decoded.claims.username, "testuser");
        assert_eq!(decoded.claims.token_type, "access");
        assert!(!decoded.claims.is_admin);

        // Validate refresh token
        let decoded = decode::<Claims>(
            &refresh_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .unwrap();
        assert_eq!(decoded.claims.sub, user.id);
        assert_eq!(decoded.claims.token_type, "refresh");
    }

    #[tokio::test]
    async fn test_generate_tokens_with_repo_scope_embeds_access_restrictions() {
        let config = make_test_config();
        let service = AuthService::new(lazy_pool(), config.clone());
        let user = make_test_user();
        let repo_a = Uuid::new_v4();
        let repo_b = Uuid::new_v4();
        let expected_scope = Some(vec![repo_a, repo_b]);

        let tokens = service
            .generate_tokens_with_repo_scope(&user, expected_scope.clone())
            .expect("scoped token generation should succeed");

        let decoding_key = DecodingKey::from_secret(config.jwt_secret.as_bytes());
        let access_claims = decode::<Claims>(
            &tokens.access_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("access token should decode")
        .claims;
        assert_eq!(access_claims.token_type, "access");
        assert_eq!(access_claims.allowed_repo_ids, expected_scope);

        let refresh_claims = decode::<Claims>(
            &tokens.refresh_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("refresh token should decode")
        .claims;
        assert_eq!(refresh_claims.token_type, "refresh");
        // The refresh token carries the restriction so a refresh keeps it (#4261).
        assert_eq!(refresh_claims.allowed_repo_ids, expected_scope);
    }

    #[tokio::test]
    async fn test_generate_tokens_with_repo_scope_none_stays_unrestricted() {
        let config = make_test_config();
        let service = AuthService::new(lazy_pool(), config.clone());
        let user = make_test_user();

        let tokens = service
            .generate_tokens_with_repo_scope(&user, None)
            .expect("token generation should succeed");

        let decoding_key = DecodingKey::from_secret(config.jwt_secret.as_bytes());
        let access_claims = decode::<Claims>(
            &tokens.access_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("access token should decode")
        .claims;

        assert_eq!(access_claims.allowed_repo_ids, None);
    }

    // #2430: the exchange-mint helper stamps the action-scope ceiling onto BOTH
    // the access and refresh claims so the ceiling survives a refresh, while
    // the plain `generate_tokens` path leaves it `None` (interactive = full).

    #[tokio::test]
    async fn test_generate_tokens_with_scope_stamps_access_and_refresh() {
        let config = make_test_config();
        let service = AuthService::new(lazy_pool(), config.clone());
        let user = make_test_user();
        let repo = Uuid::new_v4();
        let ceiling = Some(vec!["read:artifacts".to_string()]);

        let tokens = service
            .generate_tokens_with_scope(&user, ceiling.clone(), Some(vec![repo]))
            .expect("scoped token generation should succeed");

        let decoding_key = DecodingKey::from_secret(config.jwt_secret.as_bytes());
        let access_claims = decode::<Claims>(
            &tokens.access_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("access token should decode")
        .claims;
        assert_eq!(access_claims.token_type, "access");
        assert_eq!(access_claims.scopes, ceiling);
        assert_eq!(access_claims.allowed_repo_ids, Some(vec![repo]));

        let refresh_claims = decode::<Claims>(
            &tokens.refresh_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("refresh token should decode")
        .claims;
        assert_eq!(refresh_claims.token_type, "refresh");
        // Ceiling rides on the refresh token so rotation cannot widen it.
        assert_eq!(refresh_claims.scopes, ceiling);
        // So does the repository allow-list (#4261).
        assert_eq!(refresh_claims.allowed_repo_ids, Some(vec![repo]));
    }

    #[tokio::test]
    async fn test_generate_tokens_leaves_scopes_none() {
        let config = make_test_config();
        let service = AuthService::new(lazy_pool(), config.clone());
        let user = make_test_user();

        let tokens = service
            .generate_tokens(&user)
            .expect("token generation should succeed");

        let decoding_key = DecodingKey::from_secret(config.jwt_secret.as_bytes());
        let access_claims = decode::<Claims>(
            &tokens.access_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("access token should decode")
        .claims;
        // Interactive/CI login is action-unrestricted.
        assert_eq!(access_claims.scopes, None);
    }

    #[test]
    fn test_validate_access_token_rejects_refresh_token() {
        let config = make_test_config();
        let secret = config.jwt_secret.clone();
        let encoding_key = EncodingKey::from_secret(secret.as_bytes());
        let decoding_key = DecodingKey::from_secret(secret.as_bytes());

        let now = Utc::now();
        let refresh_claims = Claims {
            sub: Uuid::new_v4(),
            username: "user".to_string(),
            email: "user@test.com".to_string(),
            is_admin: false,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: None,
            exp: (now + Duration::days(7)).timestamp(),
            token_type: "refresh".to_string(),
            jti: Some(Uuid::new_v4()),
            family_id: Some(Uuid::new_v4()),
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };

        let token = encode(&Header::default(), &refresh_claims, &encoding_key).unwrap();

        // Decoding succeeds, but validate_access_token should reject
        let decoded =
            decode::<Claims>(&token, &decoding_key, &Validation::new(Algorithm::HS256)).unwrap();
        assert_eq!(decoded.claims.token_type, "refresh");
        // This would fail in validate_access_token because token_type != "access"
    }

    #[test]
    fn test_expired_token_rejected() {
        let config = make_test_config();
        let secret = config.jwt_secret.clone();
        let encoding_key = EncodingKey::from_secret(secret.as_bytes());
        let decoding_key = DecodingKey::from_secret(secret.as_bytes());

        let now = Utc::now();
        let claims = Claims {
            sub: Uuid::new_v4(),
            username: "expired".to_string(),
            email: "expired@test.com".to_string(),
            is_admin: false,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: (now - Duration::hours(2)).timestamp(),
            iat_ms: None,
            exp: (now - Duration::hours(1)).timestamp(), // expired 1 hour ago
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };

        let token = encode(&Header::default(), &claims, &encoding_key).unwrap();
        let result = decode::<Claims>(&token, &decoding_key, &Validation::new(Algorithm::HS256));
        assert!(result.is_err());
    }

    /// #4663: a token this server minted gets no expiry leeway. With the
    /// library's default 60 s, an access token 30 s past its `exp` was still
    /// accepted, which is how a CI assertion accepted inside its own leeway
    /// chained into a second leeway window.
    #[tokio::test]
    async fn test_self_minted_token_has_no_expiry_leeway() {
        let config = make_test_config();
        let service = AuthService::new(lazy_pool(), config.clone());
        let encoding_key = EncodingKey::from_secret(config.jwt_secret.as_bytes());
        assert_eq!(self_minted_validation().leeway, 0);

        let now = Utc::now();
        let token_expiring_at = |exp: DateTime<Utc>| {
            let claims = Claims {
                sub: Uuid::new_v4(),
                username: "leeway".to_string(),
                email: "leeway@test.com".to_string(),
                is_admin: false,
                is_service_account: false,
                allowed_repo_ids: None,
                iat: (now - Duration::minutes(5)).timestamp(),
                iat_ms: None,
                exp: exp.timestamp(),
                token_type: "access".to_string(),
                jti: None,
                family_id: None,
                root_family_id: None,
                scan_pull_repo: None,
                scopes: None,
                session: false,
            };
            encode(&Header::default(), &claims, &encoding_key).unwrap()
        };

        let just_expired = token_expiring_at(now - Duration::seconds(30));
        let err = service
            .validate_access_token(&just_expired)
            .expect_err("a token 30 s past exp must be rejected");
        assert!(matches!(err, AppError::Authentication(_)), "{err}");

        let live = token_expiring_at(now + Duration::seconds(30));
        assert!(service.validate_access_token(&live).is_ok());
    }

    #[test]
    fn test_wrong_secret_rejected() {
        let encoding_key = EncodingKey::from_secret(b"secret-one");
        let decoding_key = DecodingKey::from_secret(b"secret-two");

        let now = Utc::now();
        let claims = Claims {
            sub: Uuid::new_v4(),
            username: "user".to_string(),
            email: "u@t.com".to_string(),
            is_admin: false,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: None,
            exp: (now + Duration::hours(1)).timestamp(),
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };

        let token = encode(&Header::default(), &claims, &encoding_key).unwrap();
        let result = decode::<Claims>(&token, &decoding_key, &Validation::new(Algorithm::HS256));
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Claims serialization / deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_claims_serialization_roundtrip() {
        let user_id = Uuid::new_v4();
        let claims = Claims {
            sub: user_id,
            username: "test".to_string(),
            email: "test@x.com".to_string(),
            is_admin: true,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: 1000,
            iat_ms: None,
            exp: 2000,
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };

        let json = serde_json::to_string(&claims).unwrap();
        let decoded: Claims = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.sub, user_id);
        assert_eq!(decoded.username, "test");
        assert!(decoded.is_admin);
        assert_eq!(decoded.token_type, "access");
    }

    #[test]
    fn test_claims_with_jti_and_family_serialize() {
        // Verify the new refresh-token fields round-trip through serde,
        // and that an old JWT without them still parses (#1174).
        let jti = Uuid::new_v4();
        let family = Uuid::new_v4();
        let claims = Claims {
            sub: Uuid::new_v4(),
            username: "u".to_string(),
            email: "u@x.com".to_string(),
            is_admin: false,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: 1000,
            iat_ms: None,
            exp: 2000,
            token_type: "refresh".to_string(),
            jti: Some(jti),
            family_id: Some(family),
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        let json = serde_json::to_string(&claims).unwrap();
        assert!(json.contains("jti"));
        assert!(json.contains("family_id"));
        let decoded: Claims = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.jti, Some(jti));
        assert_eq!(decoded.family_id, Some(family));

        // Legacy JWT without jti/family_id should still parse cleanly.
        let legacy = r#"{
            "sub":"00000000-0000-0000-0000-000000000001",
            "username":"u","email":"u@x.com","is_admin":false,
            "iat":1000,"exp":2000,"token_type":"refresh"
        }"#;
        let parsed: Claims = serde_json::from_str(legacy).unwrap();
        assert!(parsed.jti.is_none());
        assert!(parsed.family_id.is_none());
    }

    // -----------------------------------------------------------------------
    // TokenPair serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_token_pair_serialize() {
        let pair = TokenPair {
            access_token: "access123".to_string(),
            refresh_token: "refresh456".to_string(),
            expires_in: 1800,
        };
        let json = serde_json::to_value(&pair).unwrap();
        assert_eq!(json["access_token"], "access123");
        assert_eq!(json["refresh_token"], "refresh456");
        assert_eq!(json["expires_in"], 1800);
    }

    // -----------------------------------------------------------------------
    // FederatedCredentials
    // -----------------------------------------------------------------------

    #[test]
    fn test_federated_credentials_debug() {
        let creds = FederatedCredentials {
            external_id: "ext-123".to_string(),
            username: "feduser".to_string(),
            email: "fed@example.com".to_string(),
            display_name: Some("Fed User".to_string()),
            groups: vec!["devs".to_string(), "admin".to_string()],
            required_admin_group: None,
            auto_create_users: true,
            provider_id: None,
        };
        let debug = format!("{:?}", creds);
        assert!(debug.contains("feduser"));
        assert!(debug.contains("ext-123"));
    }

    // -----------------------------------------------------------------------
    // guard_federated_provisioning (#2057, pure function, no DB)
    // -----------------------------------------------------------------------

    #[test]
    fn test_guard_allows_existing_user_when_auto_create_off() {
        // Existing users must always be allowed through regardless of toggle.
        assert!(guard_federated_provisioning(true, false).is_ok());
    }

    #[test]
    fn test_guard_allows_existing_user_when_auto_create_on() {
        assert!(guard_federated_provisioning(true, true).is_ok());
    }

    #[test]
    fn test_guard_allows_new_user_when_auto_create_on() {
        // First login + auto-create enabled -> provisioning proceeds.
        assert!(guard_federated_provisioning(false, true).is_ok());
    }

    #[test]
    fn test_guard_rejects_new_user_when_auto_create_off() {
        // The regression case for #2057: no local account + toggle off must be
        // refused with a 403 rather than silently creating the user.
        let err = guard_federated_provisioning(false, false)
            .expect_err("new user with auto-create disabled must be rejected");
        assert!(matches!(err, AppError::Authorization(_)));
    }

    // -----------------------------------------------------------------------
    // RoleMapping
    // -----------------------------------------------------------------------

    #[test]
    fn test_role_mapping_default() {
        let mapping = RoleMapping::default();
        assert!(mapping.is_admin.is_none());
        assert!(mapping.roles.is_empty());
    }

    // -----------------------------------------------------------------------
    // map_groups_to_roles (pure function, no DB)
    // -----------------------------------------------------------------------

    // We can test map_groups_to_roles by creating a minimal AuthService.
    // Since it does not use self.db or self.config, we just need any instance.
    // We'll test using the same approach: direct key construction.

    // map_groups_to_roles is an associated fn (no self / PgPool needed), so these
    // wrappers call the REAL AuthService::map_groups_to_roles and the unit tests
    // exercise the production logic rather than a divergence-prone reimplementation.
    fn test_map_groups_to_roles(groups: &[String]) -> RoleMapping {
        test_map_groups_to_roles_with_admin(groups, None)
    }

    fn test_map_groups_to_roles_with_admin(
        groups: &[String],
        required_admin_group: Option<&str>,
    ) -> RoleMapping {
        AuthService::map_groups_to_roles(groups, required_admin_group)
    }

    // Without an explicitly-configured admin group, a self-asserted group claim
    // can NEVER grant admin -- there is no implicit pattern-based fallback. All
    // of these previously granted admin via substring matching; they now assert
    // the hardened default (is_admin stays None, so the COALESCE apply preserves
    // whatever is_admin the user already had).
    #[test]
    fn test_map_groups_admin_group() {
        let mapping = test_map_groups_to_roles(&["team-admin".to_string()]);
        assert!(mapping.is_admin.is_none());
        assert!(!mapping.roles.contains(&"admin".to_string()));
    }

    #[test]
    fn test_map_groups_administrators_group() {
        let mapping = test_map_groups_to_roles(&["CN=Administrators,DC=corp".to_string()]);
        assert!(mapping.is_admin.is_none());
    }

    #[test]
    fn test_map_groups_superusers_group() {
        let mapping = test_map_groups_to_roles(&["superusers".to_string()]);
        assert!(mapping.is_admin.is_none());
    }

    #[test]
    fn test_map_groups_artifact_admins_group() {
        let mapping = test_map_groups_to_roles(&["artifact-admins".to_string()]);
        assert!(mapping.is_admin.is_none());
    }

    #[test]
    fn test_map_groups_case_insensitive_admin() {
        // "ADMIN-TEAM" no longer grants admin without a configured admin group.
        let mapping = test_map_groups_to_roles(&["ADMIN-TEAM".to_string()]);
        assert!(mapping.is_admin.is_none());
    }

    #[test]
    fn test_map_groups_no_admin_group_backend_admins_denied() {
        // Substring "admin" claim without a configured admin group -> no admin.
        let mapping = test_map_groups_to_roles(&["backend-admins".to_string()]);
        assert!(mapping.is_admin.is_none());
        assert!(!mapping.roles.contains(&"admin".to_string()));
    }

    #[test]
    fn test_map_groups_no_admin_group_nonadmin_users_denied() {
        let mapping = test_map_groups_to_roles(&["nonadmin-users".to_string()]);
        assert!(mapping.is_admin.is_none());
    }

    #[test]
    fn test_map_groups_no_admin_group_administrative_staff_denied() {
        let mapping = test_map_groups_to_roles(&["administrative-staff".to_string()]);
        assert!(mapping.is_admin.is_none());
    }

    #[test]
    fn test_map_groups_developers() {
        let mapping = test_map_groups_to_roles(&["team-developers".to_string()]);
        assert!(mapping.is_admin.is_none());
        assert!(mapping.roles.contains(&"developer".to_string()));
        assert!(mapping.roles.contains(&"user".to_string()));
    }

    #[test]
    fn test_map_groups_readonly() {
        let mapping = test_map_groups_to_roles(&["readonly-users".to_string()]);
        assert!(mapping.roles.contains(&"reader".to_string()));
    }

    #[test]
    fn test_map_groups_deployers() {
        let mapping = test_map_groups_to_roles(&["deployers".to_string()]);
        assert!(mapping.roles.contains(&"deployer".to_string()));
    }

    #[test]
    fn test_map_groups_publishers() {
        let mapping = test_map_groups_to_roles(&["artifact-publishers".to_string()]);
        assert!(mapping.roles.contains(&"publisher".to_string()));
    }

    #[test]
    fn test_map_groups_no_matching_groups() {
        let mapping = test_map_groups_to_roles(&["random-group".to_string()]);
        assert!(mapping.is_admin.is_none());
        assert_eq!(mapping.roles, vec!["user"]);
    }

    #[test]
    fn test_map_groups_empty_groups() {
        let mapping = test_map_groups_to_roles(&[]);
        assert!(mapping.is_admin.is_none());
        assert_eq!(mapping.roles, vec!["user"]);
    }

    #[test]
    fn test_map_groups_multiple_roles() {
        let mapping =
            test_map_groups_to_roles(&["developers".to_string(), "deployers".to_string()]);
        assert!(mapping.roles.contains(&"developer".to_string()));
        assert!(mapping.roles.contains(&"deployer".to_string()));
        assert!(mapping.roles.contains(&"user".to_string()));
    }

    #[test]
    fn test_map_groups_admin_plus_developer() {
        // With an explicit admin group configured and an exact-matching claim,
        // the user gets admin AND the developer role from the non-admin map.
        let mapping = test_map_groups_to_roles_with_admin(
            &["admin".to_string(), "developers".to_string()],
            Some("admin"),
        );
        assert_eq!(mapping.is_admin, Some(true));
        assert!(mapping.roles.contains(&"admin".to_string()));
        assert!(mapping.roles.contains(&"developer".to_string()));
        // user role should not be duplicated
        let user_count = mapping
            .roles
            .iter()
            .filter(|r| r.as_str() == "user")
            .count();
        assert_eq!(user_count, 1);
    }

    #[test]
    fn test_map_groups_no_duplicate_roles() {
        let mapping = test_map_groups_to_roles(&[
            "developers".to_string(),
            "team-developers".to_string(), // same pattern matches twice
        ]);
        let dev_count = mapping
            .roles
            .iter()
            .filter(|r| r.as_str() == "developer")
            .count();
        assert_eq!(dev_count, 1, "developer role should not be duplicated");
    }

    // -----------------------------------------------------------------------
    // required_admin_group (exact match overrides default patterns)
    // -----------------------------------------------------------------------

    #[test]
    fn test_required_admin_group_exact_match() {
        let mapping = test_map_groups_to_roles_with_admin(
            &["my-admins".to_string(), "devs".to_string()],
            Some("my-admins"),
        );
        assert_eq!(mapping.is_admin, Some(true));
    }

    #[test]
    fn test_required_admin_group_no_match() {
        let mapping = test_map_groups_to_roles_with_admin(
            &["other-admins".to_string(), "devs".to_string()],
            Some("my-admins"),
        );
        assert_eq!(mapping.is_admin, Some(false));
    }

    #[test]
    fn test_required_admin_group_prevents_substring_match() {
        // "company-admin-team" contains "admin" but should NOT match required "admin"
        let mapping =
            test_map_groups_to_roles_with_admin(&["company-admin-team".to_string()], Some("admin"));
        assert_eq!(mapping.is_admin, Some(false));
    }

    #[test]
    fn test_required_admin_group_exact_grants_admin() {
        let mapping = test_map_groups_to_roles_with_admin(
            &["platform-admins".to_string()],
            Some("platform-admins"),
        );
        assert_eq!(mapping.is_admin, Some(true));
        assert!(mapping.roles.contains(&"admin".to_string()));
    }

    #[test]
    fn test_required_admin_group_case_insensitive_exact_grants_admin() {
        // Case-insensitive exact equality (aligns with SamlService/LdapService
        // is_admin_from_groups): a case-differing exact claim still grants.
        let mapping = test_map_groups_to_roles_with_admin(
            &["Platform-Admins".to_string()],
            Some("platform-admins"),
        );
        assert_eq!(mapping.is_admin, Some(true));
    }

    #[test]
    fn test_required_admin_group_suffix_does_not_match() {
        // "platform-admins-x" must NOT match required "platform-admins" (exact only).
        let mapping = test_map_groups_to_roles_with_admin(
            &["platform-admins-x".to_string()],
            Some("platform-admins"),
        );
        assert_eq!(mapping.is_admin, Some(false));
    }

    #[test]
    fn test_required_admin_group_prefix_does_not_match() {
        // "platform-admin" (short) must NOT match required "platform-admins".
        let mapping = test_map_groups_to_roles_with_admin(
            &["platform-admin".to_string()],
            Some("platform-admins"),
        );
        assert_eq!(mapping.is_admin, Some(false));
    }

    #[test]
    fn test_blank_required_admin_group_is_not_configured() {
        for blank in ["", "  "] {
            let mapping =
                test_map_groups_to_roles_with_admin(&["developers".to_string()], Some(blank));
            assert_eq!(mapping.is_admin, None, "{blank:?}");
        }
    }

    // -----------------------------------------------------------------------
    // should_debounce_usage_update (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_debounce_never_used_returns_true() {
        assert!(should_debounce_usage_update(None));
    }

    #[test]
    fn test_debounce_used_just_now_returns_false() {
        let last_used = Utc::now() - Duration::seconds(1);
        assert!(!should_debounce_usage_update(Some(last_used)));
    }

    #[test]
    fn test_debounce_used_4_min_ago_returns_false() {
        let last_used = Utc::now() - Duration::minutes(4);
        assert!(!should_debounce_usage_update(Some(last_used)));
    }

    #[test]
    fn test_debounce_used_6_min_ago_returns_true() {
        let last_used = Utc::now() - Duration::minutes(6);
        assert!(should_debounce_usage_update(Some(last_used)));
    }

    #[test]
    fn test_debounce_used_1_hour_ago_returns_true() {
        let last_used = Utc::now() - Duration::hours(1);
        assert!(should_debounce_usage_update(Some(last_used)));
    }

    #[test]
    fn test_debounce_boundary_exactly_5_min() {
        // The function uses `Utc::now() - lu > Duration::minutes(5)`, so a
        // last_used value 4 minutes and 59 seconds ago should NOT trigger an
        // update (the difference is not strictly greater than 5 minutes).
        let last_used = Utc::now() - Duration::seconds(4 * 60 + 59);
        assert!(!should_debounce_usage_update(Some(last_used)));
    }

    // -----------------------------------------------------------------------
    // Timing side-channel: dummy bcrypt hash for constant-time rejection
    // -----------------------------------------------------------------------

    #[test]
    fn test_dummy_bcrypt_hash_is_valid_and_never_matches() {
        let dummy = AuthService::dummy_bcrypt_hash();
        // The dummy hash must be a structurally valid bcrypt hash so that
        // bcrypt::verify runs the full cost-12 computation instead of
        // returning an immediate error.
        let result = verify("any-token-value", dummy);
        assert!(
            result.is_ok(),
            "dummy_bcrypt_hash must produce a valid bcrypt hash, got error: {:?}",
            result.err()
        );
        assert!(
            !result.unwrap(),
            "dummy_bcrypt_hash must never match any input"
        );

        // Also verify with an empty string
        let result_empty = verify("", dummy);
        assert!(result_empty.is_ok());
        assert!(!result_empty.unwrap());
    }

    #[test]
    fn test_dummy_bcrypt_hash_is_stable() {
        // OnceLock must return the same value on every call
        let h1 = AuthService::dummy_bcrypt_hash();
        let h2 = AuthService::dummy_bcrypt_hash();
        assert_eq!(h1, h2);
    }

    // -----------------------------------------------------------------------
    // #3407: bcrypt work factor in the test binary
    // -----------------------------------------------------------------------

    /// Parse the cost factor out of a bcrypt modular-crypt string
    /// (`$2b$<cost>$<salt+digest>`). Test-only.
    fn cost_of(hash_str: &str) -> u32 {
        let mut parts = hash_str.split('$');
        parts.next(); // leading empty segment
        parts.next().expect("algorithm identifier");
        parts
            .next()
            .expect("cost field")
            .parse()
            .expect("cost is numeric")
    }

    /// #3407: the lib test binary must hash at a cheap work factor.
    ///
    /// At `DEFAULT_COST` each `hash_password` holds an auth-concurrency permit
    /// for ~300 ms. Across ~15k concurrently-running tests that saturates the
    /// semaphore, `acquire_auth_permit_for_bcrypt` burns its 3 s queue
    /// tolerance, and requests shed to 503 — which is how the NuGet
    /// `push_db_tests`/`read_db_tests` cluster failed, on transport rather
    /// than on any assertion it made.
    ///
    /// Pinning the value matters: if someone "restores" `DEFAULT_COST` here
    /// the flake comes back intermittently and at a distance, which is the
    /// worst possible failure mode to rediscover.
    #[tokio::test]
    async fn hash_password_uses_the_cheap_test_cost_factor() {
        let hashed = AuthService::hash_password("correct horse battery staple")
            .await
            .expect("hashing must succeed");

        assert_eq!(
            cost_of(&hashed),
            4,
            "the test binary must hash at cost 4 (#3407); got {hashed}"
        );
        assert_eq!(bcrypt_cost(), 4, "bcrypt_cost() must agree with the hash");

        // The cheap cost must still round-trip, or every auth test is broken.
        assert!(verify("correct horse battery staple", &hashed).expect("verify must not error"));
        assert!(!verify("wrong password", &hashed).expect("verify must not error"));
    }

    /// The timing pad must be generated at the *same* cost as real hashes.
    ///
    /// bcrypt reads its work factor from the hash being verified, so a dummy
    /// at a different cost would make the "unknown username" path take
    /// visibly different wall-clock time from the "wrong password" path — the
    /// exact side channel `dummy_bcrypt_hash` exists to close (#3407 must not
    /// regress the constant-time property it piggybacks on).
    #[test]
    fn dummy_bcrypt_hash_cost_matches_real_hash_cost() {
        assert_eq!(
            cost_of(AuthService::dummy_bcrypt_hash()),
            bcrypt_cost(),
            "dummy timing pad must track bcrypt_cost(), else the \
             constant-time rejection path leaks username existence by timing"
        );
    }

    // -----------------------------------------------------------------------
    // check_token_validation_result (pure decision logic)
    // -----------------------------------------------------------------------

    #[test]
    fn test_token_validation_valid() {
        assert!(check_token_validation_result(true, false, true).is_ok());
    }

    #[test]
    fn test_token_validation_not_found() {
        let err = check_token_validation_result(false, false, false).unwrap_err();
        assert!(
            format!("{}", err).contains("Invalid API token"),
            "Expected 'Invalid API token', got: {}",
            err
        );
    }

    #[test]
    fn test_token_validation_revoked() {
        let err = check_token_validation_result(true, true, true).unwrap_err();
        assert!(
            format!("{}", err).contains("revoked"),
            "Expected revocation error, got: {}",
            err
        );
    }

    #[test]
    fn test_token_validation_hash_mismatch() {
        let err = check_token_validation_result(true, false, false).unwrap_err();
        assert!(
            format!("{}", err).contains("Invalid API token"),
            "Expected 'Invalid API token', got: {}",
            err
        );
    }

    #[test]
    fn test_token_validation_revoked_takes_priority_over_hash_mismatch() {
        // If both revoked and hash mismatch, revoked error should come first
        let err = check_token_validation_result(true, true, false).unwrap_err();
        assert!(
            format!("{}", err).contains("revoked"),
            "Expected revocation error, got: {}",
            err
        );
    }

    #[test]
    fn test_validate_supplied_token() {
        assert!(validate_supplied_token("0123abcd_0123456789abcdef0123456789abcdef").is_ok());
        assert!(validate_supplied_token("0123ABCD_0123456789ABCDEF0123456789ABCDEF").is_ok());
        for bad in [
            "a".repeat(41),
            // Right shape, but a patterned secret.
            format!("0123abcd_{}", "0".repeat(32)),
            format!("0123abcd_{}", &"0123456".repeat(5)[..32]),
            format!("0123abcd-{}", "f".repeat(32)),
            format!("0123abcd_{}", "f".repeat(31)),
            format!("0123abcd_{}", "f".repeat(33)),
            format!("0123abcg_{}", "f".repeat(32)),
            format!("0123abcd_{}é", "f".repeat(31)),
        ] {
            assert!(
                matches!(validate_supplied_token(&bad), Err(AppError::Validation(_))),
                "{bad:?} should be refused"
            );
        }
    }

    // -----------------------------------------------------------------------
    // API token cache key hashing
    // -----------------------------------------------------------------------

    #[test]
    fn test_token_cache_key_is_sha256_hex() {
        let token = "ak_12345678_secret_token_value";
        let key = api_token_cache_key(token.as_bytes());
        // Preserve the key produced by the previous SHA-256 implementation.
        assert_eq!(
            key,
            "afa320815d6823954d9866667c7420e9c16e3393c4e4aa61679710f940e48d1d"
        );
        // SHA-256 hex output is always 64 characters
        assert_eq!(key.len(), 64);
        // Must be lowercase hex
        assert!(key
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    }

    #[test]
    fn test_token_cache_key_deterministic() {
        let token = "ak_abcdefgh_my_token";
        let k1 = api_token_cache_key(token.as_bytes());
        let k2 = api_token_cache_key(token.as_bytes());
        assert_eq!(k1, k2);
    }

    #[test]
    fn test_token_cache_key_different_tokens_produce_different_keys() {
        let k1 = api_token_cache_key(b"ak_aaaaaaaa_token1");
        let k2 = api_token_cache_key(b"ak_bbbbbbbb_token2");
        assert_ne!(k1, k2);
    }

    #[test]
    fn test_token_cache_key_does_not_contain_raw_token() {
        let token = "ak_12345678_very_secret";
        let key = api_token_cache_key(token.as_bytes());
        assert!(!key.contains("ak_12345678"));
        assert!(!key.contains("very_secret"));
    }

    #[test]
    fn test_api_token_cache_ttl_constant() {
        assert_eq!(API_TOKEN_CACHE_TTL_SECS, 300);
    }

    #[test]
    fn test_token_cache_construction() {
        // Verify the token_cache field can be constructed and used
        let cache: RwLock<HashMap<String, (CachedApiTokenEntry, Instant)>> =
            RwLock::new(HashMap::new());
        assert!(cache.read().unwrap().is_empty());
    }

    /// Build a minimal cache entry for token-cache tests. Shared so each test
    /// does not repeat the full `User` literal.
    fn dummy_cached_entry(
        user_id: Uuid,
        username: &str,
        scopes: Vec<String>,
    ) -> CachedApiTokenEntry {
        CachedApiTokenEntry {
            validation: ApiTokenValidation {
                user: User {
                    id: user_id,
                    username: username.to_string(),
                    email: format!("{username}@example.com"),
                    password_hash: None,
                    display_name: None,
                    auth_provider: AuthProvider::Local,
                    external_id: None,
                    is_admin: false,
                    is_active: true,
                    is_service_account: false,
                    must_change_password: false,
                    totp_secret: None,
                    totp_enabled: false,
                    totp_backup_codes: None,
                    totp_verified_at: None,
                    failed_login_attempts: 0,
                    locked_until: None,
                    last_failed_login_at: None,
                    password_changed_at: Utc::now(),
                    last_login_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                },
                scopes,
                allowed_repo_ids: AccessScope::Admin,
                expires_at: None,
                token_id: uuid::Uuid::nil(),
            },
            token_id: Uuid::nil(),
            expires_at: None,
            repo_selector: None,
        }
    }

    /// A validation that began before every cache was flushed is not stored
    /// after the flush: the flush stands for notifications that were missed,
    /// so nothing else would tell that entry apart. A later one is stored.
    #[tokio::test]
    async fn validation_from_before_a_flush_is_not_cached() {
        let pool = PgPool::connect_lazy("postgresql://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool construction must not fail");
        let svc = AuthService::new(pool, make_test_config());
        let store = |flushes| {
            svc.store_api_token(
                "key",
                dummy_cached_entry(Uuid::new_v4(), "flush", vec![]),
                Instant::now(),
                flushes,
            )
        };
        let before = api_token_cache_flushes();
        flush_all_api_token_cache_entries();
        store(before);
        assert!(svc.token_cache.read().unwrap().is_empty());
        store(api_token_cache_flushes());
        assert_eq!(svc.token_cache.read().unwrap().len(), 1, "control");
    }

    #[test]
    fn test_token_cache_insert_and_read() {
        let cache: RwLock<HashMap<String, (CachedApiTokenEntry, Instant)>> =
            RwLock::new(HashMap::new());
        let key = api_token_cache_key(b"ak_testtest_token");
        let entry = dummy_cached_entry(Uuid::nil(), "testuser", vec!["read:artifacts".to_string()]);
        cache
            .write()
            .unwrap()
            .insert(key.clone(), (entry, Instant::now()));

        let guard = cache.read().unwrap();
        let (cached, at) = guard.get(&key).unwrap();
        assert_eq!(cached.validation.user.username, "testuser");
        assert!(at.elapsed().as_secs() < API_TOKEN_CACHE_TTL_SECS);
    }

    #[test]
    fn test_token_cache_eviction() {
        let cache: RwLock<HashMap<String, (CachedApiTokenEntry, Instant)>> =
            RwLock::new(HashMap::new());
        let key = api_token_cache_key(b"ak_stalekey_token");
        let entry = dummy_cached_entry(Uuid::nil(), "stale", vec![]);

        // Insert with a backdated timestamp
        let expired_at =
            Instant::now() - std::time::Duration::from_secs(API_TOKEN_CACHE_TTL_SECS + 1);
        cache
            .write()
            .unwrap()
            .insert(key.clone(), (entry, expired_at));

        // Evict stale entries
        cache
            .write()
            .unwrap()
            .retain(|_, (_, at)| at.elapsed().as_secs() < API_TOKEN_CACHE_TTL_SECS);

        assert!(cache.read().unwrap().get(&key).is_none());
    }

    /// The cache-invalidation listener flushes every registered cache on
    /// startup/reconnect because notifications may have been missed while
    /// this process was not listening.
    #[test]
    fn test_flush_all_api_token_cache_entries_clears_registered_caches() {
        let cache: Arc<TokenCacheMap> = Arc::new(RwLock::new(HashMap::new()));
        cache.write().unwrap().insert(
            "flush-all-key-a".to_string(),
            (
                dummy_cached_entry(Uuid::new_v4(), "flush-a", vec![]),
                Instant::now(),
            ),
        );
        cache.write().unwrap().insert(
            "flush-all-key-b".to_string(),
            (
                dummy_cached_entry(Uuid::new_v4(), "flush-b", vec![]),
                Instant::now(),
            ),
        );
        auth_token_cache_registry()
            .write()
            .unwrap()
            .push(Arc::downgrade(&cache));

        let flushed = flush_all_api_token_cache_entries();

        assert!(
            cache.read().unwrap().is_empty(),
            "every entry in a registered cache must be flushed"
        );
        // The registry is process-global, so other tests may have registered
        // caches of their own: assert a lower bound, not an exact count.
        assert!(
            flushed >= 2,
            "expected at least the two inserted entries to be counted, got {flushed}"
        );
    }

    #[test]
    fn test_revoked_token_rejected_from_cache() {
        let token_id = Uuid::new_v4();
        mark_api_token_revoked(token_id);
        assert!(is_api_token_revoked_in_cache(token_id));
    }

    #[test]
    fn test_non_revoked_token_not_in_cache() {
        let token_id = Uuid::new_v4();
        assert!(!is_api_token_revoked_in_cache(token_id));
    }

    #[test]
    fn test_cached_expired_token_detected() {
        let past = Utc::now() - Duration::seconds(60);
        let entry = CachedApiTokenEntry {
            validation: ApiTokenValidation {
                user: User {
                    id: Uuid::nil(),
                    username: "expired".to_string(),
                    email: "expired@example.com".to_string(),
                    password_hash: None,
                    display_name: None,
                    auth_provider: AuthProvider::Local,
                    external_id: None,
                    is_admin: false,
                    is_active: true,
                    is_service_account: false,
                    must_change_password: false,
                    totp_secret: None,
                    totp_enabled: false,
                    totp_backup_codes: None,
                    totp_verified_at: None,
                    failed_login_attempts: 0,
                    locked_until: None,
                    last_failed_login_at: None,
                    password_changed_at: Utc::now(),
                    last_login_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                },
                scopes: vec![],
                allowed_repo_ids: AccessScope::Admin,
                expires_at: None,
                token_id: uuid::Uuid::nil(),
            },
            token_id: Uuid::new_v4(),
            expires_at: Some(past),
            repo_selector: None,
        };
        assert!(entry.expires_at.unwrap() < Utc::now());
    }

    #[test]
    fn test_cached_non_expired_token_ok() {
        let future = Utc::now() + Duration::days(30);
        let entry = CachedApiTokenEntry {
            validation: ApiTokenValidation {
                user: User {
                    id: Uuid::nil(),
                    username: "valid".to_string(),
                    email: "valid@example.com".to_string(),
                    password_hash: None,
                    display_name: None,
                    auth_provider: AuthProvider::Local,
                    external_id: None,
                    is_admin: false,
                    is_active: true,
                    is_service_account: false,
                    must_change_password: false,
                    totp_secret: None,
                    totp_enabled: false,
                    totp_backup_codes: None,
                    totp_verified_at: None,
                    failed_login_attempts: 0,
                    locked_until: None,
                    last_failed_login_at: None,
                    password_changed_at: Utc::now(),
                    last_login_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                },
                scopes: vec![],
                allowed_repo_ids: AccessScope::Admin,
                expires_at: None,
                token_id: uuid::Uuid::nil(),
            },
            token_id: Uuid::new_v4(),
            expires_at: Some(future),
            repo_selector: None,
        };
        assert!(entry.expires_at.unwrap() > Utc::now());
    }

    #[test]
    fn test_invalidate_user_tokens_marks_user() {
        let user_id = Uuid::new_v4();
        // Millisecond issued-at one second before the invalidation.
        let before_ms = Utc::now().timestamp_millis() - 1000;
        invalidate_user_tokens(user_id);
        assert!(is_token_invalidated(user_id, before_ms));
    }

    #[test]
    fn test_token_issued_after_invalidation_is_accepted() {
        let user_id = Uuid::new_v4();
        invalidate_user_tokens(user_id);
        // Watermark is `now` (full ms). A token minted one full second later
        // (in ms) is strictly after the watermark, so it is accepted.
        let after_ms = Utc::now().timestamp_millis() + 1000;
        assert!(!is_token_invalidated(user_id, after_ms));
    }

    /// #3946: the mint must postdate an invalidation recorded on this replica.
    ///
    /// A first federated/CI login runs `apply_role_mapping` (which stamps the
    /// watermark, because the role set changes from `{}`) and then mints the
    /// session a few sub-millisecond statements later. When both land on the
    /// same millisecond, the sync `<=` rule in `is_token_invalidated` used to
    /// reject the token the caller had just been handed. Pinning the watermark
    /// slightly ahead of `now` reproduces that ordering deterministically.
    #[tokio::test]
    async fn test_3946_token_minted_in_the_invalidation_millisecond_postdates_the_watermark() {
        let auth = make_lazy_auth_service();
        let user = make_test_user();

        let watermark_ms = Utc::now().timestamp_millis() + 50;
        invalidate_user_tokens_at(user.id, watermark_ms);

        let pair = auth
            .generate_tokens_with_scope_capped(&user, None, None, None)
            .expect("token pair must mint");

        let claims = auth
            .validate_access_token(&pair.access_token)
            .expect("token minted after the invalidation must validate");
        assert!(
            claims.effective_iat_ms() > watermark_ms,
            "minted iat_ms {} must postdate watermark {}",
            claims.effective_iat_ms(),
            watermark_ms
        );
        // `iat` (seconds) and `iat_ms` stay consistent, so a legacy reader's
        // `effective_iat_ms` fallback cannot disagree with the real stamp.
        assert_eq!(claims.iat, claims.effective_iat_ms().div_euclid(1000));

        // The `<=` rule is untouched: a genuinely older token is still rejected.
        let cfg = make_test_config();
        let stale = mint_access_token_at_ms(
            &cfg,
            &user,
            (watermark_ms - 1).div_euclid(1000),
            watermark_ms - 1,
        );
        assert!(
            auth.validate_access_token(&stale).is_err(),
            "a token issued before the watermark must still be rejected"
        );
    }

    #[test]
    fn test_unknown_user_is_not_invalidated() {
        let unknown = Uuid::new_v4();
        assert!(!is_token_invalidated(unknown, 0));
    }

    #[test]
    fn test_reinvalidation_updates_timestamp() {
        let user_id = Uuid::new_v4();
        invalidate_user_tokens(user_id);
        let mid_ms = Utc::now().timestamp_millis();
        // Slight delay so second invalidation gets a newer timestamp
        std::thread::sleep(std::time::Duration::from_millis(10));
        invalidate_user_tokens(user_id);
        // Watermark is `now` (full ms). Use `+1000` to represent a token minted
        // a full second after the invalidation.
        let after_ms = Utc::now().timestamp_millis() + 1000;
        // Token issued before second invalidation is still rejected
        assert!(is_token_invalidated(user_id, mid_ms - 1));
        // Token issued after second invalidation is accepted
        assert!(!is_token_invalidated(user_id, after_ms));
    }

    #[test]
    fn test_token_issued_at_exact_invalidation_time_is_rejected() {
        // Boundary fix (#1173): a token whose millisecond issued-at equals the
        // watermark must be rejected on the sync plane (`<=`). Both sides are
        // milliseconds now (the token via `Claims::effective_iat_ms`).
        let user_id = Uuid::new_v4();
        invalidate_user_tokens(user_id);
        let map = invalidation_map().read().unwrap();
        let &(watermark_ms, _) = map.get(&user_id).unwrap();
        drop(map);
        // A token issued at the exact watermark millisecond (`iat_ms ==
        // watermark_ms`) is rejected by `<=`.
        assert!(
            is_token_invalidated(user_id, watermark_ms),
            "token at exact watermark ms must be rejected"
        );
        // A token issued one millisecond earlier is rejected.
        assert!(is_token_invalidated(user_id, watermark_ms - 1));
        // A token issued one millisecond later is accepted (the same-second
        // re-login case that #1933 wrongly rejected).
        assert!(!is_token_invalidated(user_id, watermark_ms + 1));
    }

    #[test]
    fn test_multiple_users_invalidated_independently() {
        let user_a = Uuid::new_v4();
        let user_b = Uuid::new_v4();
        // Millisecond issued-at one second before either invalidation.
        let before_ms = Utc::now().timestamp_millis() - 1000;

        invalidate_user_tokens(user_a);
        // user_a is invalidated, user_b is not
        assert!(is_token_invalidated(user_a, before_ms));
        assert!(!is_token_invalidated(user_b, before_ms));

        invalidate_user_tokens(user_b);
        // now both are invalidated for tokens issued before
        assert!(is_token_invalidated(user_a, before_ms));
        assert!(is_token_invalidated(user_b, before_ms));
    }

    #[test]
    fn test_invalidation_map_initialized_on_first_access() {
        // Calling is_token_invalidated on a never-seen user should not panic
        // and should return false, exercising the OnceLock init path
        let fresh = Uuid::new_v4();
        assert!(!is_token_invalidated(fresh, Utc::now().timestamp_millis()));
    }

    // -----------------------------------------------------------------------
    // Credential-change session invalidation — HTTP plane (issue #1636,
    // regression of #505). The HTTP auth middleware validates every request
    // through `validate_access_token_async`, which shares the
    // `invalidate_user_tokens` watermark map with the synchronous
    // `validate_access_token` exercised here. A password change calls
    // `invalidate_user_tokens(user_id)` (see
    // `api::handlers::users::change_password`), so a JWT minted before that
    // call MUST be rejected and a JWT minted after it MUST be accepted.
    //
    // This pins the invariant at the public `AuthService` token-validation
    // surface so a refactor that drops the `is_token_invalidated` consult
    // from `validate_access_token` is caught even when the lower-level
    // `is_token_invalidated` unit tests still pass against the orphaned
    // helper.
    // -----------------------------------------------------------------------

    /// Build a `super-secret`-keyed `AuthService` over a lazy (never-connected)
    /// pool. The sync `validate_access_token` path performs no DB I/O, so the
    /// lazy pool is sufficient and keeps this a pure unit test.
    fn invalidation_test_service() -> (AuthService, Arc<Config>) {
        let cfg = make_test_config();
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("connect_lazy never errors on construction");
        (AuthService::new(pool, cfg.clone()), cfg)
    }

    /// DB-backed variant of [`invalidation_test_service`] for tests that drive
    /// `validate_access_token_async` end-to-end. Since the async validator now
    /// re-stamps `is_admin` from the live `users` row (the admin-authz fix), the
    /// subject must be a real active DB row; an invalid/lazy pool would fail the
    /// `fetch_live_user_authz` read. Inserts an active NON-admin user with the
    /// given `user_id` (matching `make_test_user`'s default `is_admin = false`)
    /// and backdated watermarks so the credential-change check starts permissive
    /// and the *invalidation ordering* under test is the only discriminator.
    ///
    /// Returns `None` when `DATABASE_URL` is unset so these tests skip silently
    /// on offline `cargo test --lib`, matching the other DB-backed tests here.
    async fn invalidation_test_service_with_db(
        user_id: Uuid,
    ) -> Option<(AuthService, Arc<Config>, sqlx::PgPool)> {
        let pool = crate::testing::try_pool_with(5).await?;
        let username = format!("invtest_{}", &Uuid::new_v4().to_string()[..8]);
        // `privileges_changed_at` (migration 131, DEFAULT NOW()) joins the
        // watermark GREATEST; without this backdate the 120s aging of the
        // other columns is silently defeated and minted-now tokens race it.
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, failed_login_attempts, password_changed_at, \
             privileges_changed_at, created_at, updated_at) \
             VALUES ($1, $2, $3, 'unused', 'local', false, true, 0, \
             NOW() - INTERVAL '120 seconds', NOW() - INTERVAL '120 seconds', \
             NOW() - INTERVAL '120 seconds', NOW() - INTERVAL '120 seconds')",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .execute(&pool)
        .await
        .expect("insert invalidation test user");
        let cfg = make_test_config();
        Some((AuthService::new(pool.clone(), cfg.clone()), cfg, pool))
    }

    /// Drop a row inserted by [`invalidation_test_service_with_db`].
    async fn cleanup_invtest_user(pool: &sqlx::PgPool, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    /// Mint an access JWT for `user` with an explicit `iat` (seconds), signed
    /// with the service's configured secret — exactly the shape the HTTP
    /// middleware decodes.
    fn mint_access_token_at(cfg: &Config, user: &User, iat: i64) -> String {
        // Models a token whose `iat_ms` lands on the floored second boundary
        // (`iat * 1000`) — i.e. the conservative value a legacy token's
        // `effective_iat_ms` falls back to. Tests that need a specific
        // sub-second `iat_ms` use `mint_access_token_at_ms`.
        mint_access_token_at_ms(cfg, user, iat, iat.saturating_mul(1000))
    }

    /// Mint an access JWT with an explicit whole-second `iat` AND an explicit
    /// millisecond `iat_ms`, so tests can pin same-second sub-second ordering
    /// deterministically without relying on wall-clock crossing a second.
    fn mint_access_token_at_ms(cfg: &Config, user: &User, iat: i64, iat_ms: i64) -> String {
        let claims = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: false,
            allowed_repo_ids: None,
            iat,
            iat_ms: Some(iat_ms),
            exp: iat + 3600,
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        )
        .expect("encode access token")
    }

    // `#[tokio::test]`: `connect_lazy` defers connection but its pool
    // machinery still requires a Tokio reactor in scope on first touch. The
    // sync `validate_access_token` performs no DB I/O, so no real connection
    // is ever opened — the runtime is only needed for the lazy pool's
    // construction guard.
    #[tokio::test]
    async fn test_http_token_minted_before_password_change_is_rejected() {
        let (service, cfg) = invalidation_test_service();
        let user = make_test_user();

        // A token minted strictly before the credential change. We backdate
        // `iat` by 10 s so the invalidation watermark (now, or now+1) lands
        // strictly after it regardless of sub-second timing.
        let pre_change_iat = Utc::now().timestamp() - 10;
        let pre_change_token = mint_access_token_at(&cfg, &user, pre_change_iat);

        // Before the password change the token is accepted on the HTTP plane.
        assert!(
            service.validate_access_token(&pre_change_token).is_ok(),
            "freshly minted pre-change token should validate before invalidation"
        );

        // Password change fires `invalidate_user_tokens(user_id)`.
        invalidate_user_tokens(user.id);

        // The previously-valid token is now rejected — the #505 regression.
        let err = service
            .validate_access_token(&pre_change_token)
            .expect_err("pre-change token MUST be rejected after credential change");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "rejection must be an authentication failure, got {err:?}"
        );
    }

    #[tokio::test]
    async fn test_http_token_minted_after_password_change_is_accepted() {
        let (service, cfg) = invalidation_test_service();
        let user = make_test_user();

        // Credential change happens first.
        invalidate_user_tokens(user.id);

        // A token minted at least one whole second after the invalidation.
        // The watermark is `now`, so `now + 1` is strictly newer.
        let post_change_iat = Utc::now().timestamp() + 1;
        let post_change_token = mint_access_token_at(&cfg, &user, post_change_iat);

        assert!(
            service.validate_access_token(&post_change_token).is_ok(),
            "a token minted after the credential change MUST be accepted"
        );
    }

    /// Regression test for #1911: OIDC login self-invalidation race condition.
    ///
    /// The `authenticate_federated` flow calls `apply_role_mapping` (which now
    /// calls plain `invalidate_user_tokens`, full ms) immediately before
    /// `generate_tokens`. This is the invalidate-then-mint case: the freshly-
    /// minted JWT carries an `iat_ms` a few microseconds AFTER the invalidate,
    /// so `iat_ms > watermark` and `is_token_invalidated_replica_safe`'s strict
    /// `<` accepts it, while a pre-change token (`iat_ms < watermark`) is
    /// rejected. Numbers are pinned — no reliance on a wall-clock boundary.
    ///
    /// Uses the lazy (never-connected) pool — the in-memory cache populated
    /// by the invalidation serves the watermark without a DB round-trip.
    #[tokio::test]
    async fn test_oidc_login_token_not_self_invalidated() {
        let user = make_test_user();
        // DB-backed: the async validator re-stamps is_admin from the live row,
        // so the subject must exist. Skips silently without DATABASE_URL.
        let Some((service, cfg, pool)) = invalidation_test_service_with_db(user.id).await else {
            return;
        };

        // Anchor on the current second so the JWT `exp` is in the future and
        // the watermark is within the in-memory retention window; the
        // discriminator is the PINNED sub-second offset, not a clock boundary.
        let iat_sec = Utc::now().timestamp();
        let watermark_ms = iat_sec.saturating_mul(1000) + 141;

        // Step 1: simulate apply_role_mapping → invalidate_user_tokens (full ms).
        invalidate_user_tokens_at(user.id, watermark_ms);

        // Step 2: simulate generate_tokens immediately after — minted 1 ms later
        // in the SAME wall-clock second.
        let token = mint_access_token_at_ms(&cfg, &user, iat_sec, watermark_ms + 1);

        // The replica-safe async path (HTTP auth middleware) must accept this token.
        let result = service.validate_access_token_async(&token).await;
        assert!(
            result.is_ok(),
            "OIDC login token must not self-invalidate: {:?}",
            result.err(),
        );

        // A pre-change token (1 ms before the watermark, same second) must be
        // rejected.
        let old_token = mint_access_token_at_ms(&cfg, &user, iat_sec, watermark_ms - 1);
        let old_result = service.validate_access_token_async(&old_token).await;
        assert!(
            old_result.is_err(),
            "pre-invalidation token must be rejected"
        );

        cleanup_invtest_user(&pool, user.id).await;
    }

    // -----------------------------------------------------------------------
    // Sub-second (millisecond) `iat_ms` precision. With both the token's
    // issued-at and the credential-change watermark in milliseconds, a token
    // minted in the same wall-clock second as a change is ordered correctly:
    // pre-change rejected, post-change (even same second) accepted.
    // -----------------------------------------------------------------------

    /// The auth-gate case: a password change (full-precision
    /// `invalidate_user_tokens`) must reject a token minted in the SAME
    /// wall-clock second strictly before it, on both the sync and the
    /// replica-safe async plane. Numbers pinned.
    #[tokio::test]
    async fn test_password_change_rejects_same_second_pre_change_token() {
        let (service, cfg) = invalidation_test_service();
        let user = make_test_user();

        // Anchor on the current second (future `exp`, retained watermark);
        // PINNED sub-second offsets do the discriminating. Watermark at T.141;
        // the pre-change token was minted at T.000 — same second, earlier in ms.
        let iat_sec = Utc::now().timestamp();
        let watermark_ms = iat_sec.saturating_mul(1000) + 141;
        let token = mint_access_token_at_ms(&cfg, &user, iat_sec, iat_sec.saturating_mul(1000));

        invalidate_user_tokens_at(user.id, watermark_ms);

        // Sync plane (`<=`): same-second pre-change token rejected.
        assert!(
            service.validate_access_token(&token).is_err(),
            "sync plane must reject the same-second pre-change token"
        );
        // Replica-safe async plane (strict `<`, served from the in-memory
        // cache so no DB round-trip): same-second pre-change token rejected.
        assert!(
            service.validate_access_token_async(&token).await.is_err(),
            "async plane must reject the same-second pre-change token"
        );
    }

    /// The platform-gate case (the #1933 regression): an invalidate-then-relogin
    /// in the SAME wall-clock second must ACCEPT the new token while rejecting an
    /// older same-second token. This is the test that would have caught #1933.
    #[tokio::test]
    async fn test_same_second_relogin_after_invalidation_accepted() {
        let user = make_test_user();
        let Some((service, cfg, pool)) = invalidation_test_service_with_db(user.id).await else {
            return;
        };

        // Anchor on the current second; PINNED sub-second offsets discriminate.
        let iat_sec = Utc::now().timestamp();
        let watermark_ms = iat_sec.saturating_mul(1000) + 141;
        invalidate_user_tokens_at(user.id, watermark_ms);

        // NEW token minted 5 ms after the change, SAME second → accepted on
        // both planes.
        let new_token = mint_access_token_at_ms(&cfg, &user, iat_sec, watermark_ms + 5);
        assert!(
            service.validate_access_token(&new_token).is_ok(),
            "sync plane must accept the same-second post-change re-login"
        );
        assert!(
            service
                .validate_access_token_async(&new_token)
                .await
                .is_ok(),
            "async plane must accept the same-second post-change re-login (the #1933 regression)"
        );

        // OLD token minted 5 ms before the change, SAME second → rejected.
        let old_token = mint_access_token_at_ms(&cfg, &user, iat_sec, watermark_ms - 5);
        assert!(
            service.validate_access_token(&old_token).is_err(),
            "sync plane must still reject the same-second pre-change token"
        );
        assert!(
            service
                .validate_access_token_async(&old_token)
                .await
                .is_err(),
            "async plane must still reject the same-second pre-change token"
        );

        cleanup_invtest_user(&pool, user.id).await;
    }

    /// 10 rapid same-second re-logins (mirrors
    /// `test-admin-password-recovery.sh`'s `10/10` requirement): each iteration
    /// raises the watermark by 1 ms and mints a token 1 ms later; all 10 must
    /// validate. The seconds-granularity comparator gave `0/10` here under #1933.
    #[tokio::test]
    async fn test_ten_rapid_same_second_relogins_all_accepted() {
        let user = make_test_user();
        let Some((service, cfg, pool)) = invalidation_test_service_with_db(user.id).await else {
            return;
        };

        // Anchor on the current second; PINNED 1-ms steps discriminate.
        let iat_sec = Utc::now().timestamp();
        let base_ms = iat_sec.saturating_mul(1000) + 100;
        for i in 0..10 {
            let watermark_ms = base_ms + i;
            invalidate_user_tokens_at(user.id, watermark_ms);
            let token = mint_access_token_at_ms(&cfg, &user, iat_sec, watermark_ms + 1);
            assert!(
                service.validate_access_token(&token).is_ok(),
                "sync plane: same-second re-login #{i} must be accepted"
            );
            assert!(
                service.validate_access_token_async(&token).await.is_ok(),
                "async plane: same-second re-login #{i} must be accepted"
            );
        }

        cleanup_invtest_user(&pool, user.id).await;
    }

    /// Fresh-user same-second first login (#1173/rbac/mesh): the DB-read
    /// watermark is now full ms (creation `password_changed_at` e.g. ...787141).
    /// A real first login mints strictly later in wall-clock time, so its
    /// `iat_ms` exceeds the creation watermark even at full precision and is
    /// ACCEPTED — no floor needed. A subsequent real password change still
    /// REJECTS a same-second pre-change token. Numbers pinned.
    #[tokio::test]
    async fn test_fresh_user_same_second_first_login_accepted() {
        let user = make_test_user();
        let Some((service, cfg, pool)) = invalidation_test_service_with_db(user.id).await else {
            return;
        };

        // DB-derived creation watermark at full ms (sub-second creation
        // offset), anchored on the current second so the JWT `exp` is future
        // and the watermark stays within the retention window.
        let iat_sec = Utc::now().timestamp();
        let creation_ms = iat_sec.saturating_mul(1000) + 787;
        invalidate_user_tokens_at(user.id, creation_ms);

        // First login mints 50 ms later (strictly after creation) — SAME second.
        let fresh_login = mint_access_token_at_ms(&cfg, &user, iat_sec, creation_ms + 50);
        assert!(
            service
                .validate_access_token_async(&fresh_login)
                .await
                .is_ok(),
            "fresh-user same-second first login must be accepted (full-ms ordering)"
        );

        // A real password change at creation_ms + 200; a pre-change token at
        // creation_ms + 100 (minted before the change) must be rejected.
        invalidate_user_tokens_at(user.id, creation_ms + 200);
        let pre_change = mint_access_token_at_ms(&cfg, &user, iat_sec, creation_ms + 100);
        assert!(
            service
                .validate_access_token_async(&pre_change)
                .await
                .is_err(),
            "a same-second pre-change token must be rejected after a real password change"
        );

        cleanup_invtest_user(&pool, user.id).await;
    }

    /// Legacy token (no `iat_ms`) backward-compat: `effective_iat_ms` falls back
    /// to the floored `iat * 1000`, the conservative side. Against a same-second
    /// full-ms watermark such a token is REJECTED on both planes.
    #[tokio::test]
    async fn test_legacy_token_without_iat_ms_falls_back_to_floored_seconds() {
        let (service, cfg) = invalidation_test_service();
        let user = make_test_user();

        let iat_sec = Utc::now().timestamp();
        let legacy = Claims {
            sub: user.id,
            username: user.username.clone(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: iat_sec,
            iat_ms: None,
            exp: iat_sec + 3600,
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        // The fallback is exactly `iat * 1000`.
        assert_eq!(legacy.effective_iat_ms(), iat_sec.saturating_mul(1000));

        let token = encode(
            &Header::default(),
            &legacy,
            &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        )
        .expect("encode legacy token");

        // Same-second full-ms watermark (T.000 + 1 ms). The legacy token's
        // effective_iat_ms == T.000 < watermark → rejected on both planes.
        let watermark_ms = iat_sec.saturating_mul(1000) + 1;
        invalidate_user_tokens_at(user.id, watermark_ms);
        assert!(
            service.validate_access_token(&token).is_err(),
            "sync plane must reject a legacy same-second pre-change token (floored fallback)"
        );
        assert!(
            service.validate_access_token_async(&token).await.is_err(),
            "async plane must reject a legacy same-second pre-change token (floored fallback)"
        );
    }

    /// The exempt-caller variant operates in milliseconds: the calling token
    /// (`caller_iat_ms`) is exempt, while EVERY strictly-older token — including
    /// one from the SAME second (`caller_iat_ms - 1`) — is invalidated. This is
    /// the precision the seconds-granularity version lacked.
    #[test]
    fn test_except_caller_ms() {
        let user_id = Uuid::new_v4();
        // Anchor on the current second (so the watermark stays within the
        // in-memory retention window) with a PINNED sub-second part (537 ms) so
        // the same-second-older case is exercised deterministically.
        let caller_iat_ms = Utc::now().timestamp().saturating_mul(1000) + 537;

        invalidate_user_tokens_except_caller(user_id, caller_iat_ms);

        // The watermark is `caller_iat_ms - 1`: the calling token
        // (`caller_iat_ms <= caller_iat_ms - 1` is false) survives.
        assert!(
            !is_token_invalidated(user_id, caller_iat_ms),
            "the calling token must be exempt"
        );
        // An older token from the SAME second (one ms earlier) is invalidated.
        assert!(
            is_token_invalidated(user_id, caller_iat_ms - 1),
            "an older same-second token must be invalidated (ms precision)"
        );
        // A token from several seconds earlier is invalidated.
        assert!(
            is_token_invalidated(user_id, caller_iat_ms - 5000),
            "a strictly older token must be invalidated"
        );
    }

    /// `invalidate_other_sessions` (the extracted #1394 helper) must exempt the
    /// calling session when a JWT `iat` is supplied and fall back to killing
    /// ALL sessions for a non-JWT caller (`None`).
    #[test]
    fn test_invalidate_other_sessions_exempts_caller_with_iat() {
        let user_id = Uuid::new_v4();
        let caller_iat_ms = Utc::now().timestamp().saturating_mul(1000) + 421;

        invalidate_other_sessions(user_id, Some(caller_iat_ms));

        // Caller's own token survives; strictly-older tokens (incl. same-second)
        // are invalidated — identical to `invalidate_user_tokens_except_caller`.
        assert!(
            !is_token_invalidated(user_id, caller_iat_ms),
            "the calling session must be exempt when its iat is supplied"
        );
        assert!(
            is_token_invalidated(user_id, caller_iat_ms - 1),
            "an older same-second session must be invalidated"
        );
        assert!(
            is_token_invalidated(user_id, caller_iat_ms - 5000),
            "a strictly older session must be invalidated"
        );
    }

    /// A non-JWT caller (`None`) has no session to exempt, so every session —
    /// including one minted at the current instant — is invalidated (the legacy
    /// #1146 "invalidate everything" semantic).
    #[test]
    fn test_invalidate_other_sessions_none_kills_all() {
        let user_id = Uuid::new_v4();
        // A token minted "now" (its iat is <= the NOW() watermark this helper
        // writes for the None case).
        let now_token_iat_ms = Utc::now().timestamp_millis();

        invalidate_other_sessions(user_id, None);

        assert!(
            is_token_invalidated(user_id, now_token_iat_ms),
            "a None (non-JWT) caller must invalidate all sessions, keeping none"
        );
    }

    /// The in-memory watermark write is monotonic: a later, lower watermark
    /// (e.g. a stale DB fetch arriving after a fresh password-change
    /// invalidation) must NOT lower the recorded watermark.
    #[test]
    fn test_watermark_monotonic_no_stale_lowering() {
        let user_id = Uuid::new_v4();
        let high_ms = Utc::now().timestamp_millis();
        let low_ms = high_ms - 60_000; // one minute earlier (a stale fetch)

        // Record the high watermark (the real password change), then attempt
        // to lower it with a stale value.
        invalidate_user_tokens_at(user_id, high_ms);
        invalidate_user_tokens_at(user_id, low_ms);

        let stored = {
            let map = invalidation_map().read().unwrap();
            map.get(&user_id).map(|&(ms, _)| ms).unwrap()
        };
        assert_eq!(
            stored, high_ms,
            "a later, lower watermark must not lower the stored watermark"
        );

        // A token at the low watermark (in ms) is still rejected (the high
        // watermark dominates).
        assert!(
            is_token_invalidated(user_id, low_ms),
            "the high watermark must keep rejecting pre-change tokens"
        );
    }

    // -----------------------------------------------------------------------
    // #2245: app-clock `iat_ms` vs DB-clock watermark skew tolerance.
    //
    // `fetch_credential_change_watermark` shifts the DB-clock timestamp down
    // by `CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS` at ingestion; the replica-
    // safe check then rejects with strict `<`. These tests pin the combined
    // decision — `iat_ms < apply_db_clock_skew_tolerance(db_watermark_ms)` —
    // which is exactly the comparison a token faces against a freshly-read
    // DB watermark.
    // -----------------------------------------------------------------------

    /// A token whose `iat_ms` equals the raw DB watermark must be accepted
    /// (strict `<` already allowed the equal case pre-#2245; the tolerance
    /// must not regress it).
    #[test]
    fn test_db_skew_iat_exactly_at_db_watermark_accepted() {
        let db_watermark_ms = Utc::now().timestamp_millis();
        let iat_ms = db_watermark_ms;
        assert!(
            iat_ms >= apply_db_clock_skew_tolerance(db_watermark_ms),
            "iat exactly at the DB watermark must pass"
        );
    }

    /// The #2245 defect case: the app host clock lags Postgres by ~1 s, so a
    /// token minted strictly AFTER the credential change carries an `iat_ms`
    /// 1 s BEFORE the DB-clock watermark. Within the tolerance it must now be
    /// accepted (pre-fix: spurious 401).
    #[test]
    fn test_db_skew_iat_within_tolerance_accepted() {
        let db_watermark_ms = Utc::now().timestamp_millis();
        let iat_ms = db_watermark_ms - 1_000; // 1 s behind: NTP-level skew
        assert!(
            iat_ms >= apply_db_clock_skew_tolerance(db_watermark_ms),
            "iat within the skew tolerance must pass (the #2245 fix)"
        );
        // Exact edge: iat at watermark - tolerance still passes (strict `<`).
        let iat_edge_ms = db_watermark_ms - CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS;
        assert!(
            iat_edge_ms >= apply_db_clock_skew_tolerance(db_watermark_ms),
            "iat exactly at the tolerance edge must pass"
        );
    }

    /// A token minted well before the credential change (beyond any plausible
    /// clock skew) must still be rejected — the tolerance must not defeat the
    /// watermark's purpose of killing stale pre-change tokens.
    #[test]
    fn test_db_skew_iat_beyond_tolerance_rejected() {
        let db_watermark_ms = Utc::now().timestamp_millis();
        // One millisecond past the tolerance edge: rejected.
        let iat_just_past_ms = db_watermark_ms - CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS - 1;
        assert!(
            iat_just_past_ms < apply_db_clock_skew_tolerance(db_watermark_ms),
            "iat one ms beyond the tolerance must be rejected"
        );
        // A genuinely stale token (minted a minute before the change).
        let iat_stale_ms = db_watermark_ms - 60_000;
        assert!(
            iat_stale_ms < apply_db_clock_skew_tolerance(db_watermark_ms),
            "a genuinely pre-change token must still be rejected"
        );
    }

    /// The tolerance is a bounded, security-reviewed window; a change to the
    /// constant should be deliberate, not incidental.
    #[test]
    fn test_db_skew_tolerance_is_narrow() {
        assert!(
            (1_000..=2_000).contains(&CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS),
            "the skew tolerance must stay a narrow 1-2s window; widening it \
             weakens credential-change invalidation and needs security review"
        );
    }

    // -----------------------------------------------------------------------
    // API-token cache invalidation on user deactivation (issue #931)
    // -----------------------------------------------------------------------

    #[test]
    fn test_invalidate_user_token_cache_entries_marks_user() {
        let user_id = Uuid::new_v4();
        let cached_at = Instant::now();
        // Sleep so the invalidation timestamp is strictly after `cached_at`.
        std::thread::sleep(std::time::Duration::from_millis(10));
        invalidate_user_token_cache_entries(user_id);
        assert!(is_user_api_tokens_invalidated_after(user_id, cached_at));
    }

    #[test]
    fn test_user_invalidation_does_not_affect_other_users() {
        let target = Uuid::new_v4();
        let other = Uuid::new_v4();
        let cached_at = Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(10));
        invalidate_user_token_cache_entries(target);
        assert!(is_user_api_tokens_invalidated_after(target, cached_at));
        assert!(!is_user_api_tokens_invalidated_after(other, cached_at));
    }

    #[test]
    fn test_cache_entry_inserted_after_invalidation_is_kept() {
        let user_id = Uuid::new_v4();
        invalidate_user_token_cache_entries(user_id);
        std::thread::sleep(std::time::Duration::from_millis(10));
        // A fresh cache entry inserted AFTER the invalidation timestamp
        // should not be rejected (the user has been re-validated against the DB).
        let cached_at = Instant::now();
        assert!(!is_user_api_tokens_invalidated_after(user_id, cached_at));
    }

    #[test]
    fn test_unknown_user_is_not_api_token_invalidated() {
        let unknown = Uuid::new_v4();
        assert!(!is_user_api_tokens_invalidated_after(
            unknown,
            Instant::now()
        ));
    }

    #[test]
    fn test_flush_user_token_cache_entries_removes_only_target_user() {
        // Construct two cache entries for different users in a synthetic cache
        // and verify the flush helper only drops entries matching the user_id.
        let user_a = Uuid::new_v4();
        let user_b = Uuid::new_v4();

        fn make_entry(id: Uuid) -> CachedApiTokenEntry {
            CachedApiTokenEntry {
                validation: ApiTokenValidation {
                    user: User {
                        id,
                        username: format!("u-{}", id),
                        email: "x@example.com".to_string(),
                        password_hash: None,
                        display_name: None,
                        auth_provider: AuthProvider::Local,
                        external_id: None,
                        is_admin: false,
                        is_active: true,
                        is_service_account: false,
                        must_change_password: false,
                        totp_secret: None,
                        totp_enabled: false,
                        totp_backup_codes: None,
                        totp_verified_at: None,
                        failed_login_attempts: 0,
                        locked_until: None,
                        last_failed_login_at: None,
                        password_changed_at: Utc::now(),
                        last_login_at: None,
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                    },
                    scopes: vec![],
                    allowed_repo_ids: AccessScope::Admin,
                    expires_at: None,
                    token_id: uuid::Uuid::nil(),
                },
                token_id: Uuid::new_v4(),
                expires_at: None,
                repo_selector: None,
            }
        }

        let cache: RwLock<HashMap<String, (CachedApiTokenEntry, Instant)>> =
            RwLock::new(HashMap::new());
        {
            let mut w = cache.write().unwrap();
            w.insert("key-a".to_string(), (make_entry(user_a), Instant::now()));
            w.insert("key-b".to_string(), (make_entry(user_b), Instant::now()));
        }

        // Apply the same retain logic the AuthService method uses.
        let removed = {
            let mut w = cache.write().unwrap();
            let before = w.len();
            w.retain(|_, (entry, _)| entry.validation.user.id != user_a);
            before - w.len()
        };
        assert_eq!(removed, 1);

        let r = cache.read().unwrap();
        assert!(r.get("key-a").is_none(), "user_a entry should be flushed");
        assert!(r.get("key-b").is_some(), "user_b entry must remain");
    }

    #[test]
    fn test_reactivation_then_redeactivation_invalidates_again() {
        // Regression test for LOW-1: false -> true -> false sequence must
        // re-mark the invalidation timestamp on the second deactivation, so
        // any cache entry inserted during the brief active window is
        // rejected by the cache-hit check.
        let user_id = Uuid::new_v4();

        // First deactivation.
        invalidate_user_token_cache_entries(user_id);
        std::thread::sleep(std::time::Duration::from_millis(10));

        // Re-activation: NO invalidation by the handler. A fresh cache entry
        // would be admitted by the cache-hit check (cached_at > invalidated_at).
        let cached_during_active_window = Instant::now();
        assert!(
            !is_user_api_tokens_invalidated_after(user_id, cached_during_active_window),
            "fresh entry cached after first deactivation must pass while user is reactivated"
        );

        std::thread::sleep(std::time::Duration::from_millis(10));

        // Second deactivation must overwrite the timestamp so the entry
        // cached during the active window is now rejected.
        invalidate_user_token_cache_entries(user_id);
        assert!(
            is_user_api_tokens_invalidated_after(user_id, cached_during_active_window),
            "entry cached before second deactivation must be rejected"
        );
    }

    #[test]
    fn test_register_for_global_flush_drops_matching_cache_entries() {
        // LOW-6: invalidate_user_token_cache_entries must also flush matching
        // entries from any registered long-lived AuthService cache, not just
        // mark them stale via the global timestamp map.
        //
        // We construct a standalone Arc<TokenCacheMap> and register a Weak
        // pointer to it directly with the global registry. This exercises
        // the same code path that AuthService::register_for_global_flush
        // uses, without needing a Tokio context for sqlx pool construction.

        fn make_entry(id: Uuid) -> CachedApiTokenEntry {
            CachedApiTokenEntry {
                validation: ApiTokenValidation {
                    user: User {
                        id,
                        username: format!("u-{}", id),
                        email: "x@test.local".to_string(),
                        password_hash: None,
                        display_name: None,
                        auth_provider: AuthProvider::Local,
                        external_id: None,
                        is_admin: false,
                        is_active: true,
                        is_service_account: false,
                        must_change_password: false,
                        totp_secret: None,
                        totp_enabled: false,
                        totp_backup_codes: None,
                        totp_verified_at: None,
                        failed_login_attempts: 0,
                        locked_until: None,
                        last_failed_login_at: None,
                        password_changed_at: Utc::now(),
                        last_login_at: None,
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                    },
                    scopes: vec![],
                    allowed_repo_ids: AccessScope::Admin,
                    expires_at: None,
                    token_id: uuid::Uuid::nil(),
                },
                token_id: Uuid::new_v4(),
                expires_at: None,
                repo_selector: None,
            }
        }

        let user_a = Uuid::new_v4();
        let user_b = Uuid::new_v4();

        let cache: Arc<TokenCacheMap> = Arc::new(RwLock::new(HashMap::new()));
        {
            let mut w = cache.write().unwrap();
            w.insert(
                format!("key-a-{}", user_a),
                (make_entry(user_a), Instant::now()),
            );
            w.insert(
                format!("key-b-{}", user_b),
                (make_entry(user_b), Instant::now()),
            );
        }

        // Register the cache with the global registry, mirroring what
        // AuthService::register_for_global_flush does internally.
        if let Ok(mut registry) = auth_token_cache_registry().write() {
            registry.push(Arc::downgrade(&cache));
        }

        // Invalidating user_a should flush key-a from the registered cache
        // and leave key-b untouched.
        invalidate_user_token_cache_entries(user_a);
        let r = cache.read().unwrap();
        assert!(
            r.get(&format!("key-a-{}", user_a)).is_none(),
            "registered cache must drop matching entry"
        );
        assert!(
            r.get(&format!("key-b-{}", user_b)).is_some(),
            "unrelated entry must survive"
        );
    }

    #[test]
    fn test_dropped_cache_weak_is_pruned_from_registry() {
        // The registry holds Weak<TokenCacheMap>. When the underlying Arc
        // is dropped, the next call to invalidate_user_token_cache_entries
        // should prune the dead Weak so the registry doesn't grow unbounded.
        let registry_size_before = auth_token_cache_registry().read().unwrap().len();

        // Register a cache, then drop its Arc.
        {
            let cache: Arc<TokenCacheMap> = Arc::new(RwLock::new(HashMap::new()));
            if let Ok(mut registry) = auth_token_cache_registry().write() {
                registry.push(Arc::downgrade(&cache));
            }
            // cache goes out of scope here.
        }

        // Trigger the prune path.
        invalidate_user_token_cache_entries(Uuid::new_v4());

        let registry_size_after = auth_token_cache_registry().read().unwrap().len();
        assert!(
            registry_size_after <= registry_size_before,
            "registry should not grow after dropped Arc and one invalidation: \
             before={}, after={}",
            registry_size_before,
            registry_size_after
        );
    }

    #[test]
    fn test_prune_stale_user_token_invalidations_handles_empty_map() {
        // The periodic prune helper should always succeed with no entries.
        let dropped = prune_stale_user_token_invalidations();
        // We can't predict the global state across tests, but the helper
        // must not panic and must return a number.
        let _ = dropped;
    }

    #[test]
    fn test_decode_rejects_alg_none_token() {
        let config = make_test_config();
        let decoding_key = DecodingKey::from_secret(config.jwt_secret.as_bytes());
        let header_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(br#"{"alg":"none","typ":"JWT"}"#)
        };
        let claims = Claims {
            sub: Uuid::new_v4(),
            username: "attacker".to_string(),
            email: "evil@test.com".to_string(),
            is_admin: true,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: Utc::now().timestamp(),
            iat_ms: None,
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        let payload_json = serde_json::to_vec(&claims).unwrap();
        let payload_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload_json)
        };
        let forged_token = format!("{}.{}.", header_b64, payload_b64);
        let validation = Validation::new(Algorithm::HS256);
        let result = decode::<Claims>(&forged_token, &decoding_key, &validation);
        assert!(result.is_err(), "alg=none token must be rejected");
    }

    // -----------------------------------------------------------------------
    // Account lockout (pure function tests, no DB)
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_account_locked_returns_false_when_no_lock() {
        let now = Utc::now();
        assert!(!AuthService::is_account_locked(None, now));
    }

    #[test]
    fn test_is_account_locked_returns_true_when_lock_in_future() {
        let now = Utc::now();
        let locked_until = now + Duration::minutes(15);
        assert!(AuthService::is_account_locked(Some(locked_until), now));
    }

    #[test]
    fn test_is_account_locked_returns_false_when_lock_expired() {
        let now = Utc::now();
        let locked_until = now - Duration::minutes(1);
        assert!(!AuthService::is_account_locked(Some(locked_until), now));
    }

    /// GHSA-xr4h-42j7-f7g9: the second-factor budget follows the account
    /// lockout threshold, and stays on when that is 0 (password lockout off).
    #[test]
    fn totp_failure_threshold_follows_the_lockout_threshold_and_never_turns_off() {
        assert_eq!(totp_failure_threshold(5), 5);
        assert_eq!(totp_failure_threshold(1), 1);
        assert_eq!(totp_failure_threshold(10), 10);
        assert_eq!(totp_failure_threshold(0), DEFAULT_TOTP_FAILURE_THRESHOLD);
        // Review: a raised password threshold does not loosen the budget.
        assert_eq!(totp_failure_threshold(12), MAX_TOTP_FAILURE_THRESHOLD);
        assert_eq!(totp_failure_threshold(u32::MAX), MAX_TOTP_FAILURE_THRESHOLD);
    }

    /// Review: the second-factor lock duration cannot overflow the interval.
    #[test]
    fn totp_lock_minutes_are_clamped() {
        assert_eq!(totp_lock_minutes(30), 30);
        assert_eq!(totp_lock_minutes(0), 1);
        assert_eq!(totp_lock_minutes(-5), 1);
        assert_eq!(totp_lock_minutes(i64::MAX), MAX_TOTP_LOCK_MINUTES);
    }

    #[test]
    fn test_should_lock_returns_none_below_threshold() {
        let now = Utc::now();
        let result = AuthService::should_lock(3, 5, 30, now);
        assert!(result.is_none());
    }

    #[test]
    fn test_should_lock_returns_timestamp_at_threshold() {
        let now = Utc::now();
        let result = AuthService::should_lock(5, 5, 30, now);
        assert!(result.is_some());
        let lock_time = result.unwrap();
        // Lock should be 30 minutes in the future
        let expected = now + Duration::minutes(30);
        assert!((lock_time - expected).num_seconds().abs() < 2);
    }

    #[test]
    fn test_should_lock_returns_timestamp_above_threshold() {
        let now = Utc::now();
        let result = AuthService::should_lock(8, 5, 30, now);
        assert!(result.is_some());
    }

    #[test]
    fn test_should_lock_returns_none_when_threshold_is_zero() {
        let now = Utc::now();
        // threshold = 0 means lockout is disabled
        let result = AuthService::should_lock(100, 0, 30, now);
        assert!(result.is_none());
    }

    #[test]
    fn test_should_lock_custom_duration() {
        let now = Utc::now();
        let result = AuthService::should_lock(3, 3, 60, now);
        assert!(result.is_some());
        let lock_time = result.unwrap();
        let expected = now + Duration::minutes(60);
        assert!((lock_time - expected).num_seconds().abs() < 2);
    }

    #[test]
    fn test_should_lock_single_attempt_threshold() {
        let now = Utc::now();
        // Lock after a single failed attempt
        let result = AuthService::should_lock(1, 1, 10, now);
        assert!(result.is_some());
    }

    // Truth table for `failed_attempt_is_locked`: a rejected attempt counts as
    // locked when it just crossed the threshold (newly_locked) OR when the
    // account's existing lock was still holding (already_locked). Since #3504
    // that selects the security log line only; the client-facing message is
    // the same either way.
    #[test]
    fn test_failed_attempt_is_locked_neither() {
        assert!(!AuthService::failed_attempt_is_locked(false, false));
    }

    #[test]
    fn test_failed_attempt_is_locked_newly_locked_only() {
        assert!(AuthService::failed_attempt_is_locked(true, false));
    }

    #[test]
    fn test_failed_attempt_is_locked_already_locked_only() {
        assert!(AuthService::failed_attempt_is_locked(false, true));
    }

    #[test]
    fn test_failed_attempt_is_locked_both() {
        assert!(AuthService::failed_attempt_is_locked(true, true));
    }

    // -----------------------------------------------------------------------
    // is_password_expired
    // -----------------------------------------------------------------------

    #[test]
    fn test_password_expiry_disabled_when_zero() {
        let now = Utc::now();
        let changed_at = now - Duration::days(365);
        assert!(!AuthService::is_password_expired(changed_at, 0, now));
    }

    #[test]
    fn test_password_not_expired_within_window() {
        let now = Utc::now();
        let changed_at = now - Duration::days(10);
        assert!(!AuthService::is_password_expired(changed_at, 90, now));
    }

    #[test]
    fn test_password_expired_after_window() {
        let now = Utc::now();
        let changed_at = now - Duration::days(91);
        assert!(AuthService::is_password_expired(changed_at, 90, now));
    }

    #[test]
    fn test_password_expired_exactly_on_boundary() {
        let now = Utc::now();
        let changed_at = now - Duration::days(90);
        // Password changed exactly 90 days ago with a 90-day policy: expired
        assert!(AuthService::is_password_expired(changed_at, 90, now));
    }

    #[test]
    fn test_password_just_changed_not_expired() {
        let now = Utc::now();
        assert!(!AuthService::is_password_expired(now, 1, now));
    }

    #[test]
    fn test_password_expiry_one_day_policy() {
        let now = Utc::now();
        let changed_at = now - Duration::hours(25);
        assert!(AuthService::is_password_expired(changed_at, 1, now));
    }

    // -----------------------------------------------------------------------
    // AuthService::new and db() accessor (#930 review hardening). These are
    // shape-only checks — `connect_lazy` constructs a pool without contacting
    // the database, which is sufficient for verifying that the constructor
    // populates every field and that `db()` returns the same handle.
    // -----------------------------------------------------------------------

    fn lazy_pool() -> sqlx::PgPool {
        sqlx::PgPool::connect_lazy("postgres://invalid:invalid@127.0.0.1:1/invalid")
            .expect("connect_lazy never errors on construction")
    }

    #[tokio::test]
    async fn test_auth_service_new_constructs_with_lazy_pool() {
        let pool = lazy_pool();
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);
        // The accessor is the only public way to retrieve the pool; checking
        // that it returns a usable reference confirms the constructor stored
        // it and that `db()` does not perform any extra work.
        let db_ref: &sqlx::PgPool = service.db();
        // PgPool exposes `size()` which returns 0 for a never-connected pool;
        // the call must not panic.
        let _ = db_ref.size();
    }

    // -----------------------------------------------------------------------
    // deactivate_missing_users requires a real database. The CI coverage job
    // boots a postgres service and exposes DATABASE_URL; if it is missing
    // (e.g. local `cargo test --lib` without docker compose) the test exits
    // early so it never gates a developer who is not running the full stack.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_deactivate_missing_users_no_targets_returns_zero() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return, // No DB: silently skip; covered in CI.
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return, // DB not reachable: skip.
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool, cfg);
        // No federated SAML users exist in the smoke schema, so the UPDATE
        // affects zero rows. The branch we want to cover is the body of the
        // function (the SQL execute and the rows_affected unwrap), not the
        // post-condition: assert simply that it does not error.
        let result = service
            .deactivate_missing_users(AuthProvider::Saml, &[])
            .await;
        assert!(
            result.is_ok(),
            "deactivate_missing_users with no targets must succeed, got: {result:?}"
        );
        assert_eq!(result.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_authenticate_federated_with_scope_embeds_access_repo_scope() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);

        let suffix = &Uuid::new_v4().to_string()[..8];
        let creds = FederatedCredentials {
            external_id: format!("ci-ext-{suffix}"),
            username: format!("ci_scope_{suffix}"),
            email: format!("ci_scope_{suffix}@test.local"),
            display_name: Some("CI Scoped User".to_string()),
            groups: vec!["ci".to_string()],
            required_admin_group: None,
            auto_create_users: true,
            provider_id: None,
        };
        let expected_scope = Some(vec![Uuid::new_v4(), Uuid::new_v4()]);

        let (user, tokens) = service
            .authenticate_federated_with_scope(AuthProvider::Ci, creds, expected_scope.clone())
            .await
            .expect("federated scoped auth should succeed");

        let access_claims = service
            .decode_token(&tokens.access_token)
            .expect("decode access")
            .claims;
        assert_eq!(access_claims.token_type, "access");
        assert_eq!(access_claims.allowed_repo_ids, expected_scope);

        let refresh_claims = service
            .decode_token(&tokens.refresh_token)
            .expect("decode refresh")
            .claims;
        assert_eq!(refresh_claims.token_type, "refresh");
        // The refresh token carries the restriction so a refresh keeps it (#4261).
        assert_eq!(refresh_claims.allowed_repo_ids, expected_scope);

        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM user_roles WHERE user_id = $1", user.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user.id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_ldap_web_login_keeps_admin_deactivation_4933() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let service = AuthService::new(pool.clone(), make_test_config());

        let suffix = &Uuid::new_v4().to_string()[..8];
        let username = format!("ldap_disabled_{suffix}");
        let external_id = format!("uid={username},ou=people,dc=example,dc=com");
        let user_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, auth_provider, external_id, is_active, \
             is_admin, is_service_account, must_change_password) \
             VALUES ($1, $2, $3, 'ldap'::auth_provider, $4, false, false, false, false)",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .bind(&external_id)
        .execute(&pool)
        .await
        .expect("insert deactivated LDAP user");

        let creds = FederatedCredentials {
            external_id,
            username: username.clone(),
            email: format!("{username}@test.local"),
            display_name: Some("Deactivated LDAP User".to_string()),
            groups: Vec::new(),
            required_admin_group: None,
            auto_create_users: true,
            provider_id: None,
        };

        let result = service
            .authenticate_federated(AuthProvider::Ldap, creds)
            .await;
        assert!(
            matches!(result, Err(AppError::Authentication(_))),
            "a deactivated LDAP account must not receive web-login tokens"
        );

        let is_active: bool = sqlx::query_scalar("SELECT is_active FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("read user after login attempt");
        assert!(
            !is_active,
            "a successful directory bind must not undo an admin deactivation (web login \
             must match the Basic-auth passthrough)"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_authenticate_federated_with_scope_none_is_unrestricted() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);

        let suffix = &Uuid::new_v4().to_string()[..8];
        let creds = FederatedCredentials {
            external_id: format!("ci-ext-none-{suffix}"),
            username: format!("ci_none_{suffix}"),
            email: format!("ci_none_{suffix}@test.local"),
            display_name: Some("CI Unrestricted User".to_string()),
            groups: vec!["ci".to_string()],
            required_admin_group: None,
            auto_create_users: true,
            provider_id: None,
        };

        let (user, tokens) = service
            .authenticate_federated_with_scope(AuthProvider::Ci, creds, None)
            .await
            .expect("federated auth should succeed");

        let access_claims = service
            .decode_token(&tokens.access_token)
            .expect("decode access")
            .claims;
        assert_eq!(access_claims.token_type, "access");
        assert_eq!(access_claims.allowed_repo_ids, None);

        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM user_roles WHERE user_id = $1", user.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user.id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // #5483: federated accounts are bound to the provider that created them.
    // -----------------------------------------------------------------------

    #[test]
    fn match_federated_account_binds_to_the_provider_5483() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let (user_a, user_b, legacy) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        use FederatedAccountMatch::*;

        assert_eq!(match_federated_account(&[], Some(a)), New);
        assert_eq!(
            match_federated_account(&[(user_a, Some(a))], Some(a)),
            Existing(user_a)
        );
        // The same subject at another provider of the type is not this account.
        assert_eq!(match_federated_account(&[(user_a, Some(a))], Some(b)), New);
        assert_eq!(
            match_federated_account(&[(user_a, Some(a)), (user_b, Some(b))], Some(b)),
            Existing(user_b)
        );
        // An unattributed account is never claimed, nor duplicated.
        assert_eq!(
            match_federated_account(&[(legacy, None)], Some(a)),
            Unlinked(legacy)
        );
        assert_eq!(
            match_federated_account(&[(legacy, None), (user_a, Some(a))], Some(a)),
            Existing(user_a)
        );
        // No provider (CI service accounts): the type-wide match, unchanged.
        assert_eq!(
            match_federated_account(&[(legacy, None)], None),
            Existing(legacy)
        );
        assert_eq!(match_federated_account(&[], None), New);
    }

    fn fed_creds_5483(sub: &str, username: &str, provider_id: Uuid) -> FederatedCredentials {
        FederatedCredentials {
            external_id: sub.to_string(),
            username: username.to_string(),
            email: format!("{username}@test.local"),
            display_name: None,
            groups: Vec::new(),
            required_admin_group: None,
            auto_create_users: true,
            provider_id: Some(provider_id),
        }
    }

    async fn delete_users_by_external_id_5483(pool: &sqlx::PgPool, external_id: &str) {
        for sql in [
            "DELETE FROM refresh_token_jti WHERE user_id IN \
             (SELECT id FROM users WHERE external_id = $1)",
            "DELETE FROM user_roles WHERE user_id IN \
             (SELECT id FROM users WHERE external_id = $1)",
        ] {
            let _ = sqlx::query(sql).bind(external_id).execute(pool).await;
        }
        let _ = sqlx::query("DELETE FROM users WHERE external_id = $1")
            .bind(external_id)
            .execute(pool)
            .await;
    }

    /// Two providers of one type that issue the same subject (two GitLab
    /// instances numbering users from one, the default `emailAddress`
    /// NameID, the same DN in two directories): the second provider's user
    /// gets its own account and the first provider's account is left alone.
    /// Covers OIDC, SAML and LDAP.
    #[tokio::test]
    async fn test_same_subject_at_two_providers_is_two_accounts_5483() {
        let Some(pool) = crate::testing::try_pool_with(4).await else {
            return;
        };
        let service = AuthService::new(pool.clone(), make_test_config());
        for kind in [AuthProvider::Oidc, AuthProvider::Saml, AuthProvider::Ldap] {
            let (provider_a, provider_b) = (Uuid::new_v4(), Uuid::new_v4());
            let suffix = &Uuid::new_v4().simple().to_string()[..12];
            let sub = format!("5483-sub-{suffix}");

            let victim = service
                .sync_federated_user(
                    kind,
                    &fed_creds_5483(&sub, &format!("victim_{suffix}"), provider_a),
                )
                .await
                .expect("first provider provisions its user");
            sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
                .bind(victim.id)
                .execute(&pool)
                .await
                .expect("make the victim an admin");

            let other = service
                .sync_federated_user(
                    kind,
                    &fed_creds_5483(&sub, &format!("intruder_{suffix}"), provider_b),
                )
                .await
                .expect("second provider provisions its own user");
            assert_ne!(
                other.id, victim.id,
                "{kind:?}: same subject at another provider took over"
            );
            assert!(
                !other.is_admin,
                "{kind:?}: the new account must not inherit is_admin"
            );

            let (username, email, bound): (String, String, Option<Uuid>) =
                sqlx::query_as("SELECT username, email, auth_provider_id FROM users WHERE id = $1")
                    .bind(victim.id)
                    .fetch_one(&pool)
                    .await
                    .expect("read victim");
            assert_eq!(username, format!("victim_{suffix}"), "{kind:?}");
            assert_eq!(email, format!("victim_{suffix}@test.local"), "{kind:?}");
            assert_eq!(bound, Some(provider_a), "{kind:?}");

            // Each provider keeps resolving to its own account.
            let again = service
                .sync_federated_user(
                    kind,
                    &fed_creds_5483(&sub, &format!("victim_{suffix}"), provider_a),
                )
                .await
                .expect("first provider signs in again");
            assert_eq!(again.id, victim.id, "{kind:?}");
            let again_b = service
                .sync_federated_user(
                    kind,
                    &fed_creds_5483(&sub, &format!("intruder_{suffix}"), provider_b),
                )
                .await
                .expect("second provider signs in again");
            assert_eq!(again_b.id, other.id, "{kind:?}");

            delete_users_by_external_id_5483(&pool, &sub).await;
        }
    }

    /// An account from before provider binding, when the upgrade could not
    /// tell which provider created it: refused (403, audited), neither
    /// claimed nor duplicated, until an administrator links it.
    #[tokio::test]
    async fn test_unlinked_federated_account_is_refused_until_linked_5483() {
        let Some(pool) = crate::testing::try_pool_with(4).await else {
            return;
        };
        let service = AuthService::new(pool.clone(), make_test_config());
        let provider = Uuid::new_v4();
        let suffix = &Uuid::new_v4().simple().to_string()[..12];
        let sub = format!("5483-legacy-{suffix}");
        let username = format!("legacy_{suffix}");
        let legacy_id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (username, email, auth_provider, external_id, is_admin) \
             VALUES ($1, $2, 'saml', $3, true) RETURNING id",
        )
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .bind(&sub)
        .fetch_one(&pool)
        .await
        .expect("seed an unattributed SAML account");

        let mut creds = fed_creds_5483(&sub, &format!("claimant_{suffix}"), provider);
        creds.email = format!("claimant_{suffix}@test.local");
        let err = service
            .authenticate_federated(AuthProvider::Saml, creds.clone())
            .await
            .expect_err("an unattributed account must not be signed in to");
        assert!(
            matches!(&err, AppError::Authorization(m) if m.contains("link the account")),
            "{err:?}"
        );

        let rows: Vec<(Uuid, String, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, username, auth_provider_id FROM users WHERE external_id = $1",
        )
        .bind(&sub)
        .fetch_all(&pool)
        .await
        .expect("read accounts");
        assert_eq!(
            rows,
            vec![(legacy_id, username.clone(), None)],
            "the legacy account must be untouched and no second account created"
        );

        let mut audited = false;
        for _ in 0..100 {
            audited = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM audit_log \
                 WHERE action = 'LOGIN_FAILED' AND resource_id = $1 \
                   AND details->>'reason' = $2 AND details->>'provider' = 'saml')",
            )
            .bind(legacy_id)
            .bind(FEDERATED_ACCOUNT_UNLINKED)
            .fetch_one(&pool)
            .await
            .expect("read audit");
            if audited {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(audited, "the refusal must leave a LOGIN_FAILED audit row");

        // The administrator's relink from the upgrade notes.
        sqlx::query("UPDATE users SET auth_provider_id = $1 WHERE id = $2")
            .bind(provider)
            .bind(legacy_id)
            .execute(&pool)
            .await
            .expect("relink");
        let (user, _) = service
            .authenticate_federated(AuthProvider::Saml, creds)
            .await
            .expect("a linked account signs in");
        assert_eq!(user.id, legacy_id);

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(legacy_id)
            .execute(&pool)
            .await;
        delete_users_by_external_id_5483(&pool, &sub).await;
    }

    const PROVIDER_ID_MIGRATION: &str =
        include_str!("../../migrations/350_users_auth_provider_id.sql");

    /// Migration 350 against a private copy of the tables it reads (a
    /// schema first on `search_path`, rolled back), so the provider counts
    /// are this test's alone: attribution only where certain, and a second
    /// run changes nothing.
    #[tokio::test]
    async fn test_provider_id_migration_backfill_is_conservative_and_idempotent_5483() {
        let Some(pool) = crate::testing::try_pool_with(4).await else {
            return;
        };
        let mut tx = pool.begin().await.expect("begin");
        sqlx::raw_sql(
            "CREATE SCHEMA m5483; SET LOCAL search_path = m5483, public; \
             CREATE TABLE m5483.oidc_configs (id UUID PRIMARY KEY); \
             CREATE TABLE m5483.saml_configs (id UUID PRIMARY KEY); \
             CREATE TABLE m5483.ldap_configs (id UUID PRIMARY KEY); \
             CREATE TABLE m5483.users (id UUID PRIMARY KEY, \
                 auth_provider public.auth_provider NOT NULL, external_id TEXT, \
                 ldap_provider_id UUID);",
        )
        .execute(&mut *tx)
        .await
        .expect("private tables");

        let (oidc, saml_1, saml_2, ldap_1, ldap_2) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        for (sql, id) in [
            ("INSERT INTO m5483.oidc_configs (id) VALUES ($1)", oidc),
            ("INSERT INTO m5483.saml_configs (id) VALUES ($1)", saml_1),
            ("INSERT INTO m5483.saml_configs (id) VALUES ($1)", saml_2),
            ("INSERT INTO m5483.ldap_configs (id) VALUES ($1)", ldap_1),
            ("INSERT INTO m5483.ldap_configs (id) VALUES ($1)", ldap_2),
        ] {
            sqlx::query(sql)
                .bind(id)
                .execute(&mut *tx)
                .await
                .expect("seed provider");
        }
        // (user, auth_provider, external_id, ldap_provider_id, expected)
        type Case<'a> = (Uuid, &'a str, Option<&'a str>, Option<Uuid>, Option<Uuid>);
        let cases: Vec<Case> = vec![
            // The only OIDC provider: attributed to it.
            (Uuid::new_v4(), "oidc", Some("sub-1"), None, Some(oidc)),
            // Two SAML providers: ambiguous, left unbound.
            (Uuid::new_v4(), "saml", Some("ceo@corp.example"), None, None),
            // LDAP with a recorded provider: that provider.
            (
                Uuid::new_v4(),
                "ldap",
                Some("uid=a"),
                Some(ldap_2),
                Some(ldap_2),
            ),
            // LDAP without one, two providers: unbound.
            (Uuid::new_v4(), "ldap", Some("uid=b"), None, None),
            // Local and CI accounts are never touched.
            (Uuid::new_v4(), "local", None, None, None),
            (Uuid::new_v4(), "ci", Some("ci:p:m"), None, None),
        ];
        for (id, kind, external_id, ldap_provider_id, _) in &cases {
            sqlx::query(
                "INSERT INTO m5483.users (id, auth_provider, external_id, ldap_provider_id) \
                 VALUES ($1, $2::text::public.auth_provider, $3, $4)",
            )
            .bind(id)
            .bind(kind)
            .bind(external_id)
            .bind(ldap_provider_id)
            .execute(&mut *tx)
            .await
            .expect("seed user");
        }

        async fn read(conn: &mut sqlx::PgConnection, ids: &[Uuid]) -> Vec<Option<Uuid>> {
            let mut out = Vec::new();
            for id in ids {
                let bound: Option<Uuid> =
                    sqlx::query_scalar("SELECT auth_provider_id FROM m5483.users WHERE id = $1")
                        .bind(id)
                        .fetch_one(&mut *conn)
                        .await
                        .expect("read backfill");
                out.push(bound);
            }
            out
        }
        let ids: Vec<Uuid> = cases.iter().map(|c| c.0).collect();
        let expected: Vec<Option<Uuid>> = cases.iter().map(|c| c.4).collect();

        sqlx::raw_sql(PROVIDER_ID_MIGRATION)
            .execute(&mut *tx)
            .await
            .expect("migration 350 applies");
        assert_eq!(read(&mut tx, &ids).await, expected);

        // A rerun (or a boot that finds it half-applied) changes nothing,
        // and never overwrites an administrator's link.
        let relinked = cases[1].0;
        sqlx::query("UPDATE m5483.users SET auth_provider_id = $1 WHERE id = $2")
            .bind(saml_2)
            .bind(relinked)
            .execute(&mut *tx)
            .await
            .expect("admin relink");
        sqlx::raw_sql(PROVIDER_ID_MIGRATION)
            .execute(&mut *tx)
            .await
            .expect("migration 350 reapplies");
        let mut expected_after = expected.clone();
        expected_after[1] = Some(saml_2);
        assert_eq!(read(&mut tx, &ids).await, expected_after);

        tx.rollback().await.expect("rollback");
    }

    // -----------------------------------------------------------------------
    // #1173: DB-backed credential-invalidation check.
    //
    // These tests need a real DB because the watermark is derived from
    // `users.password_changed_at` / `totp_verified_at` / `updated_at`. They
    // skip silently when `DATABASE_URL` is unset so local `cargo test --lib`
    // still passes without docker compose. The CI coverage job runs against
    // a postgres service and exercises every branch.
    // -----------------------------------------------------------------------

    /// Insert a fresh user row whose credential-change watermarks
    /// (`password_changed_at`, `updated_at`) are backdated by 60 seconds so
    /// tokens minted at `NOW()` are not immediately flagged invalidated by
    /// the replica-safe `iat < watermark` check. In production a token's
    /// `iat` is always strictly later than `password_changed_at` because
    /// the password is set at user creation, not at token issuance.
    async fn insert_test_user(pool: &sqlx::PgPool, username: &str) -> Uuid {
        let id = Uuid::new_v4();
        // `privileges_changed_at` (migration 131, DEFAULT NOW()) joins the
        // watermark GREATEST; backdate it with the rest or the premise above
        // (watermark strictly before any minted token's `iat`) is violated.
        // Runtime `sqlx::query` (not `query!`) keeps SQLX_OFFLINE builds
        // working without regenerating .sqlx metadata for a test-only insert.
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
                                is_active, is_admin, password_changed_at, \
                                privileges_changed_at, failed_login_attempts, \
                                created_at, updated_at) \
             VALUES ($1, $2, $3, 'unused', 'local', true, false, \
                     NOW() - INTERVAL '60 seconds', \
                     NOW() - INTERVAL '60 seconds', 0, \
                     NOW() - INTERVAL '60 seconds', \
                     NOW() - INTERVAL '60 seconds')",
        )
        .bind(id)
        .bind(username)
        .bind(format!("{username}@test.com"))
        .execute(pool)
        .await
        .expect("insert test user");
        id
    }

    #[tokio::test]
    async fn test_replica_safe_invalidation_via_db() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let username = format!("repl_test_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;

        // Simulate a token minted strictly before the user's credential-change
        // watermark. The helper inserts password_changed_at = NOW - 60s, and
        // the watermark is read at seconds resolution, so we use NOW - 120s
        // here to guarantee `iat < watermark` independent of sub-second clock
        // drift between this process and the database server. Same-second
        // (iat == watermark) is intentionally accepted post-#1248, so a test
        // pinning the "issued before" semantic must leave an unambiguous gap.
        let iat_before = (Utc::now() - Duration::seconds(120)).timestamp_millis();

        // Token issued before the user's existing password_changed_at watermark
        // (inserted as NOW - 60s by `insert_test_user`) must be flagged
        // invalidated by the DB-backed check. This exercises the cross-replica
        // path because the in-memory fast-path map is empty for this user_id
        // on this process. Issued-at is in milliseconds (matching
        // `Claims::effective_iat_ms`).
        let rejected = is_token_invalidated_replica_safe(&pool, user_id, iat_before)
            .await
            .expect("DB check must succeed");
        assert!(rejected, "token issued before watermark must be rejected");

        // A token issued well after the watermark should be accepted.
        let iat_after = (Utc::now() + Duration::seconds(60)).timestamp_millis();
        let rejected = is_token_invalidated_replica_safe(&pool, user_id, iat_after)
            .await
            .expect("DB check must succeed");
        assert!(!rejected, "token issued after watermark must be accepted");

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// #2245 end-to-end: the DB clock running AHEAD of the app clock (the
    /// same inequality a lagging API host produces) must not 401 a token
    /// minted after the credential change. We simulate the skew by
    /// future-dating `password_changed_at` relative to this process's clock —
    /// no split-clock environment needed — and assert the replica-safe check
    /// accepts an app-clock "now" token within the tolerance but still
    /// rejects one beyond it.
    #[tokio::test]
    async fn test_replica_safe_tolerates_db_clock_ahead_of_app_clock() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let username = format!("skew_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = Uuid::new_v4();
        // Watermark 1 s in the future of the app clock: models NTP-level
        // app-behind-DB skew around a credential change (well within
        // CREDENTIAL_DB_CLOCK_SKEW_TOLERANCE_MS).
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, failed_login_attempts, password_changed_at, \
             privileges_changed_at) \
             VALUES ($1, $2, $3, 'unused', 'local', false, true, 0, \
             NOW() + INTERVAL '1 second', NOW() + INTERVAL '1 second')",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .execute(&pool)
        .await
        .expect("insert skewed user");

        // A token minted "now" on the app clock (post-change in real time,
        // but 1 s behind the DB-stamped watermark). Pre-#2245 this was
        // spuriously rejected; with the ingestion-side tolerance it passes.
        let app_now_iat = Utc::now().timestamp_millis();
        let rejected = is_token_invalidated_replica_safe(&pool, user_id, app_now_iat)
            .await
            .expect("DB check must succeed");
        assert!(
            !rejected,
            "a token minted after the change on a 1s-lagging app clock must \
             be accepted (#2245)"
        );

        // Beyond the tolerance the watermark still bites: push the change
        // 60 s ahead of the token's iat and re-check (cache cleared so the
        // DB is re-read).
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }
        sqlx::query(
            "UPDATE users SET password_changed_at = NOW() + INTERVAL '60 seconds' WHERE id = $1",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("bump watermark beyond tolerance");
        let rejected_beyond = is_token_invalidated_replica_safe(&pool, user_id, app_now_iat)
            .await
            .expect("DB check must succeed");
        assert!(
            rejected_beyond,
            "a token more than the tolerance behind the watermark must still \
             be rejected"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    /// `apply_role_mapping` runs on every federated (LDAP/OIDC/SAML) login.
    /// Its privilege-change probe builds the user's previous role list from
    /// `roles.name` (VARCHAR) and compares it `IS DISTINCT FROM` a `text[]`
    /// bind; without the explicit `::text` element cast Postgres rejects the
    /// statement (`operator does not exist: character varying[] = text[]`)
    /// and every federated login 500s. This exercises the real statement
    /// against the real schema, plus both branches of the watermark CASE.
    #[tokio::test]
    async fn test_apply_role_mapping_probes_varchar_roles_without_db_error() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return, // No DB: silently skip; covered in CI.
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return, // DB not reachable: skip.
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);
        let user_id = insert_test_user(&pool, &format!("rolemap-{}", Uuid::new_v4())).await;

        let watermark = |pool: &sqlx::PgPool, id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
                    "SELECT privileges_changed_at FROM users WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("fetch privileges_changed_at")
            }
        };
        let initial = watermark(&pool, user_id).await;

        // No-op mapping: the varchar[]-vs-text[] comparison must execute
        // without a DB error, and an unchanged privilege set must not bump
        // the watermark.
        let noop = RoleMapping {
            is_admin: None,
            roles: vec![],
        };
        service
            .apply_role_mapping(user_id, &noop)
            .await
            .expect("no-op apply_role_mapping must not hit a DB error");
        assert_eq!(
            watermark(&pool, user_id).await,
            initial,
            "no-op role sync must not bump privileges_changed_at"
        );

        // Privilege change (admin grant): same statement, other CASE branch —
        // the watermark must move forward.
        let promote = RoleMapping {
            is_admin: Some(true),
            roles: vec![],
        };
        service
            .apply_role_mapping(user_id, &promote)
            .await
            .expect("promoting apply_role_mapping must not hit a DB error");
        assert!(
            watermark(&pool, user_id).await > initial,
            "admin grant must bump privileges_changed_at"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM user_roles WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// Regression for #1807: logging out must revoke the session's
    /// refresh-token family so the presented refresh token can no longer be
    /// rotated. Before the fix `logout()` only cleared cookies, so the refresh
    /// token kept working. `revoke_refresh_token_family_for` is the new
    /// service hook logout calls; this exercises it end-to-end against the
    /// `refresh_token_jti` table and the real `refresh_tokens` rotation path.
    #[tokio::test]
    async fn test_logout_revokes_refresh_token_family() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let username = format!("logout_rev_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;

        let config = make_test_config();
        let svc = AuthService::new(pool.clone(), config);

        let mut user = make_test_user();
        user.id = user_id;
        user.username = username.clone();

        // Control: a freshly minted, persisted refresh token rotates fine
        // BEFORE logout (proves the family is live and the test plumbing is
        // sound).
        let pre = svc.generate_tokens(&user).expect("mint pre-logout pair");
        svc.persist_refresh_jti_from_pair(&pre, user_id)
            .await
            .expect("persist pre-logout jti");
        assert!(
            svc.refresh_tokens(&pre.refresh_token).await.is_ok(),
            "refresh token must rotate before logout"
        );

        // Mint a second session and persist it. This is the session we log
        // out of.
        let session = svc.generate_tokens(&user).expect("mint session pair");
        svc.persist_refresh_jti_from_pair(&session, user_id)
            .await
            .expect("persist session jti");

        // Logout revokes the family for the presented refresh token.
        let revoked = svc
            .revoke_refresh_token_family_for(&session.refresh_token)
            .await
            .expect("revoke family on logout");
        assert_eq!(revoked, 1, "exactly the session's family row is revoked");

        // The refresh token from the logged-out session must now be rejected.
        let err = svc
            .refresh_tokens(&session.refresh_token)
            .await
            .expect_err("logged-out refresh token must be rejected");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected 401 Authentication error after logout, got {err:?}"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// Regression: release-gate `rbac-tests` and `mesh-tests` saw HTTP 401
    /// from admin_middleware (and other authenticated routes) instead of the
    /// expected 403, because a freshly-created user's first JWT had
    /// `iat == password_changed_at_seconds` (both `NOW()` in the same
    /// wall-clock second). Pre-fix, the `<=` comparison rejected the token
    /// as if its credentials had been changed. Post-fix, the `<` comparison
    /// accepts the same-second token, so the middleware proceeds to the
    /// `is_admin` check and correctly returns 403 for non-admins.
    #[tokio::test]
    async fn test_replica_safe_invalidation_same_second_token_accepted() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let username = format!("samesec_{}", &Uuid::new_v4().to_string()[..8]);
        let id = Uuid::new_v4();
        // Insert the user the way `POST /users` does: column DEFAULT NOW()
        // for password_changed_at (no backdate). This mirrors the production
        // path the failing E2E test exercises. Using the runtime `query()`
        // form so the test compiles without a `.sqlx` cache entry — this
        // module already has tests gated on a live DB so the trade-off is
        // a runtime parse instead of a compile-time check, not a loss of
        // coverage.
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, failed_login_attempts) \
             VALUES ($1, $2, $3, 'unused', 'local', false, true, 0)",
        )
        .bind(id)
        .bind(&username)
        .bind(format!("{}@test.local", username))
        .execute(&pool)
        .await
        .expect("insert fresh user");

        // Token iat_ms one millisecond AFTER the creation watermark — the
        // "created then immediately logged in" production scenario. Derive it
        // from the DB's own clock rather than `Utc::now()`: the watermark is
        // stamped by Postgres (DEFAULT NOW()) while the app clock lives on
        // another node in CI, and millisecond NTP skew (DB ahead) made the
        // app-clock capture land BEFORE the watermark intermittently. Single
        // clock domain makes the strictly-after premise deterministic while
        // still guarding the #1248 strict-< comparator this test exists for.
        let (watermark_ms,): (i64,) = sqlx::query_as(
            "SELECT FLOOR(EXTRACT(EPOCH FROM GREATEST( \
                 password_changed_at, \
                 COALESCE(totp_verified_at, password_changed_at), \
                 privileges_changed_at \
             )) * 1000)::BIGINT FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("fetch creation watermark");
        let iat_same_second_ms = watermark_ms + 1;
        let rejected = is_token_invalidated_replica_safe(&pool, id, iat_same_second_ms)
            .await
            .expect("DB check must succeed");
        assert!(
            !rejected,
            "token issued in the same wall-clock second as (but after) user \
             creation must be accepted (otherwise admin_middleware returns 401 \
             instead of letting the request reach the is_admin check)"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
    }

    /// #1821 regression: an admin demotion must invalidate JWTs minted before
    /// the demotion. The demote path bumps `privileges_changed_at`; this column
    /// is folded into `fetch_credential_change_watermark`'s GREATEST, so a token
    /// whose `iat` predates the bump is rejected by the replica-safe check.
    ///
    /// Pre-fix (privileges_changed_at not in the watermark) the same pre-demotion
    /// token would be accepted, letting a demoted admin keep `is_admin` authority
    /// until token expiry — exactly the persistence the issue demonstrates.
    #[tokio::test]
    async fn test_privilege_change_invalidates_pre_demotion_token() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        // Fresh admin user. password_changed_at / privileges_changed_at default
        // to NOW(); backdate both 120s so a "pre-demotion" iat at NOW-60s starts
        // out ACCEPTED (proving the rejection below is caused by the demotion,
        // not by the creation-time watermark).
        let username = format!("priv_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, failed_login_attempts, password_changed_at, \
             privileges_changed_at, created_at, updated_at) \
             VALUES ($1, $2, $3, 'unused', 'local', true, true, 0, \
             NOW() - INTERVAL '120 seconds', NOW() - INTERVAL '120 seconds', \
             NOW() - INTERVAL '120 seconds', NOW() - INTERVAL '120 seconds')",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .execute(&pool)
        .await
        .expect("insert admin user");

        // Token minted while still admin (iat = NOW - 60s, after the backdated
        // creation watermark). Must be ACCEPTED before any demotion.
        let pre_demotion_iat = (Utc::now() - Duration::seconds(60)).timestamp_millis();
        let rejected_before = is_token_invalidated_replica_safe(&pool, user_id, pre_demotion_iat)
            .await
            .expect("DB check must succeed");
        assert!(
            !rejected_before,
            "pre-demotion token must be accepted before the demotion"
        );

        // Demote: bump privileges_changed_at to NOW (what update_user /
        // apply_role_mapping do when is_admin/role-set changes). Bypass the
        // 5s in-memory DB cache so the next check re-reads the DB.
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }
        sqlx::query(
            "UPDATE users SET is_admin = false, privileges_changed_at = NOW() WHERE id = $1",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("demote user");

        // EXPLOIT GUARD: the SAME pre-demotion token must now be REJECTED.
        let rejected_after = is_token_invalidated_replica_safe(&pool, user_id, pre_demotion_iat)
            .await
            .expect("DB check must succeed");
        assert!(
            rejected_after,
            "pre-demotion token must be rejected after privileges_changed_at bump (#1821)"
        );

        // A token minted AFTER the demotion (with the new is_admin=false claim)
        // is still accepted — invalidation is watermark-scoped, not a lockout.
        let post_demotion_iat = (Utc::now() + Duration::seconds(60)).timestamp_millis();
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }
        let rejected_post = is_token_invalidated_replica_safe(&pool, user_id, post_demotion_iat)
            .await
            .expect("DB check must succeed");
        assert!(
            !rejected_post,
            "token minted after the demotion must be accepted"
        );

        // Cleanup.
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_replica_safe_invalidation_unknown_user_accepts() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        // A user the DB has never seen should not flag as invalidated; the
        // request will be rejected at the load-user step instead.
        let unknown = Uuid::new_v4();
        let result = is_token_invalidated_replica_safe(&pool, unknown, 0)
            .await
            .expect("query succeeds even for missing user");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // Admin authorization is derived from the live server-side role, not the
    // JWT `is_admin` claim. `validate_access_token_async` re-stamps `is_admin`
    // from `users.is_admin` so a validly-signed token forged for a real
    // low-priv subject with `is_admin:true` is NOT granted admin. DB-backed;
    // skips silently without DATABASE_URL.
    // -----------------------------------------------------------------------

    /// Mint an access JWT for an explicit subject id with an explicit `is_admin`
    /// claim, signed with the service secret. Used to model a forged-admin token
    /// for a real low-priv subject. `iat` is recent so the credential-change
    /// watermark accepts it (the test isolates the is_admin re-stamp, not the
    /// watermark).
    fn mint_access_token_for_sub(cfg: &Config, sub: Uuid, claim_is_admin: bool) -> String {
        let now = Utc::now();
        let claims = Claims {
            sub,
            username: "forged".to_string(),
            email: "forged@test.local".to_string(),
            is_admin: claim_is_admin,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: Some(now.timestamp_millis()),
            exp: now.timestamp() + 3600,
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        )
        .expect("encode access token")
    }

    #[tokio::test]
    async fn test_validate_async_restamps_forged_admin_to_db_false() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let svc = AuthService::new(pool.clone(), cfg.clone());

        // A real, active, NON-admin DB user.
        let username = format!("restamp_low_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }

        // A validly-signed token forged for that subject claiming is_admin=true.
        let forged = mint_access_token_for_sub(&cfg, user_id, true);
        let claims = svc
            .validate_access_token_async(&forged)
            .await
            .expect("validation succeeds (token is well-formed and active)");

        // EXPLOIT GUARD: the returned claim must reflect the DB role (false),
        // NOT the forged claim (true).
        assert!(
            !claims.is_admin,
            "validate_access_token_async must re-stamp is_admin from the DB; a \
             forged is_admin=true token for a non-admin user must yield false"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_validate_async_keeps_real_admin_true() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let svc = AuthService::new(pool.clone(), cfg.clone());

        // A real, active ADMIN DB user.
        let username = format!("restamp_admin_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = Uuid::new_v4();
        sqlx::query(
            // `privileges_changed_at` (migration 131, DEFAULT NOW()) MUST be
            // backdated alongside the other timestamps. It is folded into the
            // credential-change watermark (GREATEST(password_changed_at,
            // totp_verified_at, privileges_changed_at)); leaving it at its NOW()
            // default pins the watermark to insert time, which then races the
            // freshly-minted token's `iat_ms` and intermittently rejects it with
            // "Token invalidated by credential change" under parallel test load.
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, failed_login_attempts, password_changed_at, \
             privileges_changed_at, created_at, updated_at) \
             VALUES ($1, $2, $3, 'unused', 'local', true, true, 0, \
             NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds', \
             NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds')",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .execute(&pool)
        .await
        .expect("insert admin user");
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }

        // Even a token whose claim said is_admin=false is re-stamped to the DB
        // truth (true) — the DB is authoritative in both directions.
        let token = mint_access_token_for_sub(&cfg, user_id, false);
        let claims = svc
            .validate_access_token_async(&token)
            .await
            .expect("validation succeeds for an active admin");
        assert!(
            claims.is_admin,
            "a real DB admin must be re-stamped is_admin=true"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_validate_async_rejects_inactive_subject() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let svc = AuthService::new(pool.clone(), cfg.clone());

        // An inactive user. fetch_live_user_authz returns None (no active row),
        // so validation must FAIL — never silently grant (or even authenticate).
        let username = format!("restamp_inactive_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, failed_login_attempts, password_changed_at, \
             created_at, updated_at) \
             VALUES ($1, $2, $3, 'unused', 'local', true, false, 0, \
             NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds', \
             NOW() - INTERVAL '60 seconds')",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .execute(&pool)
        .await
        .expect("insert inactive user");
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }

        let token = mint_access_token_for_sub(&cfg, user_id, true);
        let result = svc.validate_access_token_async(&token).await;
        assert!(
            matches!(result, Err(AppError::Authentication(_))),
            "an inactive/deleted subject must fail authentication, never silently \
             return admin; got {result:?}"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_fetch_live_user_authz_reads_db_flags() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        // Non-admin, non-service-account active user.
        let username = format!("fla_low_{}", &Uuid::new_v4().to_string()[..8]);
        let low_id = insert_test_user(&pool, &username).await;
        assert_eq!(
            fetch_live_user_authz(&pool, low_id)
                .await
                .expect("query ok"),
            Some(LiveUserAuthz {
                is_admin: false,
                is_service_account: false,
                must_change_password: false,
            })
        );

        // Both flags come from the live row, not from any token claim.
        sqlx::query(
            "UPDATE users SET is_admin = true, is_service_account = true, \
             must_change_password = true WHERE id = $1",
        )
        .bind(low_id)
        .execute(&pool)
        .await
        .expect("promote test user");
        assert_eq!(
            fetch_live_user_authz(&pool, low_id)
                .await
                .expect("query ok"),
            Some(LiveUserAuthz {
                is_admin: true,
                is_service_account: true,
                must_change_password: true,
            })
        );

        // Unknown subject => None.
        assert_eq!(
            fetch_live_user_authz(&pool, Uuid::new_v4())
                .await
                .expect("query ok"),
            None
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(low_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // Account-lockout DoS fix: a CORRECT password must authenticate even when
    // the account has been locked by prior wrong guesses (the lock no longer
    // short-circuits before the password is verified), while a WRONG password
    // is still rejected and still bumps the counter. Since #3504 the
    // rejection no longer names the lockout: the message is the same one
    // every other credential failure returns. DB-backed; skips silently
    // without DATABASE_URL.
    // -----------------------------------------------------------------------

    /// Create a local user with a known password, reusing `insert_test_user`
    /// (which sets sane credential watermarks) and then storing a real bcrypt
    /// hash so `authenticate` can verify it.
    async fn insert_test_user_with_password(
        pool: &sqlx::PgPool,
        username: &str,
        password: &str,
    ) -> Uuid {
        let id = insert_test_user(pool, username).await;
        let hash = AuthService::hash_password(password)
            .await
            .expect("hash password");
        sqlx::query!(
            "UPDATE users SET password_hash = $2 WHERE id = $1",
            id,
            hash
        )
        .execute(pool)
        .await
        .expect("store password hash");
        id
    }

    #[tokio::test]
    async fn test_locked_account_accepts_correct_password_and_clears_lock() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let svc = AuthService::new(pool.clone(), make_test_config());

        let username = format!("lockdos_ok_{}", &Uuid::new_v4().to_string()[..8]);
        let password = "Correct-Horse-Battery-2026";
        let user_id = insert_test_user_with_password(&pool, &username, password).await;

        // Drive the account into the locked state with threshold wrong guesses.
        for _ in 0..svc.config.account_lockout_threshold {
            let err = svc.authenticate(&username, "wrong-password").await;
            assert!(err.is_err(), "wrong password must be rejected");
        }
        // Sanity: the account is now locked in the DB.
        let row = sqlx::query!(
            "SELECT failed_login_attempts, locked_until FROM users WHERE id = $1",
            user_id
        )
        .fetch_one(&pool)
        .await
        .expect("load user");
        assert!(
            row.locked_until.is_some(),
            "account should be locked after threshold failures"
        );

        // EXPLOIT GUARD: the legitimate owner's CORRECT password must now
        // authenticate (pre-fix this returned the locked error) and clear the
        // lock counters.
        let ok = svc.authenticate(&username, password).await;
        assert!(
            ok.is_ok(),
            "correct password must succeed past the lockout, got {ok:?}"
        );
        let row = sqlx::query!(
            "SELECT failed_login_attempts, locked_until FROM users WHERE id = $1",
            user_id
        )
        .fetch_one(&pool)
        .await
        .expect("load user");
        assert_eq!(row.failed_login_attempts, 0, "lock counter must reset");
        assert!(row.locked_until.is_none(), "lock must be cleared");

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_locked_account_wrong_password_reports_generic_failure() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let svc = AuthService::new(pool.clone(), make_test_config());

        let username = format!("lockdos_bad_{}", &Uuid::new_v4().to_string()[..8]);
        let password = "Correct-Horse-Battery-2026";
        let user_id = insert_test_user_with_password(&pool, &username, password).await;

        for _ in 0..svc.config.account_lockout_threshold {
            let _ = svc.authenticate(&username, "wrong-password").await;
        }

        // A wrong password while locked returns the same message as any other
        // credential failure. This assertion used to pin the lockout wording,
        // which was the second half of the enumeration oracle in #3504: an
        // unknown username has no row to lock and so can never produce it.
        let err = svc
            .authenticate(&username, "still-wrong")
            .await
            .expect_err("wrong password on a locked account must error");
        match err {
            AppError::Authentication(msg) => assert_eq!(msg, LOCAL_AUTH_FAILURE_MESSAGE),
            other => panic!("expected Authentication error, got {other:?}"),
        }

        // The lock itself is unchanged — only its disclosure to the caller is.
        let row = sqlx::query!(
            "SELECT failed_login_attempts, locked_until FROM users WHERE id = $1",
            user_id
        )
        .fetch_one(&pool)
        .await
        .expect("load user");
        assert!(
            row.locked_until.is_some(),
            "the account must still be locked in the database"
        );
        assert_eq!(
            row.failed_login_attempts,
            svc.config.account_lockout_threshold as i32 + 1,
            "the failed-attempt counter must still be incremented by a \
             rejected login on a locked account"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_wrong_password_below_threshold_reports_invalid() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let svc = AuthService::new(pool.clone(), make_test_config());

        let username = format!("lockdos_inv_{}", &Uuid::new_v4().to_string()[..8]);
        let password = "Correct-Horse-Battery-2026";
        let user_id = insert_test_user_with_password(&pool, &username, password).await;

        // A single wrong guess (below threshold) keeps the unchanged
        // invalid-credential message.
        let err = svc
            .authenticate(&username, "wrong-password")
            .await
            .expect_err("wrong password must error");
        match err {
            AppError::Authentication(msg) => {
                assert_eq!(msg, "Invalid username or password")
            }
            other => panic!("expected invalid Authentication error, got {other:?}"),
        }

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // #3504: the unauthenticated local login endpoint must not tell an
    // attacker whether a username exists.
    //
    // These tests drive the real `authenticate_for_login()` path and then
    // render the resulting `AppError` through `IntoResponse` — i.e. they
    // assert on the exact status and bytes an anonymous HTTP client receives
    // from `POST /api/v1/auth/login`, which is where the oracle lived. Same
    // shape as the LDAP tests added for #3371.
    // -----------------------------------------------------------------------

    /// Render an `AppError` exactly as the HTTP layer would and return
    /// `(status, body)` — what an anonymous client actually observes.
    // streaming-invariant: test-only body buffering for assertions (#1608).
    #[allow(clippy::disallowed_methods)]
    async fn login_client_visible(err: AppError) -> (axum::http::StatusCode, String) {
        use axum::response::IntoResponse;
        let response = err.into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65_536)
            .await
            .expect("read error body");
        (status, String::from_utf8_lossy(&bytes).to_string())
    }

    /// One failed login through the login entry point, as `(status, body,
    /// audit reason)`.
    async fn failed_login(
        svc: &AuthService,
        username: &str,
        password: &str,
    ) -> (axum::http::StatusCode, String, Option<&'static str>) {
        // `expect_err` would need `Debug` on `(User, TokenPair)`, which
        // deliberately does not derive it.
        let Err(failure) = svc
            .authenticate_for_login(username, password, TimingPad::On)
            .await
        else {
            panic!("this login must not succeed");
        };
        let reason = failure.reason;
        let (status, body) = login_client_visible(failure.error).await;
        (status, body, reason)
    }

    /// A username that exists in no deployment.
    fn ghost_username() -> String {
        format!("enum_ghost_{}", Uuid::new_v4())
    }

    /// Connect to the throwaway test database, or signal "skip" like every
    /// other DB-backed test in this file.
    async fn login_test_service() -> Option<(sqlx::PgPool, AuthService)> {
        let pool = crate::testing::try_pool_with(5).await?;
        let svc = AuthService::new(pool.clone(), make_test_config());
        Some((pool, svc))
    }

    /// The core assertion every arm shares: an anonymous caller cannot tell
    /// this rejection apart from a username that does not exist. Returns the
    /// `(status, body)` pair so a caller can add arm-specific checks.
    async fn assert_indistinguishable_from_unknown_username(
        svc: &AuthService,
        username: &str,
        password: &str,
        arm: &str,
    ) -> (axum::http::StatusCode, String) {
        let (status, body, _) = failed_login(svc, username, password).await;
        let (ghost_status, ghost_body, _) = failed_login(svc, &ghost_username(), password).await;

        assert_eq!(
            status,
            axum::http::StatusCode::UNAUTHORIZED,
            "{arm}: unexpected status"
        );
        assert_eq!(
            (status, body.as_str()),
            (ghost_status, ghost_body.as_str()),
            "{arm}: the local login endpoint distinguishes this arm from an \
             unknown username, which is a user-enumeration oracle (#3504)"
        );
        (status, body)
    }

    /// Delete a test user, ignoring failures.
    async fn drop_test_user(pool: &sqlx::PgPool, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn test_unknown_username_and_wrong_password_are_indistinguishable() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_known_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id =
            insert_test_user_with_password(&pool, &username, "Correct-Horse-Battery-2026").await;

        let (_, body) = assert_indistinguishable_from_unknown_username(
            &svc,
            &username,
            "wrong-password",
            "wrong password",
        )
        .await;
        assert!(
            body.contains(LOCAL_AUTH_FAILURE_MESSAGE),
            "expected the shared credential message, got: {body}"
        );

        drop_test_user(&pool, user_id).await;
    }

    #[tokio::test]
    async fn test_federated_account_is_indistinguishable_from_unknown_username() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_sso_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        sqlx::query("UPDATE users SET auth_provider = 'oidc' WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("mark user as federated");

        let (_, body) = assert_indistinguishable_from_unknown_username(
            &svc,
            &username,
            "any-password",
            "federated account",
        )
        .await;
        // The historical wording that made this a one-request oracle must not
        // come back in any form.
        let lowered = body.to_lowercase();
        assert!(
            !lowered.contains("sso") && !lowered.contains("provider"),
            "response names the account's identity source: {body}"
        );

        // The audit trail still separates the arms even though the response
        // does not.
        let (_, _, reason) = failed_login(&svc, &username, "any-password").await;
        assert_eq!(reason, Some("federated_account"));

        drop_test_user(&pool, user_id).await;
    }

    #[tokio::test]
    async fn test_missing_password_hash_is_indistinguishable_from_unknown_username() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_nohash_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        sqlx::query("UPDATE users SET password_hash = NULL WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("clear password hash");

        assert_indistinguishable_from_unknown_username(
            &svc,
            &username,
            "any-password",
            "missing password hash",
        )
        .await;

        let (_, _, reason) = failed_login(&svc, &username, "any-password").await;
        assert_eq!(reason, Some("no_password_hash"));

        drop_test_user(&pool, user_id).await;
    }

    #[tokio::test]
    async fn test_inactive_account_is_indistinguishable_from_unknown_username() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_inactive_{}", &Uuid::new_v4().to_string()[..8]);
        let password = "Correct-Horse-Battery-2026";
        let user_id = insert_test_user_with_password(&pool, &username, password).await;
        sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("deactivate user");

        // Even the CORRECT password must not distinguish a deactivated
        // account from one that never existed.
        assert_indistinguishable_from_unknown_username(
            &svc,
            &username,
            password,
            "inactive account",
        )
        .await;

        let (_, _, reason) = failed_login(&svc, &username, password).await;
        assert_eq!(reason, Some("unknown_or_inactive_user"));

        drop_test_user(&pool, user_id).await;
    }

    #[tokio::test]
    async fn test_locked_account_is_indistinguishable_from_unknown_username() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_lock_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id =
            insert_test_user_with_password(&pool, &username, "Correct-Horse-Battery-2026").await;

        // Drive the account past the lockout threshold. An unknown username
        // has no row to lock, so before the fix this was all it took to
        // confirm the account existed.
        for _ in 0..svc.config.account_lockout_threshold {
            let _ = svc.authenticate(&username, "wrong-password").await;
        }

        let (_, body) = assert_indistinguishable_from_unknown_username(
            &svc,
            &username,
            "still-wrong",
            "locked account",
        )
        .await;
        assert!(
            !body.to_lowercase().contains("locked"),
            "response discloses the lockout: {body}"
        );

        // ...but the audit trail does say so, which is what a SIEM reads.
        let (_, _, reason) = failed_login(&svc, &username, "still-wrong").await;
        assert_eq!(reason, Some("account_locked"));

        drop_test_user(&pool, user_id).await;
    }

    /// Count the `verify_password` calls one closure makes.
    ///
    /// Relies on `cargo nextest`'s process-per-test isolation, which CI and
    /// `CLAUDE.md` both mandate: the counter is a process-global, so under a
    /// plain `cargo test` a concurrent test that verifies a password would
    /// inflate this delta.
    async fn bcrypt_verifies_during<F, Fut>(f: F) -> u64
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        use std::sync::atomic::Ordering;
        let before = bcrypt_verify_counter().load(Ordering::Relaxed);
        f().await;
        bcrypt_verify_counter().load(Ordering::Relaxed) - before
    }

    /// The timing pad, pinned from the failing side: delete the
    /// `dummy_bcrypt_hash()` substitution in `authenticate_inner` and the
    /// unknown-username arm stops running bcrypt, so this fails.
    ///
    /// Counted rather than timed — the pad is deliberately invisible in the
    /// status and body, and a wall-clock assertion on a shared CI box is
    /// flaky.
    #[tokio::test]
    async fn test_login_pads_bcrypt_for_a_rejected_arm() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_pad_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        sqlx::query("UPDATE users SET auth_provider = 'oidc' WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("mark user as federated");

        // An unknown username: the pad substitutes the dummy hash, so this
        // is one verify.
        let baseline = bcrypt_verifies_during(|| async {
            let _ = failed_login(&svc, &ghost_username(), "x").await;
        })
        .await;
        assert_eq!(
            baseline, 1,
            "an unknown username must still cost exactly one bcrypt verify"
        );

        // The federated arm never reaches a stored hash, and must pay the same.
        let federated = bcrypt_verifies_during(|| async {
            let _ = failed_login(&svc, &username, "any-password").await;
        })
        .await;
        assert_eq!(
            federated, 1,
            "a federated account returned without running bcrypt: the timing \
             pad is gone, which reopens the timing half of the oracle (#3504)"
        );

        drop_test_user(&pool, user_id).await;
    }

    /// With the source IP's pad budget spent the login path runs unpadded —
    /// but only the *hashless* arms skip bcrypt. An account that has a stored
    /// hash must still be verified normally, or a spent budget would turn into
    /// an authentication bypass rather than a timing regression (#3504).
    #[tokio::test]
    async fn test_login_without_pad_budget_skips_the_pad_but_still_verifies_real_hashes() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_nobudget_{}", &Uuid::new_v4().to_string()[..8]);
        let password = "Correct-Horse-Battery-2026";
        let user_id = insert_test_user_with_password(&pool, &username, password).await;

        // Hashless arm, unpadded: no bcrypt at all, same as `origin/main`.
        let verifies = bcrypt_verifies_during(|| async {
            let _ = svc
                .authenticate_for_login(&ghost_username(), "x", TimingPad::Off)
                .await;
        })
        .await;
        assert_eq!(
            verifies, 0,
            "an unpadded login must not run bcrypt for an unknown username"
        );

        // Real account, unpadded: still one verify, and still rejected.
        let verifies = bcrypt_verifies_during(|| async {
            let (status, body, reason) = {
                let Err(failure) = svc
                    .authenticate_for_login(&username, "wrong-password", TimingPad::Off)
                    .await
                else {
                    panic!("a wrong password must not authenticate");
                };
                let reason = failure.reason;
                let (status, body) = login_client_visible(failure.error).await;
                (status, body, reason)
            };
            assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
            assert!(body.contains(LOCAL_AUTH_FAILURE_MESSAGE));
            assert_eq!(reason, Some("invalid_password"));
        })
        .await;
        assert_eq!(
            verifies, 1,
            "an unpadded login must still verify a real stored hash"
        );

        // And the correct password must still authenticate with no budget.
        assert!(
            svc.authenticate_for_login(&username, password, TimingPad::Off)
                .await
                .is_ok(),
            "a spent pad budget must never refuse a correct password"
        );

        drop_test_user(&pool, user_id).await;
    }

    /// The pad must NOT be charged to `authenticate`, which the API
    /// middleware tries before the API-token path on every Basic-auth
    /// package-manager request. In an SSO-only deployment every one of those
    /// takes a rejection arm, so padding there would put a cost-12 bcrypt in
    /// front of traffic that never reaches the login form.
    #[tokio::test]
    async fn test_shared_authenticate_does_not_pad_a_rejected_arm() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("enum_nopad_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        sqlx::query("UPDATE users SET auth_provider = 'oidc' WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("mark user as federated");

        for (label, probe) in [
            ("unknown username", ghost_username()),
            ("federated", username),
        ] {
            let verifies = bcrypt_verifies_during(|| async {
                let _ = svc.authenticate(&probe, "any-password").await;
            })
            .await;
            assert_eq!(
                verifies, 0,
                "`authenticate` ran bcrypt for a rejected arm ({label}): the \
                 timing pad belongs to the login endpoint only, or every \
                 Basic-auth package request pays for it"
            );
        }

        drop_test_user(&pool, user_id).await;
    }

    /// Revoking a refresh-token family, or all of a user's, while a rotation
    /// is in flight also revokes the successor that rotation inserts. The
    /// rotation is played by a transaction that shares its two locks.
    #[tokio::test]
    async fn revocation_covers_the_successor_of_a_rotation_in_flight() {
        use crate::api::handlers::test_db_helpers as tdh;
        use std::future::Future;
        use std::pin::Pin;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), make_test_config());
        let wait = std::time::Duration::from_millis(500);
        let mut live_rows = Vec::new();
        for by_user in [false, true] {
            let family = Uuid::new_v4();
            let mut rotation = pool.begin().await.expect("begin");
            for key in [
                format!("refresh-user:{user_id}"),
                format!("refresh-family:{family}"),
            ] {
                sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
                    .bind(key)
                    .execute(&mut *rotation)
                    .await
                    .expect("lock");
            }
            sqlx::query(
                "INSERT INTO refresh_token_jti (jti, user_id, family_id, issued_at, expires_at) \
                 VALUES ($1, $2, $3, NOW(), NOW() + INTERVAL '1 day')",
            )
            .bind(Uuid::new_v4())
            .bind(user_id)
            .bind(family)
            .execute(&mut *rotation)
            .await
            .expect("insert the successor");

            let mut revoke: Pin<Box<dyn Future<Output = Result<u64>> + '_>> = if by_user {
                Box::pin(svc.revoke_all_refresh_token_families(user_id))
            } else {
                Box::pin(svc.revoke_refresh_token_family(family))
            };
            let early = tokio::time::timeout(wait, revoke.as_mut()).await;
            rotation.commit().await.expect("commit the rotation");
            if early.is_err() {
                revoke.await.expect("revoke");
            }
            let live: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM refresh_token_jti \
                 WHERE family_id = $1 AND revoked_at IS NULL",
            )
            .bind(family)
            .fetch_one(&pool)
            .await
            .expect("count");
            live_rows.push((by_user, live));
            let _ = sqlx::query("DELETE FROM session_family_revocations WHERE family_id = $1")
                .bind(family)
                .execute(&pool)
                .await;
        }
        tdh::cleanup_user(&pool, user_id).await;
        assert_eq!(live_rows, vec![(false, 0), (true, 0)]);
    }

    /// A sign-in that read the account before a change does not register its
    /// session after the change's sweep, and one that inserts while a sweep
    /// holds the user's lock waits for it.
    #[tokio::test]
    async fn a_sign_in_from_before_an_account_change_gets_no_session() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let svc = AuthService::new(pool.clone(), make_test_config());
        let mut wrong = Vec::new();
        for change in [
            "UPDATE users SET password_changed_at = NOW() WHERE id = $1",
            "UPDATE users SET totp_verified_at = NOW() WHERE id = $1",
            "UPDATE users SET must_change_password = true WHERE id = $1",
            "UPDATE users SET is_active = false WHERE id = $1",
        ] {
            let (user_id, _) = tdh::create_user(&pool).await;
            sqlx::query("UPDATE users SET must_change_password = false WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("premise");
            let user = svc.load_active_user(user_id).await.expect("user");
            let tokens = svc.generate_tokens(&user).expect("mint");
            sqlx::query(change)
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("change");
            svc.revoke_all_refresh_token_families(user_id)
                .await
                .expect("sweep");
            let late = svc.persist_session_refresh_jti(&tokens, &user).await;
            let rows: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM refresh_token_jti WHERE user_id = $1")
                    .bind(user_id)
                    .fetch_one(&pool)
                    .await
                    .expect("count");
            tdh::cleanup_user(&pool, user_id).await;
            let refused = matches!(&late, Err(AppError::Authentication(m)) if m == LOCAL_AUTH_FAILURE_MESSAGE);
            if !refused || rows != 0 {
                wrong.push((change, rows, late));
            }
        }

        // Control: nothing changed. The insert only waits for the sweep.
        let (user_id, _) = tdh::create_user(&pool).await;
        let user = svc.load_active_user(user_id).await.expect("user");
        let tokens = svc.generate_tokens(&user).expect("mint");
        let sweep = svc
            .begin_refresh_revocation(&refresh_user_lock(user_id))
            .await
            .expect("lock the user");
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            svc.persist_session_refresh_jti(&tokens, &user),
        )
        .await
        .is_err();
        sweep.rollback().await.expect("release");
        let unchanged = svc.persist_session_refresh_jti(&tokens, &user).await;
        tdh::cleanup_user(&pool, user_id).await;

        assert!(wrong.is_empty(), "a late session was accepted: {wrong:?}");
        assert!(waited, "the insert must wait for a sweep in progress");
        assert!(unchanged.is_ok(), "control: {unchanged:?}");
    }

    /// A rotation compares the password with the stored row: a refresh token
    /// from before a change is refused although this replica still has the old
    /// value cached and no sweep revoked the token. The refusal consumes
    /// nothing.
    #[tokio::test]
    async fn rotation_refuses_a_token_from_before_a_password_change_that_was_not_swept() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let username = format!("unswept_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = svc.load_active_user(user_id).await.expect("user");
        let first = svc.generate_tokens(&user).expect("mint");
        svc.persist_session_refresh_jti(&first, &user)
            .await
            .expect("persist");
        // The value from before the change, cached for as long as the test
        // runs: an instant in the future does not age.
        invalidation_map().write().expect("cache").insert(
            user_id,
            (
                user.password_changed_at.timestamp_millis(),
                Instant::now() + std::time::Duration::from_secs(3600),
            ),
        );
        let (_, second) = svc
            .refresh_tokens(&first.refresh_token)
            .await
            .expect("control: a rotation without a change works");

        // Further ahead than the clock tolerance.
        sqlx::query(
            "UPDATE users SET password_changed_at = NOW() + INTERVAL '60 seconds' WHERE id = $1",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("change the password");
        let claims = svc
            .decode_token(&second.refresh_token)
            .expect("decode")
            .claims;
        let cached = svc.reject_if_invalidated_replica_safe(&claims).await;
        let late = svc.refresh_tokens(&second.refresh_token).await;
        let rows: (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE consumed_at IS NULL), COUNT(*) \
             FROM refresh_token_jti WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("count");
        drop_test_user(&pool, user_id).await;

        assert!(cached.is_ok(), "premise: the cached value is the old one");
        assert!(
            matches!(late, Err(AppError::Authentication(_))),
            "a refresh token from before the change was rotated: {:?}",
            late.map(|_| ())
        );
        assert_eq!(
            rows,
            (1, 2),
            "(unconsumed, all): the refusal must change nothing"
        );
    }

    /// The password and the federated sign-in register their session with
    /// `persist_session_refresh_jti`: they wait for a sweep in progress and are
    /// refused when the account changed. Fails when a merge or an edit drops
    /// that call.
    #[tokio::test]
    async fn password_and_federated_sign_ins_check_the_account_before_storing_a_session() {
        use std::time::{Duration, Instant};

        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        let password = "Correct-Horse-Battery-2026";
        let mut wrong = Vec::new();
        for federated in [false, true] {
            let username = format!("order_{}", &Uuid::new_v4().to_string()[..8]);
            let credentials = FederatedCredentials {
                external_id: username.clone(),
                username: username.clone(),
                email: format!("{username}@test.local"),
                display_name: None,
                groups: vec![],
                required_admin_group: None,
                auto_create_users: true,
                provider_id: None,
            };
            let user_id = if federated {
                // Control: with nothing in progress the sign-in succeeds.
                svc.authenticate_federated(AuthProvider::Saml, credentials.clone())
                    .await
                    .expect("first sign-in creates the account")
                    .0
                    .id
            } else {
                insert_test_user_with_password(&pool, &username, password).await
            };

            // A password change and its sweep, up to just before the commit.
            let lock = refresh_user_lock(user_id);
            let mut sweep = svc
                .begin_refresh_revocation(&lock)
                .await
                .expect("lock the user");
            let sign_in = async {
                if federated {
                    svc.authenticate_federated(AuthProvider::Saml, credentials)
                        .await
                } else {
                    svc.authenticate(&username, password).await
                }
            };
            tokio::pin!(sign_in);
            // Run the sign-in until it waits for the user's lock, which is
            // after it read the account, or until it ends without waiting.
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut waits = false;
            let mut early = None;
            while !waits && early.is_none() && Instant::now() < deadline {
                early = tokio::time::timeout(Duration::from_millis(100), sign_in.as_mut())
                    .await
                    .ok();
                waits = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks \
                     WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1 \
                       AND ((classid::bigint << 32) | objid::bigint) = hashtextextended($1, 0))",
                )
                .bind(&lock)
                .fetch_one(&pool)
                .await
                .expect("read the lock table");
            }
            sqlx::query("UPDATE users SET password_changed_at = NOW() WHERE id = $1")
                .bind(user_id)
                .execute(&mut *sweep)
                .await
                .expect("change the password");
            sweep.commit().await.expect("commit the change");
            let outcome = match early {
                Some(outcome) => outcome,
                None => sign_in.await,
            };
            drop_test_user(&pool, user_id).await;
            if !waits || !matches!(outcome, Err(AppError::Authentication(_))) {
                wrong.push((federated, waits, outcome.map(|_| ())));
            }
        }
        assert!(
            wrong.is_empty(),
            "a sign-in stored its session unchecked (federated, waited, result): {wrong:?}"
        );
    }

    /// The other half: a rotation waits for a revocation that holds the
    /// family's lock, and works again once it is released.
    #[tokio::test]
    async fn rotation_waits_for_a_revocation_of_its_family() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), make_test_config());
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;
        let pair = svc.generate_tokens(&user).expect("mint");
        svc.persist_refresh_jti_from_pair(&pair, user_id)
            .await
            .expect("persist");
        let family = svc
            .decode_token(&pair.refresh_token)
            .expect("decode")
            .claims
            .family_id
            .expect("family");

        let revocation = svc
            .begin_refresh_revocation(&refresh_family_lock(family))
            .await
            .expect("lock the family");
        let blocked = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            svc.refresh_tokens(&pair.refresh_token),
        )
        .await
        .is_err();
        revocation.rollback().await.expect("release");
        let released = svc.refresh_tokens(&pair.refresh_token).await.map(|_| ());
        tdh::cleanup_user(&pool, user_id).await;

        assert!(blocked, "a rotation must wait for the family's lock");
        assert!(released.is_ok(), "control: {released:?}");
    }

    // -----------------------------------------------------------------------
    // #1174: refresh-token replay detection.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_refresh_token_replay_revokes_family() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg.clone());

        let username = format!("replay_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username.clone();

        // First rotation: legitimate refresh, mints token B in same family.
        let token_a = service.generate_tokens(&user).expect("tokens A");
        service
            .persist_refresh_jti_from_pair(&token_a, user_id)
            .await
            .expect("persist A");

        let (_, token_b) = service
            .refresh_tokens(&token_a.refresh_token)
            .await
            .expect("legit rotation succeeds");

        // Advance the chain once more so token A's recorded successor (token B)
        // is itself consumed. A replay of token A is now unambiguously reuse of
        // a token whose live successor has already moved on — not an in-flight
        // double-submit racing the same rotation.
        let (_, token_c) = service
            .refresh_tokens(&token_b.refresh_token)
            .await
            .expect("second legit rotation succeeds");

        // Replay token A's refresh token: must reject AND revoke the family
        // (which means token C's jti is now flagged revoked too).
        let replay = service.refresh_tokens(&token_a.refresh_token).await;
        assert!(replay.is_err(), "replay must be rejected");

        // Attempt to use the still-live rotated token C now — also rejected
        // because the whole family is revoked.
        let after_replay = service.refresh_tokens(&token_c.refresh_token).await;
        assert!(
            after_replay.is_err(),
            "sibling token from revoked family must be rejected"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// GHSA-qxxr: two concurrent refreshes of the SAME token must yield exactly
    /// one winner (a rotated pair) and one loser (401), and must NOT revoke the
    /// family — the loser is a benign in-flight double-submit, and the winner's
    /// freshly-minted successor stays live and refreshable.
    #[tokio::test]
    async fn test_refresh_concurrent_race_single_winner() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        // Two INDEPENDENT pools/services so the two refreshes contend at the DB
        // exactly as two concurrent API requests (possibly on different pods)
        // would — the atomicity guarantee cannot rely on a shared in-process
        // pool serialising them.
        let pool_a = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let pool_b = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service_a = AuthService::new(pool_a.clone(), cfg.clone());
        let service_b = AuthService::new(pool_b.clone(), cfg.clone());

        let username = format!("race_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool_a, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        // Mint + persist T0.
        let t0 = service_a.generate_tokens(&user).expect("t0");
        service_a
            .persist_refresh_jti_from_pair(&t0, user_id)
            .await
            .expect("persist t0");

        // Fire two concurrent refreshes of T0 on the two independent pools.
        let (r_a, r_b) = tokio::join!(
            service_a.refresh_tokens(&t0.refresh_token),
            service_b.refresh_tokens(&t0.refresh_token),
        );

        let ok_count = [&r_a, &r_b].iter().filter(|r| r.is_ok()).count();
        let err_count = [&r_a, &r_b].iter().filter(|r| r.is_err()).count();
        assert_eq!(
            ok_count, 1,
            "exactly one concurrent refresh must succeed (got {ok_count} Ok)"
        );
        assert_eq!(
            err_count, 1,
            "exactly one concurrent refresh must be rejected (got {err_count} Err)"
        );

        // The loser is rejected as an already-used token, NOT as a replay, and
        // the family is left intact: the winner's successor still refreshes.
        let winner_refresh = match (&r_a, &r_b) {
            (Ok((_, pair)), _) => pair.refresh_token.clone(),
            (_, Ok((_, pair))) => pair.refresh_token.clone(),
            _ => unreachable!("exactly one winner asserted above"),
        };
        let follow_up = service_a.refresh_tokens(&winner_refresh).await;
        assert!(
            follow_up.is_ok(),
            "family must NOT be revoked by a benign concurrent double-submit; \
             winner's successor must still refresh"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool_a)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool_a)
            .await;
    }

    /// GHSA-qxxr: a benign double-submit of the SAME token within the grace
    /// window — the winner's successor still live — rejects the second call
    /// with 401 but must NOT revoke the family (distinct from a genuine replay).
    #[tokio::test]
    async fn test_refresh_benign_double_submit_does_not_revoke_family() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg.clone());

        let username = format!("benign_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        let t0 = service.generate_tokens(&user).expect("t0");
        service
            .persist_refresh_jti_from_pair(&t0, user_id)
            .await
            .expect("persist t0");

        // First rotation: T0 -> T1 (winner). T1 is live.
        let (_, t1) = service
            .refresh_tokens(&t0.refresh_token)
            .await
            .expect("t0 -> t1");

        // Immediate second submit of T0 (well within the benign grace, T1 still
        // live) must be rejected but must NOT revoke the family.
        let second = service.refresh_tokens(&t0.refresh_token).await;
        assert!(
            second.is_err(),
            "second submit of an already-consumed token must be rejected"
        );

        // Proof the family survived: the live successor T1 still refreshes.
        let after = service.refresh_tokens(&t1.refresh_token).await;
        assert!(
            after.is_ok(),
            "benign double-submit must NOT revoke the family; T1 must still refresh"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_refresh_token_legitimate_rotation_succeeds() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);

        let username = format!("rotate_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        // Issue token T0, rotate to T1, rotate to T2 — each successive
        // rotation must succeed without tripping replay detection.
        let t0 = service.generate_tokens(&user).expect("t0");
        service
            .persist_refresh_jti_from_pair(&t0, user_id)
            .await
            .expect("persist t0");

        let (_, t1) = service
            .refresh_tokens(&t0.refresh_token)
            .await
            .expect("t0 -> t1");
        let (_, _t2) = service
            .refresh_tokens(&t1.refresh_token)
            .await
            .expect("t1 -> t2");

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// #2430: a refresh of a token minted from a read-only API token must
    /// preserve the action-scope ceiling (and repo allow-list) so rotation
    /// cannot be used to launder a scoped token up to full access.
    #[tokio::test]
    async fn test_refresh_tokens_preserves_scope_ceiling() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg.clone());

        let username = format!("scoperot_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        let ceiling = Some(vec!["read:artifacts".to_string()]);
        let t0 = service
            .generate_tokens_with_scope(&user, ceiling.clone(), None)
            .expect("scoped mint");
        service
            .persist_refresh_jti_from_pair(&t0, user_id)
            .await
            .expect("persist t0");

        let (_, t1) = service
            .refresh_tokens(&t0.refresh_token)
            .await
            .expect("t0 -> t1");

        let decoding_key = DecodingKey::from_secret(cfg.jwt_secret.as_bytes());
        let rotated = decode::<Claims>(
            &t1.access_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("rotated access token should decode")
        .claims;
        // The action-scope ceiling rides on BOTH the access and refresh claims
        // (see generate_tokens_with_family_and_scope), so it survives rotation:
        // a refresh cannot launder a read-only token up to full access (#2430).
        assert_eq!(rotated.scopes, ceiling);

        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// #4261: a repository-restricted token keeps its restriction through
    /// refresh. The refresh claims used to carry `allowed_repo_ids: None`, and
    /// `refresh_tokens` re-mints from them, so the rotated access token came
    /// back unrestricted. Rotates twice to check the successor refresh token
    /// carries the restriction as well, and checks the registry refresh path.
    #[tokio::test]
    async fn test_refresh_tokens_preserves_repo_restriction() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg.clone());

        let username = format!("reporot_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let repo = Uuid::new_v4();
        let ceiling = Some(vec!["read:artifacts".to_string()]);
        let decoding_key = DecodingKey::from_secret(cfg.jwt_secret.as_bytes());
        let claims_of = |token: &str| {
            decode::<Claims>(token, &decoding_key, &Validation::new(Algorithm::HS256))
                .expect("token should decode")
                .claims
        };

        let t0 = service
            .generate_tokens_with_repo_scope(&user, Some(vec![repo]))
            .expect("repo-scoped mint");
        service
            .persist_refresh_jti_from_pair(&t0, user_id)
            .await
            .expect("persist t0");
        assert_eq!(
            claims_of(&t0.access_token).allowed_repo_ids,
            Some(vec![repo])
        );

        let (_, t1) = service
            .refresh_tokens(&t0.refresh_token)
            .await
            .expect("t0 -> t1");
        assert_eq!(
            claims_of(&t1.access_token).allowed_repo_ids,
            Some(vec![repo]),
            "first refresh must keep the repository restriction"
        );
        assert_eq!(
            claims_of(&t1.refresh_token).allowed_repo_ids,
            Some(vec![repo])
        );

        let (_, t2) = service
            .refresh_tokens(&t1.refresh_token)
            .await
            .expect("t1 -> t2");
        assert_eq!(
            claims_of(&t2.access_token).allowed_repo_ids,
            Some(vec![repo]),
            "second refresh must keep the repository restriction"
        );

        // The registry offline token (non-rotating /v2/token refresh) carries
        // both the restriction and the scope ceiling into the minted token.
        let offline = service
            .generate_registry_offline_token(&user, Some(vec![repo]), ceiling.clone())
            .await
            .expect("mint registry offline token");
        let (_, minted) = service
            .mint_access_from_registry_refresh(&offline)
            .await
            .expect("registry refresh");
        let minted = claims_of(&minted.access_token);
        assert_eq!(minted.allowed_repo_ids, Some(vec![repo]));
        assert_eq!(minted.scopes, ceiling);

        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // #2477: non-rotating registry refresh (OCI /v2/token refresh grant).
    // The interactive-rotation guarantees are covered separately above
    // (`test_refresh_token_replay_revokes_family`,
    // `test_refresh_token_legitimate_rotation_succeeds`) and are unchanged.
    // -----------------------------------------------------------------------

    /// Runtime (non-macro) row check so the test compiles without a `.sqlx`
    /// cache entry. Returns `(consumed, revoked)` counts for the user's rows.
    async fn jti_counts(pool: &sqlx::PgPool, user_id: Uuid) -> (i64, i64) {
        let consumed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM refresh_token_jti \
             WHERE user_id = $1 AND consumed_at IS NOT NULL",
        )
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count consumed");
        let revoked: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM refresh_token_jti \
             WHERE user_id = $1 AND revoked_at IS NOT NULL",
        )
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count revoked");
        (consumed, revoked)
    }

    /// #2477 regression: the SAME offline token presented repeatedly must
    /// keep minting access tokens — no single-use consumption, no
    /// replay-family-revocation — and the presented refresh token comes
    /// back unchanged.
    #[tokio::test]
    async fn test_registry_refresh_is_reusable_and_does_not_consume_jti() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let service = AuthService::new(pool.clone(), make_test_config());

        let username = format!("regref_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let offline = service
            .generate_registry_offline_token(&user, None, None)
            .await
            .expect("mint registry offline token");

        for attempt in 1..=3 {
            let (_, minted) = service
                .mint_access_from_registry_refresh(&offline)
                .await
                .unwrap_or_else(|e| {
                    panic!("registry refresh attempt {attempt} must succeed, got {e:?}")
                });
            assert_eq!(
                minted.refresh_token, offline,
                "presented refresh token must be returned unchanged"
            );
            assert!(!minted.access_token.is_empty());
        }

        let (consumed, revoked) = jti_counts(&pool, user_id).await;
        assert_eq!(consumed, 0, "registry refresh must NOT consume the jti");
        assert_eq!(
            revoked, 0,
            "registry refresh reuse must NOT revoke the token family"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// S2 expiry ceiling: an access token minted from a reusable registry
    /// refresh credential must not outlive that credential. A deliberately
    /// longer access TTL makes the defect observable immediately instead of
    /// sleeping until a normal seven-day refresh token is near expiry.
    #[tokio::test]
    async fn registry_refresh_access_never_outlives_refresh_credential() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut cfg = Config::test_config();
        cfg.jwt_refresh_token_expiry_days = 1;
        cfg.jwt_access_token_expiry_minutes = 2 * 24 * 60;
        let cfg = Arc::new(cfg);
        let service = AuthService::new(pool.clone(), cfg.clone());

        let username = format!("regexpiry_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let offline = service
            .generate_registry_offline_token(&user, None, None)
            .await
            .expect("mint one-day registry refresh credential");
        let refresh_exp = service
            .decode_token(&offline)
            .expect("decode server-minted refresh token")
            .claims
            .exp;

        let (_, minted) = service
            .mint_access_from_registry_refresh(&offline)
            .await
            .expect("exchange registry refresh credential");
        let access_exp = service
            .decode_token(&minted.access_token)
            .expect("decode exchanged access token")
            .claims
            .exp;

        assert!(
            access_exp <= refresh_exp,
            "registry refresh extended authority past its credential: access exp \
             {access_exp}, refresh exp {refresh_exp}"
        );

        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    /// The expiry ceiling only shortens an access token when the credential
    /// ends first: a registry refresh token far from its own expiry still
    /// yields the configured access-token lifetime.
    #[tokio::test]
    async fn registry_refresh_far_from_expiry_keeps_configured_access_lifetime() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut cfg = Config::test_config();
        cfg.jwt_refresh_token_expiry_days = 7;
        cfg.jwt_access_token_expiry_minutes = 30;
        let service = AuthService::new(pool.clone(), Arc::new(cfg));

        let username = format!("regttl_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let offline = service
            .generate_registry_offline_token(&user, None, None)
            .await
            .expect("mint registry refresh credential");
        let before = Utc::now().timestamp();
        let minted = service.mint_access_from_registry_refresh(&offline).await;
        let after = Utc::now().timestamp();

        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;

        let (_, minted) = minted.expect("exchange registry refresh credential");
        let access_exp = service
            .decode_token(&minted.access_token)
            .expect("decode exchanged access token")
            .claims
            .exp;
        assert_eq!(minted.expires_in, 30 * 60);
        assert!(
            (before + 30 * 60..=after + 30 * 60).contains(&access_exp),
            "access exp {access_exp} is not 30 minutes after the exchange ({before}..={after})"
        );
    }

    /// Explicit revocation (logout / kill-all-sessions / admin sweep) still
    /// bounds the reusable registry token.
    #[tokio::test]
    async fn test_registry_refresh_rejects_explicitly_revoked_token() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let service = AuthService::new(pool.clone(), make_test_config());

        let username = format!("regrev_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let offline = service
            .generate_registry_offline_token(&user, None, None)
            .await
            .expect("mint registry offline token");

        // Control: reusable before revocation.
        assert!(
            service
                .mint_access_from_registry_refresh(&offline)
                .await
                .is_ok(),
            "control registry refresh must succeed before revocation"
        );

        service
            .revoke_all_refresh_token_families(user_id)
            .await
            .expect("revoke families");

        let err = service
            .mint_access_from_registry_refresh(&offline)
            .await
            .expect_err("revoked registry token must be rejected");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected Authentication error, got {err:?}"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// Deactivated account: `load_active_user` filters `is_active = true`
    /// with a direct DB read, so the reusable token dies with the account
    /// even if the watermark cache is warm.
    #[tokio::test]
    async fn test_registry_refresh_rejects_deactivated_user() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let service = AuthService::new(pool.clone(), make_test_config());

        let username = format!("regdeact_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let offline = service
            .generate_registry_offline_token(&user, None, None)
            .await
            .expect("mint registry offline token");

        sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("deactivate user");

        let err = service
            .mint_access_from_registry_refresh(&offline)
            .await
            .expect_err("deactivated user's registry token must be rejected");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected Authentication error, got {err:?}"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// Credential-change watermark: a registry token minted BEFORE a
    /// password change / TOTP toggle must be rejected, same as the
    /// interactive path. Sleep first so the second-granularity comparison
    /// is unambiguous (mirrors `refresh_grant_after_totp_toggle_returns_401`
    /// in oci_v2.rs).
    #[tokio::test]
    async fn test_registry_refresh_rejects_pre_credential_change_token() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let service = AuthService::new(pool.clone(), make_test_config());

        let username = format!("regwm_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let offline = service
            .generate_registry_offline_token(&user, None, None)
            .await
            .expect("mint registry offline token");

        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        invalidate_user_tokens(user_id);

        let err = service
            .mint_access_from_registry_refresh(&offline)
            .await
            .expect_err("pre-credential-change registry token must be rejected");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected Authentication error, got {err:?}"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// #2430 ceiling: the access token minted by the registry refresh must
    /// carry the presenting refresh token's action-scope ceiling (and its
    /// repo allow-list, which is deliberately access-token-only and thus
    /// `None` on every refresh claim) — reuse must never widen the grant.
    #[tokio::test]
    async fn test_registry_refresh_preserves_scope_ceiling() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg.clone());

        let username = format!("regscope_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let ceiling = Some(vec!["read:artifacts".to_string()]);
        let offline = service
            .generate_registry_offline_token(&user, None, ceiling.clone())
            .await
            .expect("mint scoped registry offline token");

        let (_, minted) = service
            .mint_access_from_registry_refresh(&offline)
            .await
            .expect("registry refresh of a scoped token");

        let decoding_key = DecodingKey::from_secret(cfg.jwt_secret.as_bytes());
        let claims = decode::<Claims>(
            &minted.access_token,
            &decoding_key,
            &Validation::new(Algorithm::HS256),
        )
        .expect("minted access token should decode")
        .claims;
        assert_eq!(
            claims.scopes, ceiling,
            "registry refresh must preserve the action-scope ceiling (#2430)"
        );
        assert_eq!(
            claims.allowed_repo_ids, None,
            "repo allow-list mirrors the presenting refresh claims (access-token-only field)"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// #2487 (probe #5, family confusion): a bare web-session refresh token
    /// must NOT be accepted on the non-consuming registry path — otherwise
    /// that path is a replay oracle that revives web tokens, bypassing
    /// single-use rotation + replay-family-revocation. Covers a fresh web
    /// token AND an already-consumed/rotated one.
    #[tokio::test]
    async fn test_web_refresh_token_rejected_on_registry_path() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let service = AuthService::new(pool.clone(), make_test_config());

        let username = format!("webconf_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        // A fresh web-session refresh token (token_type "refresh").
        let web = service.generate_tokens(&user).expect("mint web pair");
        service
            .persist_refresh_jti_from_pair(&web, user_id)
            .await
            .expect("persist web jti");

        let err = service
            .mint_access_from_registry_refresh(&web.refresh_token)
            .await
            .expect_err("web refresh token must be rejected on the registry path");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected Authentication error, got {err:?}"
        );

        // Rotate it once on the web path (consumes the jti), then replay the
        // ORIGINAL consumed token against the registry path: still 401. This
        // is the replay-oracle repro — pre-#2487 the non-consuming path would
        // have minted access from a token the web path had already retired.
        let (_, _rotated) = service
            .refresh_tokens(&web.refresh_token)
            .await
            .expect("web rotation consumes the token");
        let err = service
            .mint_access_from_registry_refresh(&web.refresh_token)
            .await
            .expect_err("consumed web refresh token must still be rejected on the registry path");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected Authentication error, got {err:?}"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// #2487: the inverse — a registry offline token (marked) must NOT be
    /// usable on the interactive web `/api/v1/auth/refresh` path
    /// (`refresh_tokens`), which requires the bare `"refresh"` type.
    #[tokio::test]
    async fn test_registry_token_rejected_on_web_refresh_path() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let service = AuthService::new(pool.clone(), make_test_config());

        let username = format!("regconf_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let user = service.load_active_user(user_id).await.expect("user");

        let offline = service
            .generate_registry_offline_token(&user, None, None)
            .await
            .expect("mint registry offline token");

        let err = service
            .refresh_tokens(&offline)
            .await
            .expect_err("registry offline token must be rejected on the web refresh path");
        assert!(
            matches!(err, AppError::Authentication(_)),
            "expected Authentication error, got {err:?}"
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_cleanup_expired_refresh_token_jti() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };

        let username = format!("cleanup_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;

        // Insert a row whose expires_at is two days in the past.
        let stale_jti = Uuid::new_v4();
        sqlx::query!(
            r#"
            INSERT INTO refresh_token_jti
                (jti, user_id, family_id, issued_at, expires_at)
            VALUES ($1, $2, $3, $4, $5)
            "#,
            stale_jti,
            user_id,
            Uuid::new_v4(),
            Utc::now() - Duration::days(10),
            Utc::now() - Duration::days(2),
        )
        .execute(&pool)
        .await
        .expect("insert stale row");

        // Grace 1h: row with expires_at 2 days ago must be deleted.
        let removed = AuthService::cleanup_expired_refresh_token_jti(&pool, Duration::hours(1))
            .await
            .expect("cleanup succeeds");
        assert!(
            removed >= 1,
            "expected at least the stale row to be removed"
        );

        // Confirm row is gone.
        let row = sqlx::query!(
            "SELECT jti FROM refresh_token_jti WHERE jti = $1",
            stale_jti
        )
        .fetch_optional(&pool)
        .await
        .expect("query");
        assert!(row.is_none(), "stale row must be deleted");

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    // -----------------------------------------------------------------------
    // PR #1190 review regressions (architectural wiring tests).
    //
    // These tests pin the three load-bearing wiring decisions in #1173 /
    // #1174 / #1175 so they cannot quietly regress in future refactors.
    //   1. Password reset revokes the refresh-token family at the DB layer.
    //   2. Access-token validation uses the DB watermark (replica-safe).
    //   3. A profile edit (bumps `users.updated_at` only) does NOT
    //      invalidate active tokens.
    //   4. Static check: `validate_access_token_async` has a real production
    //      caller in middleware so it cannot become dead code again.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_password_reset_revokes_refresh_jti_family() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);

        let username = format!("pwreset_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        // Mint a refresh token and persist its jti.
        let tokens = service.generate_tokens(&user).expect("mint");
        service
            .persist_refresh_jti_from_pair(&tokens, user_id)
            .await
            .expect("persist jti");

        // Simulate the password-reset cleanup that handlers/users.rs now
        // performs alongside `invalidate_user_tokens`.
        let revoked = service
            .revoke_all_refresh_token_families(user_id)
            .await
            .expect("revoke families");
        assert!(revoked >= 1, "expected at least one family row revoked");

        // The previously-minted refresh token must now be rejected by the
        // refresh-grant path (family is revoked at the DB level — visible on
        // every replica).
        let result = service.refresh_tokens(&tokens.refresh_token).await;
        assert!(
            result.is_err(),
            "refresh JWT issued before password reset must 401"
        );

        // The row in refresh_token_jti must be marked revoked_at.
        let token_data = service.decode_token(&tokens.refresh_token).expect("decode");
        let jti = token_data.claims.jti.expect("refresh has jti");
        let row = sqlx::query!(
            "SELECT revoked_at FROM refresh_token_jti WHERE jti = $1",
            jti
        )
        .fetch_one(&pool)
        .await
        .expect("row exists");
        assert!(row.revoked_at.is_some(), "family must be marked revoked");

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM refresh_token_jti WHERE user_id = $1", user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_access_token_validation_uses_db_watermark_after_invalidation() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);

        let username = format!("axw_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        // Mint an access token whose `iat` predates the credential change
        // by 60 seconds (so it's strictly older than `password_changed_at`).
        let tokens = service.generate_tokens(&user).expect("mint");
        // The freshly minted access token has iat=NOW and password_changed_at
        // for the user is NOW - 60s (see `insert_test_user`), so it should
        // currently be ACCEPTED.
        service
            .validate_access_token_async(&tokens.access_token)
            .await
            .expect("token accepted before invalidation");

        // Simulate password change: bump `password_changed_at` to NOW + 60s
        // so the token's iat is strictly less than the watermark.
        sqlx::query!(
            "UPDATE users SET password_changed_at = NOW() + INTERVAL '60 seconds' WHERE id = $1",
            user_id
        )
        .execute(&pool)
        .await
        .expect("bump password_changed_at");

        // Clear the in-memory cache so the next call hits the DB.
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }

        // The async validator must now REJECT the pre-change token via the
        // DB watermark. This is the replica-safe guarantee: even though
        // `invalidate_user_tokens` was never called on this process, the DB
        // is the source of truth.
        let result = service
            .validate_access_token_async(&tokens.access_token)
            .await;
        assert!(
            result.is_err(),
            "access token issued before credential change must be rejected by async validator",
        );

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_users_updated_at_bump_does_not_invalidate_tokens() {
        // Regression for PR #1190 Issue #3: previously the watermark SQL
        // included `users.updated_at` so a benign profile edit (display
        // name, email, role flip) would invalidate every active token.
        // After the fix, only `password_changed_at` and `totp_verified_at`
        // contribute.
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match sqlx::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = make_test_config();
        let service = AuthService::new(pool.clone(), cfg);

        let username = format!("profile_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(&pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;

        let tokens = service.generate_tokens(&user).expect("mint");

        // Drop any cached watermark for this user so the next call re-reads
        // the DB.
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }

        // Simulate a profile edit that bumps ONLY `updated_at` (display name
        // change, etc.) and pushes it well past the token's iat. If the
        // watermark expression still folded in `updated_at`, the next
        // validation would reject the token.
        sqlx::query!(
            "UPDATE users SET updated_at = NOW() + INTERVAL '120 seconds', \
             display_name = 'New Display' WHERE id = $1",
            user_id
        )
        .execute(&pool)
        .await
        .expect("bump updated_at");

        // Clear cache again to force a DB read against the bumped row.
        if let Ok(mut map) = invalidation_map().write() {
            map.remove(&user_id);
        }

        // The token MUST still validate. The watermark only considers
        // password_changed_at / totp_verified_at, neither of which moved.
        service
            .validate_access_token_async(&tokens.access_token)
            .await
            .expect("token must remain valid after benign profile edit");

        // Cleanup.
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
            .execute(&pool)
            .await;
    }

    /// Meta-test: assert that `validate_access_token_async` has at least one
    /// production caller in the middleware/handler tree. Prevents future
    /// regressions where the function gets re-orphaned (the bug PR #1190
    /// review caught: function existed, no caller, replica-safe promise was
    /// a lie).
    ///
    /// Implemented as a file-text search rather than a compile-time check
    /// because the call is behind an `async` boundary in three different
    /// modules and the Rust type system doesn't give us a free way to
    /// observe "function is referenced from this crate path." The test is
    /// cheap (just reads a handful of files) and runs in `cargo test --lib`.
    #[test]
    fn test_validate_access_token_async_has_production_caller() {
        // CARGO_MANIFEST_DIR points at backend/ for this test binary.
        let manifest_dir = env!("CARGO_MANIFEST_DIR");

        let surfaces = [
            "src/api/middleware/auth.rs",
            "src/api/handlers/oci_v2.rs",
            "src/grpc/auth_interceptor.rs",
        ];

        let mut found_in: Vec<&str> = Vec::new();
        for relative in &surfaces {
            let path = std::path::Path::new(manifest_dir).join(relative);
            let contents =
                std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {relative}: {e}"));
            if contents.contains("validate_access_token_async")
                || contents.contains("is_token_invalidated_replica_safe")
            {
                found_in.push(relative);
            }
        }

        assert!(
            !found_in.is_empty(),
            "validate_access_token_async / is_token_invalidated_replica_safe \
             MUST be referenced by at least one of {surfaces:?}. If you are \
             refactoring auth, do not remove the replica-safe call without \
             a written security review (#1173 / PR #1190).",
        );
        // Belt-and-suspenders: at minimum middleware/auth.rs must wire it,
        // because that is the main HTTP request path. Without it, every
        // access-token request would bypass the DB watermark.
        assert!(
            found_in.contains(&"src/api/middleware/auth.rs"),
            "middleware/auth.rs must call the replica-safe validator; \
             found references only in: {found_in:?}",
        );
    }

    /// Meta-test: assert that `validate_access_token_async` re-stamps `is_admin`
    /// from the live DB role. Admin authorization MUST derive from
    /// `users.is_admin`, not the client-supplied JWT claim. A future refactor
    /// that drops the `fetch_live_user_authz` re-stamp would silently reopen the
    /// "forged is_admin=true for a real low-priv subject grants admin" gap.
    ///
    /// Implemented as a source-text search (mirroring
    /// `test_validate_access_token_async_has_production_caller`) because the
    /// re-stamp is an in-function assignment the type system gives no free way
    /// to observe.
    #[test]
    fn test_validate_async_restamps_is_admin_from_db() {
        /// The body of the `fn` whose signature starts with `signature`, up to
        /// its closing brace at four-space indentation (rustfmt layout). The
        /// checks below are scoped to it so a match elsewhere in the file (the
        /// helper's own definition, a comment, this test) cannot satisfy them.
        fn fn_body<'a>(src: &'a str, signature: &str) -> &'a str {
            let start = src
                .find(signature)
                .unwrap_or_else(|| panic!("`{signature}` not found"));
            let len = src[start..]
                .find("\n    }\n")
                .unwrap_or_else(|| panic!("end of `{signature}` not found"));
            &src[start..start + len]
        }

        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let path = std::path::Path::new(manifest_dir).join("src/services/auth_service.rs");
        let src = std::fs::read_to_string(&path).expect("read auth_service.rs");
        // `validate_access_token_async` delegates to `validate_access_token_live`,
        // which shares one body with the registry variant
        // (GHSA-6cjp-mm5w-47wx); the checks below read that body.
        assert!(
            fn_body(&src, "pub(crate) async fn validate_access_token_live(")
                .contains("self.validate_access_claims(token, false)"),
            "validate_access_token_live MUST go through validate_access_claims"
        );
        let validator = fn_body(&src, "async fn validate_access_claims(");

        // The validator must call the live-authz helper.
        assert!(
            validator.contains("fetch_live_user_authz("),
            "validate_access_token_async MUST consult fetch_live_user_authz so \
             admin authorization derives from the DB role, not the JWT claim."
        );
        // And it must assign the result back onto the claims (the re-stamp).
        assert!(
            validator.contains("token_data.claims.is_admin = authz.is_admin;"),
            "validate_access_token_async MUST overwrite token_data.claims.is_admin \
             with the live DB role; do not return the client-supplied claim."
        );
        assert!(
            validator.contains("token_data.claims.is_service_account = authz.is_service_account;"),
            "validate_access_token_async MUST overwrite is_service_account with the \
             live DB flag; the rate-limit exemption reads it (#6401)."
        );

        // The gRPC interceptor must do the same when a DB pool is wired.
        let grpc_path = std::path::Path::new(manifest_dir).join("src/grpc/auth_interceptor.rs");
        let grpc = std::fs::read_to_string(&grpc_path).expect("read auth_interceptor.rs");
        let intercept = fn_body(&grpc, "pub fn intercept(");
        assert!(
            intercept.contains("fetch_live_user_authz("),
            "the gRPC interceptor MUST re-stamp is_admin from the DB role before \
             the require_admin gate when a DB pool is present."
        );
        assert!(
            intercept.contains("token_data.claims.is_admin = authz.is_admin;"),
            "the gRPC interceptor MUST overwrite token_data.claims.is_admin with \
             the live DB role before the require_admin gate."
        );
    }

    // -----------------------------------------------------------------------
    // API token expiration policy (#3460)
    //
    // DB-backed; no-op cleanly when DATABASE_URL is unset (CI provisions
    // Postgres before `cargo test --lib`). Serialized on the shared
    // `system_settings` policy row via `token_policy_serial_lock`.
    // -----------------------------------------------------------------------

    /// Every API-token mint a request reaches is bounded by the request's
    /// presenter (GHSA-756c-4f93-5cmr). The type does most of the work:
    /// `MintPresenter` has private fields and no `Default`, so outside this
    /// module only [`AuthService::mint_presenter_for_credential`] (bounded,
    /// from a validated credential) and [`MintPresenter::interactive_session`]
    /// (unbounded) build one. This test pins the rest, over all production
    /// code under `src` (test modules and `*_tests.rs` files skipped):
    /// - `interactive_session` is reached (called, by UFCS or as a function
    ///   pointer) exactly once, inside `middleware::auth::mint_presenter`,
    ///   after its session check;
    /// - the unbounded `generate_api_token` is reached, in any form, only
    ///   for the image build's push token;
    /// - every `generate_registry_offline_token` call passes `None` scopes,
    ///   so no scoped credential registers a refresh family that
    ///   `is_refresh_session` would take for an interactive session;
    /// - `MintPresenter` still derives no `Default`.
    ///
    /// It cannot pass vacuously: renamed items fail the first checks, and
    /// fewer presenter-taking mint calls than the five handlers of today
    /// fail the count.
    #[test]
    fn every_request_api_token_mint_passes_its_presenter() {
        const BOUNDED: [&str; 2] = [
            ".generate_api_token_with_policy(",
            ".generate_api_token_with_value(",
        ];
        const KNOWN_HANDLER_SITES: usize = 5;
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let this = std::fs::read_to_string(manifest.join("src/services/auth_service.rs"))
            .expect("read auth_service.rs");
        for item in [
            "pub async fn generate_api_token(",
            "pub async fn generate_api_token_with_policy(",
            "pub async fn generate_api_token_with_value(",
            "pub async fn mint_presenter_for_credential(",
            "pub fn interactive_session() -> Self",
        ] {
            assert!(this.contains(item), "{item} renamed");
        }
        let derive = this
            .lines()
            .take_while(|l| !l.starts_with("pub struct MintPresenter"))
            .last()
            .expect("MintPresenter derive");
        assert!(
            derive.starts_with("#[derive(") && !derive.contains("Default"),
            "MintPresenter must not derive Default: {derive}"
        );

        // The lines of `src` outside `#[cfg(test)] mod ... { }` blocks.
        fn production_lines(src: &str) -> Vec<(usize, &str)> {
            let lines: Vec<&str> = src.lines().collect();
            let (mut out, mut i, mut skip_to) = (Vec::new(), 0, None::<String>);
            while i < lines.len() {
                let line = lines[i];
                if let Some(end) = &skip_to {
                    if line == end {
                        skip_to = None;
                    }
                    i += 1;
                    continue;
                }
                if line.trim() == "#[cfg(test)]" {
                    let mut j = i + 1;
                    while j < lines.len() && lines[j].trim().starts_with("#[") {
                        j += 1;
                    }
                    if let Some(next) = lines.get(j) {
                        let t = next.trim();
                        let t = t
                            .strip_prefix("pub(crate) ")
                            .or_else(|| t.strip_prefix("pub "))
                            .unwrap_or(t);
                        if t.starts_with("mod ") && t.ends_with('{') {
                            let indent = &next[..next.len() - next.trim_start().len()];
                            skip_to = Some(format!("{indent}}}"));
                            i = j + 1;
                            continue;
                        }
                    }
                }
                out.push((i + 1, line));
                i += 1;
            }
            out
        }

        // The name of the column-0 `fn` a line declares, if any.
        fn top_level_fn(line: &str) -> Option<&str> {
            let rest = line
                .strip_prefix("pub(crate) ")
                .or_else(|| line.strip_prefix("pub "))
                .unwrap_or(line);
            let rest = rest.strip_prefix("async ").unwrap_or(rest);
            let rest = rest.strip_prefix("fn ")?;
            rest.split(['(', '<']).next()
        }
        // `ident` appears as a whole identifier (not a prefix of a longer one).
        fn has_ident(code: &str, ident: &str) -> bool {
            let word = |c: char| c.is_alphanumeric() || c == '_';
            code.match_indices(ident).any(|(i, _)| {
                !code[..i].chars().next_back().is_some_and(word)
                    && !code[i + ident.len()..].chars().next().is_some_and(word)
            })
        }

        let mut stack = vec![manifest.join("src")];
        let (mut handler_sites, mut bad) = (Vec::new(), Vec::new());
        let mut session_sites: Vec<String> = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read dir") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.ends_with(".rs")
                    || name.ends_with("_tests.rs")
                    || name == "tests.rs"
                    || name == "test_db_helpers.rs"
                {
                    continue;
                }
                let src = std::fs::read_to_string(&path).expect("read source");
                let mut current_fn = "";
                for (n, line) in production_lines(&src) {
                    let code = line.trim_start();
                    if code.starts_with("//") {
                        continue;
                    }
                    let at = format!("{}:{n}", path.display());
                    if let Some(name) = top_level_fn(line) {
                        current_fn = name;
                    }
                    // Any path to it: a call, UFCS or a function pointer.
                    if code.contains("::interactive_session") {
                        if path.ends_with("api/middleware/auth.rs")
                            && current_fn == "mint_presenter"
                        {
                            session_sites.push(at.clone());
                        } else {
                            bad.push(format!("{at}: unbounded interactive_session presenter"));
                        }
                    }
                    // Method call, `AuthService::generate_api_token(` or a
                    // function pointer; the definition itself is exempt.
                    if has_ident(code, "generate_api_token")
                        && !code.contains("fn generate_api_token(")
                        && !path.ends_with("services/image_build_service.rs")
                    {
                        bad.push(format!("{at}: unbounded generate_api_token"));
                    }
                    // A registry offline token registers a refresh family, which
                    // `is_refresh_session` treats as an interactive session; it
                    // must never carry an API token's (or any) scopes.
                    if let Some(call) = code.split("generate_registry_offline_token(").nth(1) {
                        if !code.contains("fn generate_registry_offline_token(") {
                            let args = call.split(')').next().unwrap_or("");
                            if !call.contains(')')
                                || args.rsplit(',').next().map(str::trim) != Some("None")
                            {
                                bad.push(format!(
                                    "{at}: generate_registry_offline_token must pass `None` scopes, on one line"
                                ));
                            }
                        }
                    }
                    if BOUNDED.iter().any(|m| code.contains(m))
                        && !path.ends_with("services/auth_service.rs")
                    {
                        handler_sites.push(at);
                    }
                }
            }
        }
        assert!(
            handler_sites.len() >= KNOWN_HANDLER_SITES,
            "mint call sites: {handler_sites:?}"
        );
        assert_eq!(
            session_sites.len(),
            1,
            "MintPresenter::interactive_session must be reached exactly once, \
             inside middleware::auth::mint_presenter: {session_sites:?}"
        );
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    /// A cascade pass is retried on a deadlock or serialization failure and
    /// on nothing else (GHSA-756c-4f93-5cmr).
    #[test]
    fn cascade_retry_codes_are_deadlock_and_serialization_failure() {
        assert!(is_retryable_cascade_code(Some("40P01")));
        assert!(is_retryable_cascade_code(Some("40001")));
        assert!(!is_retryable_cascade_code(Some("23505")));
        assert!(!is_retryable_cascade_code(None));
    }

    /// The mint choke-point caps at the presenter's expiry, records the
    /// presenting token as the parent, refuses a parent that is no longer
    /// live, and a revocation reaches every generation (GHSA-756c-4f93-5cmr).
    #[tokio::test]
    async fn api_token_mint_is_bounded_by_its_presenter() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::token_policy_serial_lock().await;
        let (user_id, _) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let scopes = || vec!["read:artifacts".to_string()];
        let mint = |presenter: MintPresenter, days: Option<i64>| {
            let svc = &svc;
            async move {
                svc.generate_api_token_with_policy(user_id, "child", scopes(), days, presenter)
                    .await
            }
        };
        let parent_of = |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Option<Uuid>>(
                    "SELECT parent_token_id FROM api_tokens WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("read parent")
            }
        };

        let root = mint(MintPresenter::UNBOUNDED, None).await.expect("root");
        assert_eq!(root.expires_at, None);
        assert_eq!(parent_of(root.id).await, None);

        let cap = Utc::now() + Duration::hours(1);
        let child = mint(
            MintPresenter {
                expires_at: Some(cap),
                parent_token_id: Some(root.id),
            },
            Some(30),
        )
        .await
        .expect("child");
        assert_eq!(child.expires_at, Some(cap), "capped at the presenter");
        assert_eq!(parent_of(child.id).await, Some(root.id));
        let grandchild = mint(
            MintPresenter {
                expires_at: Some(cap),
                parent_token_id: Some(child.id),
            },
            None,
        )
        .await
        .expect("grandchild");
        assert_eq!(grandchild.expires_at, Some(cap));

        svc.revoke_api_token(root.id, user_id)
            .await
            .expect("revoke root");
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM api_tokens WHERE id = ANY($1) AND revoked_at IS NULL",
        )
        .bind(vec![root.id, child.id, grandchild.id])
        .fetch_one(&pool)
        .await
        .expect("count live");
        assert_eq!(live, 0, "the revocation reaches every generation");
        assert!(is_api_token_revoked_in_cache(grandchild.id));

        // A parent revoked (or expired) since the request was authenticated
        // mints nothing.
        let refused = mint(
            MintPresenter {
                expires_at: None,
                parent_token_id: Some(root.id),
            },
            None,
        )
        .await;
        assert!(
            matches!(refused, Err(AppError::Authentication(_))),
            "{refused:?}"
        );
        let expired = mint(MintPresenter::UNBOUNDED, None)
            .await
            .expect("second root");
        sqlx::query("UPDATE api_tokens SET expires_at = NOW() - interval '1 second' WHERE id = $1")
            .bind(expired.id)
            .execute(&pool)
            .await
            .expect("expire");
        let refused = mint(
            MintPresenter {
                expires_at: None,
                parent_token_id: Some(expired.id),
            },
            None,
        )
        .await;
        assert!(matches!(refused, Err(AppError::Authentication(_))));

        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
    }

    /// A revocation reaches every generation, however deep the chain: no
    /// fixed generation limit a holder of a stolen token could out-mint
    /// (GHSA-756c-4f93-5cmr review).
    #[tokio::test]
    async fn revocation_reaches_a_chain_deeper_than_any_fixed_limit() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let scopes = || vec!["read:artifacts".to_string()];

        let root = svc
            .generate_api_token(user_id, "root", scopes(), None)
            .await
            .expect("root")
            .1;
        let mut chain = vec![root];
        for _ in 0..66 {
            let parent = *chain.last().unwrap();
            let child = svc
                .generate_api_token_with_policy(
                    user_id,
                    "child",
                    scopes(),
                    None,
                    MintPresenter {
                        expires_at: None,
                        parent_token_id: Some(parent),
                    },
                )
                .await
                .expect("child");
            chain.push(child.id);
        }

        svc.revoke_api_token(root, user_id)
            .await
            .expect("revoke root");
        let live: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM api_tokens WHERE id = ANY($1) AND revoked_at IS NULL",
        )
        .bind(&chain)
        .fetch_all(&pool)
        .await
        .expect("live");
        let depths: Vec<usize> = live
            .iter()
            .filter_map(|id| chain.iter().position(|c| c == id))
            .collect();

        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        assert!(
            depths.is_empty(),
            "generations still live after revoking the root of a chain of 66: {depths:?}"
        );
    }

    /// A cascade that did not finish (the root's revocation committed, the
    /// cascade failed) is finished by revoking the root again, through either
    /// revocation path, instead of the retry answering 404 with the children
    /// still live (GHSA-756c-4f93-5cmr review).
    #[tokio::test]
    async fn revoking_an_already_revoked_token_finishes_its_cascade() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let config = Arc::new(Config::test_config());
        let svc = AuthService::new(pool.clone(), config.clone());
        let scopes = || vec!["read:artifacts".to_string()];
        let child_of = |parent: Uuid| {
            let svc = &svc;
            async move {
                svc.generate_api_token_with_policy(
                    user_id,
                    "child",
                    scopes(),
                    None,
                    MintPresenter {
                        expires_at: None,
                        parent_token_id: Some(parent),
                    },
                )
                .await
                .expect("child")
                .id
            }
        };
        // The interrupted cascade: the root's own revocation committed, its
        // descendants were never reached.
        let interrupt = |root: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query("UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1")
                    .bind(root)
                    .execute(&pool)
                    .await
                    .expect("revoke the root alone");
            }
        };
        let live = |ids: Vec<Uuid>| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM api_tokens WHERE id = ANY($1) AND revoked_at IS NULL",
                )
                .bind(ids)
                .fetch_one(&pool)
                .await
                .expect("count live")
            }
        };

        let root = svc
            .generate_api_token(user_id, "root", scopes(), None)
            .await
            .expect("root")
            .1;
        let child = child_of(root).await;
        let grandchild = child_of(child).await;
        interrupt(root).await;
        let retried = svc.revoke_api_token(root, user_id).await;
        let after_retry = live(vec![child, grandchild]).await;

        let root2 = svc
            .generate_api_token(user_id, "root2", scopes(), None)
            .await
            .expect("root2")
            .1;
        let child2 = child_of(root2).await;
        interrupt(root2).await;
        let all = crate::services::token_service::TokenService::new(pool.clone(), config)
            .revoke_all_tokens(user_id)
            .await;
        let after_all = live(vec![child2]).await;

        // A token of someone else is still 404, already revoked or not.
        let (other, _) = tdh::create_user(&pool).await;
        let foreign = svc.revoke_api_token(root, other).await;

        for u in [user_id, other] {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(u)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(u)
                .execute(&pool)
                .await;
        }
        assert!(retried.is_ok(), "retrying the revocation: {retried:?}");
        assert_eq!(after_retry, 0, "the retry finishes the cascade");
        assert!(all.is_ok(), "{all:?}");
        assert_eq!(after_all, 0, "revoke_all_tokens finishes the cascade");
        assert!(
            matches!(foreign, Err(AppError::NotFound(_))),
            "another user's token: {foreign:?}"
        );
    }

    /// Poll `audit_log` (the cascade writes it from a spawned task) for the
    /// `API_TOKEN_REVOKED` rows of `token`: (actor, surface, owner_id).
    async fn cascade_audit_rows(
        pool: &PgPool,
        token: Uuid,
        want: usize,
    ) -> Vec<(Option<Uuid>, Option<String>, Option<String>)> {
        let mut rows = Vec::new();
        for _ in 0..50 {
            rows = sqlx::query_as(
                "SELECT user_id, details->>'surface', details->>'owner_id' FROM audit_log \
                 WHERE resource_id = $1 AND action = 'API_TOKEN_REVOKED'",
            )
            .bind(token)
            .fetch_all(pool)
            .await
            .expect("audit rows");
            if rows.len() >= want {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        rows
    }

    /// A cascade nobody retries (the root was revoked, its children never
    /// reached, and the token lists hide the root) is finished by one run of
    /// the sweep, which leaves live trees alone (GHSA-756c-4f93-5cmr review).
    #[tokio::test]
    async fn sweep_finishes_a_cascade_nobody_retries() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let scopes = || vec!["read:artifacts".to_string()];
        let root_token = |name: &'static str| {
            let svc = &svc;
            async move {
                svc.generate_api_token(user_id, name, scopes(), None)
                    .await
                    .expect("root")
                    .1
            }
        };
        let child_of = |parent: Uuid| {
            let svc = &svc;
            async move {
                svc.generate_api_token_with_policy(
                    user_id,
                    "child",
                    scopes(),
                    None,
                    MintPresenter {
                        expires_at: None,
                        parent_token_id: Some(parent),
                    },
                )
                .await
                .expect("child")
                .id
            }
        };
        let live = |ids: Vec<Uuid>| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Uuid>(
                    "SELECT id FROM api_tokens WHERE id = ANY($1) AND revoked_at IS NULL",
                )
                .bind(ids)
                .fetch_all(&pool)
                .await
                .expect("live")
            }
        };

        let root = root_token("root").await;
        let child = child_of(root).await;
        let grandchild = child_of(child).await;
        let kept_root = root_token("kept").await;
        let kept_child = child_of(kept_root).await;
        sqlx::query("UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1")
            .bind(root)
            .execute(&pool)
            .await
            .expect("revoke the root alone");
        let before = live(vec![child, grandchild, kept_child]).await;

        let swept =
            sweep_unfinished_revocations_among(&pool, Some(&[root, child, kept_root])).await;
        let after = live(vec![child, grandchild, kept_child]).await;
        let audit = cascade_audit_rows(&pool, child, 1).await;

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = ANY($1)")
            .bind(vec![child, grandchild])
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await;

        assert_eq!(before.len(), 3, "control: the interrupted tree is live");
        assert!(
            matches!(swept, Ok(n) if n >= 2),
            "the sweep revokes the child and grandchild: {swept:?}"
        );
        assert_eq!(after, vec![kept_child], "only the live tree stays live");
        assert_eq!(
            audit,
            vec![(
                None,
                Some("parent_revoked_sweep".to_string()),
                Some(user_id.to_string())
            )],
            "the sweep's audit row has no actor and names the owner"
        );
    }

    /// The cascade's audit rows name whoever revoked the root, with the
    /// token's owner in the details, and a repeat revocation reports that
    /// the root was already revoked and writes no second cascade row
    /// (GHSA-756c-4f93-5cmr review).
    #[tokio::test]
    async fn revoke_as_names_the_actor_and_reports_a_repeat() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (owner, _) = tdh::create_user(&pool).await;
        let (admin, _) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let scopes = || vec!["read:artifacts".to_string()];
        let root = svc
            .generate_api_token(owner, "root", scopes(), None)
            .await
            .expect("root")
            .1;
        let child = svc
            .generate_api_token_with_policy(
                owner,
                "child",
                scopes(),
                None,
                MintPresenter {
                    expires_at: None,
                    parent_token_id: Some(root),
                },
            )
            .await
            .expect("child")
            .id;

        let first = svc.revoke_api_token_as(root, owner, admin, None).await;
        let audit_first = cascade_audit_rows(&pool, child, 1).await;
        let repeat = svc.revoke_api_token_as(root, owner, admin, None).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let audit_repeat = cascade_audit_rows(&pool, child, 1).await;

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(child)
            .execute(&pool)
            .await;
        for u in [owner, admin] {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(u)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(u)
                .execute(&pool)
                .await;
        }

        assert!(matches!(first, Ok(true)), "first revocation: {first:?}");
        assert!(matches!(repeat, Ok(false)), "repeat revocation: {repeat:?}");
        let expected = vec![(
            Some(admin),
            Some("parent_revoked".to_string()),
            Some(owner.to_string()),
        )];
        assert_eq!(audit_first, expected, "the actor is the revoker");
        assert_eq!(audit_repeat, expected, "a repeat writes no second row");
    }

    /// A cascade that fails after the root committed returns an error, and
    /// the retry it invites finds the root already revoked; the root's
    /// revocation is still audited exactly once, by the first call, and the
    /// retry finishes the cascade (GHSA-756c-4f93-5cmr review round 3).
    #[tokio::test]
    async fn root_revocation_is_audited_once_when_the_cascade_fails_and_is_retried() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (owner, _) = tdh::create_user(&pool).await;
        let (admin, _) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let scopes = || vec!["read:artifacts".to_string()];
        let root = svc
            .generate_api_token(owner, "root", scopes(), None)
            .await
            .expect("root")
            .1;
        let child = svc
            .generate_api_token_with_policy(
                owner,
                "child",
                scopes(),
                None,
                MintPresenter {
                    expires_at: None,
                    parent_token_id: Some(root),
                },
            )
            .await
            .expect("child")
            .id;
        let child_live = || {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT revoked_at IS NULL FROM api_tokens WHERE id = $1",
                )
                .bind(child)
                .fetch_one(&pool)
                .await
                .expect("child row")
            }
        };

        inject_cascade_failure(root);
        let failed = svc
            .revoke_api_token_as(root, owner, admin, Some("user"))
            .await;
        let live_after_failure = child_live().await;
        let retried = svc
            .revoke_api_token_as(root, owner, admin, Some("user"))
            .await;
        let live_after_retry = child_live().await;
        let child_audit = cascade_audit_rows(&pool, child, 1).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let root_audit = cascade_audit_rows(&pool, root, 1).await;

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = ANY($1)")
            .bind(vec![root, child])
            .execute(&pool)
            .await;
        for u in [owner, admin] {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(u)
                .execute(&pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(u)
                .execute(&pool)
                .await;
        }

        assert!(
            matches!(&failed, Err(AppError::Database(m)) if m.contains("injected")),
            "control: the first call fails in the cascade: {failed:?}"
        );
        assert!(live_after_failure, "control: the cascade did not run");
        assert!(matches!(retried, Ok(false)), "the retry: {retried:?}");
        assert!(!live_after_retry, "the retry finishes the cascade");
        assert_eq!(
            child_audit.len(),
            1,
            "the child's cascade row: {child_audit:?}"
        );
        assert_eq!(
            root_audit,
            vec![(Some(admin), Some("user".to_string()), None)],
            "exactly one root row, from the call that revoked it"
        );
    }

    /// Mint-time enforcement at the choke-point, plus the load-bearing
    /// migration-story negative: a token minted with no expiry BEFORE the
    /// policy was enabled keeps authenticating AFTER it is enabled.
    #[tokio::test]
    async fn test_api_token_mint_enforces_expiry_policy_but_never_existing_tokens() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::token_expiry_policy::{self, ApiTokenExpiryPolicy};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::token_policy_serial_lock().await;
        let before = token_expiry_policy::stored_policy(&pool).await;

        let (user_id, _uname) = tdh::create_user(&pool).await;
        let (sa_id, _sa_uname) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET is_service_account = true WHERE id = $1")
            .bind(sa_id)
            .execute(&pool)
            .await
            .expect("flag service account");

        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let scopes = || vec!["read:artifacts".to_string()];

        // Seed: policy inert (the shipped default) -> a non-expiring mint is
        // accepted untouched. This is the pre-#3460 behaviour and the
        // NEGATIVE CONTROL for everything below.
        token_expiry_policy::store_policy(&pool, &ApiTokenExpiryPolicy::default(), user_id)
            .await
            .expect("seed inert policy");
        let legacy = svc
            .generate_api_token_with_policy(
                user_id,
                "legacy-never-expires",
                scopes(),
                None,
                MintPresenter::UNBOUNDED,
            )
            .await
            .expect("inert policy must accept a never-expiring mint");
        assert_eq!(
            legacy.expires_at, None,
            "inert policy must not stamp an expiry"
        );
        assert!(!legacy.policy_applied);
        svc.validate_api_token(&legacy.token)
            .await
            .expect("legacy token authenticates while policy is off");

        // Enable enforcement: 1..=30 days, default 7.
        let enforced = ApiTokenExpiryPolicy {
            require_expiration: true,
            min_days: 1,
            max_days: 30,
            default_days: Some(7),
            apply_to_service_accounts: false,
        };
        token_expiry_policy::store_policy(&pool, &enforced, user_id)
            .await
            .expect("store enforced policy");

        // 1. Omitted expiry -> the default is applied, not a rejection.
        let defaulted = svc
            .generate_api_token_with_policy(
                user_id,
                "defaulted",
                scopes(),
                None,
                MintPresenter::UNBOUNDED,
            )
            .await
            .expect("omitted expiry gets the policy default");
        let exp = defaulted.expires_at.expect("default stamped an expiry");
        let days = (exp - Utc::now()).num_hours();
        assert!(
            (6 * 24..=7 * 24).contains(&days),
            "default_days=7 must stamp ~7 days out, got {days}h"
        );
        assert!(
            defaulted.policy_applied,
            "response must mark the policy application"
        );

        // 2. Explicit out-of-range -> rejected with the permitted range named.
        let err = svc
            .generate_api_token_with_policy(
                user_id,
                "too-long",
                scopes(),
                Some(31),
                MintPresenter::UNBOUNDED,
            )
            .await
            .expect_err("31 days exceeds max_days=30");
        match err {
            AppError::Validation(msg) => assert!(
                msg.contains("between 1 and 30 days"),
                "rejection must name the permitted range: {msg}"
            ),
            other => panic!("expected Validation, got {other:?}"),
        }

        // 3. Explicit in-range -> accepted and stamped.
        let ok = svc
            .generate_api_token_with_policy(
                user_id,
                "in-range",
                scopes(),
                Some(30),
                MintPresenter::UNBOUNDED,
            )
            .await
            .expect("30 days is within range");
        assert!(ok.expires_at.is_some());

        // 4. Service accounts are exempt by default: CI credentials must not
        //    gain a scheduled outage from an admin enabling the policy.
        let sa_tok = svc
            .generate_api_token_with_policy(
                sa_id,
                "ci-token",
                scopes(),
                None,
                MintPresenter::UNBOUNDED,
            )
            .await
            .expect("service-account mint is exempt");
        assert_eq!(
            sa_tok.expires_at, None,
            "exempt SA mint stays never-expiring"
        );
        assert!(!sa_tok.policy_applied);

        // 5. ...until the admin explicitly opts them in.
        let sa_enforced = ApiTokenExpiryPolicy {
            apply_to_service_accounts: true,
            ..enforced
        };
        token_expiry_policy::store_policy(&pool, &sa_enforced, user_id)
            .await
            .expect("store SA-inclusive policy");
        let sa_tok2 = svc
            .generate_api_token_with_policy(
                sa_id,
                "ci-token-2",
                scopes(),
                None,
                MintPresenter::UNBOUNDED,
            )
            .await
            .expect("opted-in SA mint gets the default");
        assert!(sa_tok2.expires_at.is_some(), "opted-in SA mint must expire");
        assert!(sa_tok2.policy_applied);

        // 6. THE MIGRATION STORY (negative test): the pre-policy token still
        //    authenticates under full enforcement. Enforcement is mint-time
        //    only; existing rows are never retroactively expired.
        svc.validate_api_token(&legacy.token).await.expect(
            "pre-existing never-expiring token must still authenticate under an enforced policy",
        );

        // Restore shared state.
        token_expiry_policy::store_policy(&pool, &before, user_id)
            .await
            .expect("restore policy");
        tdh::cleanup_user(&pool, user_id).await;
        tdh::cleanup_user(&pool, sa_id).await;
    }

    /// The exchange cap (#3460): a token pair minted against a credential
    /// expiry never outlives that credential, and `expires_in` reflects the
    /// capped value so clients schedule renewal correctly.
    #[tokio::test]
    async fn test_generate_tokens_with_scope_capped_never_outlives_credential() {
        let svc = make_lazy_auth_service();
        let user = make_test_user();
        let base_secs = make_test_config().jwt_access_token_expiry_minutes * 60;

        // Negative control: no credential expiry -> the base TTL stands.
        let uncapped = svc
            .generate_tokens_with_scope_capped(&user, None, None, None)
            .expect("mint uncapped");
        assert_eq!(uncapped.expires_in as i64, base_secs);

        // A credential expiring in 5 minutes caps the bearer to <= 300s.
        let cap = Utc::now() + Duration::minutes(5);
        let capped = svc
            .generate_tokens_with_scope_capped(&user, None, None, Some(cap))
            .expect("mint capped");
        assert!(
            capped.expires_in <= 300,
            "bearer must not outlive the credential: {}s",
            capped.expires_in
        );
        assert!(
            capped.expires_in >= 295,
            "cap should be ~300s, got {}s",
            capped.expires_in
        );

        // The JWT's own exp claim is capped too (not just the advertised
        // expires_in): decode and compare.
        let claims = decode::<Claims>(
            &capped.access_token,
            &DecodingKey::from_secret(make_test_config().jwt_secret.as_bytes()),
            &Validation::new(Algorithm::HS256),
        )
        .expect("decode capped access token")
        .claims;
        assert!(
            claims.exp <= cap.timestamp(),
            "claims.exp {} must be <= credential exp {}",
            claims.exp,
            cap.timestamp()
        );

        // A credential expiring after the base TTL does not extend it.
        let far = Utc::now() + Duration::days(30);
        let far_pair = svc
            .generate_tokens_with_scope_capped(&user, None, None, Some(far))
            .expect("mint far-capped");
        assert_eq!(far_pair.expires_in as i64, base_secs);
    }

    /// The access-only mint (add-ci-oidc-kubernetes-provider 4.1): the same
    /// expiry cap and scopes as the paired mint, and nothing to refresh
    /// with — `AccessToken` has no refresh field, so the check left is that
    /// the token itself is an access token capped at the credential.
    #[tokio::test]
    async fn test_generate_access_token_capped_signs_no_refresh_and_honours_the_cap() {
        let svc = make_lazy_auth_service();
        let user = make_test_user();
        let base_secs = make_test_config().jwt_access_token_expiry_minutes * 60;
        let scopes = vec![
            "read:artifacts".to_string(),
            "read:repositories".to_string(),
        ];
        let decode_access = |token: &str| {
            decode::<Claims>(
                token,
                &DecodingKey::from_secret(make_test_config().jwt_secret.as_bytes()),
                &Validation::new(Algorithm::HS256),
            )
            .expect("decode access token")
            .claims
        };

        let cap = Utc::now() + Duration::minutes(5);
        let token = svc
            .generate_access_token_capped(&user, Some(scopes.clone()), None, Some(cap))
            .expect("mint access-only");
        let claims = decode_access(&token.access_token);
        assert!(
            claims.exp <= cap.timestamp(),
            "exp must not outlive the credential"
        );
        assert!(
            (295..=300).contains(&token.expires_in),
            "{}",
            token.expires_in
        );
        assert_eq!(claims.token_type, "access");
        assert_eq!(claims.jti, None, "no refresh-token identity on it");
        assert_eq!(claims.family_id, None);
        assert_eq!(claims.scopes, Some(scopes));

        // The same cap as the paired mint: a far credential leaves the base TTL.
        let far = svc
            .generate_access_token_capped(&user, None, None, Some(Utc::now() + Duration::days(30)))
            .expect("mint far");
        assert_eq!(far.expires_in as i64, base_secs);
    }

    // -----------------------------------------------------------------------
    // #4883: a signed-out session's access token is refused.
    //
    // DB-backed; each test no-ops when DATABASE_URL is unset. They use only
    // the public token API, so they run unchanged against a build without the
    // session-family check (where the replay assertions fail).
    // -----------------------------------------------------------------------

    use crate::api::handlers::test_db_helpers as tdh;

    /// A real user row (watermark backdated by `insert_test_user`) and the
    /// service that mints and validates its tokens.
    async fn session_4883_fixture(pool: &sqlx::PgPool, tag: &str) -> (AuthService, User) {
        let service = AuthService::new(pool.clone(), make_test_config());
        let username = format!("s4883_{tag}_{}", &Uuid::new_v4().to_string()[..8]);
        let user_id = insert_test_user(pool, &username).await;
        let mut user = make_test_user();
        user.id = user_id;
        user.username = username;
        (service, user)
    }

    /// One login session: a token pair whose refresh jti row is persisted, as
    /// the login handler does.
    async fn session_4883_login(service: &AuthService, user: &User) -> TokenPair {
        let pair = service.generate_tokens(user).expect("mint pair");
        service
            .persist_refresh_jti_from_pair(&pair, user.id)
            .await
            .expect("persist refresh jti");
        pair
    }

    fn session_4883_family(service: &AuthService, pair: &TokenPair) -> Uuid {
        service
            .validate_access_token(&pair.access_token)
            .expect("fresh access token decodes")
            .family_id
            .expect("a pair's access token carries its family")
    }

    async fn session_4883_cleanup(pool: &sqlx::PgPool, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    fn assert_refused(result: Result<Claims>, what: &str) {
        match result {
            Err(AppError::Authentication(_)) => {}
            other => panic!("{what}: expected a 401 (Authentication), got {other:?}"),
        }
    }

    /// Logout presenting only the access token (the API/CLI shape, #4831)
    /// and logout presenting the refresh token both end the session's access
    /// token on the async (request-path) and the sync validator.
    #[tokio::test]
    async fn test_4883_access_token_refused_after_logout() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (service, user) = session_4883_fixture(&pool, "logout").await;

        // Logout from the access token's family.
        let by_access = session_4883_login(&service, &user).await;
        service
            .validate_access_token_async(&by_access.access_token)
            .await
            .expect("valid before logout");
        let family = session_4883_family(&service, &by_access);
        service
            .revoke_refresh_token_family(family)
            .await
            .expect("logout");
        assert_refused(
            service
                .validate_access_token_async(&by_access.access_token)
                .await,
            "Bearer replay after an access-token logout",
        );
        assert_refused(
            service.validate_access_token(&by_access.access_token),
            "sync validator after an access-token logout",
        );

        // Logout from the refresh token (the browser / body shape).
        let by_refresh = session_4883_login(&service, &user).await;
        service
            .validate_access_token_async(&by_refresh.access_token)
            .await
            .expect("valid before logout");
        service
            .revoke_refresh_token_family_for(&by_refresh.refresh_token)
            .await
            .expect("logout");
        assert_refused(
            service
                .validate_access_token_async(&by_refresh.access_token)
                .await,
            "Bearer replay after a refresh-token logout",
        );

        session_4883_cleanup(&pool, user.id).await;
    }

    /// GHSA-r535-3x9m-9m46: a refresh is refused once the password of a local
    /// account has expired, whether or not the refresh token's row is still
    /// recorded. An unexpired password, expiry 0, an SSO account and a service
    /// account refresh as before, and the account's API token keeps working.
    #[tokio::test]
    async fn refresh_is_refused_once_a_local_password_has_expired() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let mut failures = Vec::new();
        for (
            label,
            expiry_days,
            changed_days_ago,
            provider,
            service_account,
            row_kept,
            refreshes,
        ) in [
            ("expired", 90, 400, "local", false, true, false),
            ("expired, no row", 90, 400, "local", false, false, false),
            ("not expired", 90, 10, "local", false, true, true),
            ("expiry off", 0, 400, "local", false, true, true),
            ("SSO account", 90, 400, "oidc", false, true, true),
            ("service account", 90, 400, "local", true, true, true),
        ] {
            let (_, user) = session_4883_fixture(&pool, "r535").await;
            let mut config = (*make_test_config()).clone();
            config.password_expiry_days = expiry_days;
            let service = AuthService::new(pool.clone(), Arc::new(config));
            sqlx::query(
                "UPDATE users SET password_changed_at = NOW() - make_interval(days => $2), \
                 auth_provider = $3::auth_provider, is_service_account = $4 WHERE id = $1",
            )
            .bind(user.id)
            .bind(changed_days_ago)
            .bind(provider)
            .bind(service_account)
            .execute(&pool)
            .await
            .expect("set up the account");
            let (api_token, _) = service
                .generate_api_token(user.id, "r535", vec!["read:artifacts".into()], None)
                .await
                .expect("mint API token");
            let session = session_4883_login(&service, &user).await;
            if !row_kept {
                sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
                    .bind(user.id)
                    .execute(&pool)
                    .await
                    .expect("drop the refresh row");
            }

            let refreshed = service.refresh_tokens(&session.refresh_token).await;
            let api_token_works = service.validate_api_token(&api_token).await.is_ok();
            let flagged: bool =
                sqlx::query_scalar("SELECT must_change_password FROM users WHERE id = $1")
                    .bind(user.id)
                    .fetch_one(&pool)
                    .await
                    .expect("read the flag");
            session_4883_cleanup(&pool, user.id).await;

            let as_expected = match &refreshed {
                Ok(_) => refreshes,
                Err(AppError::Authentication(m)) => !refreshes && m.contains("expired"),
                Err(_) => false,
            };
            if !as_expected {
                failures.push(format!("{label}: refresh gave {:?}", refreshed.err()));
            }
            if !api_token_works {
                failures.push(format!("{label}: API token refused"));
            }
            if flagged {
                failures.push(format!("{label}: must_change_password was set"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// Refresh-token replay detection revokes the family; every access token
    /// minted in it (the original and the rotated ones) is refused.
    #[tokio::test]
    async fn test_4883_access_tokens_refused_after_refresh_replay() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (service, user) = session_4883_fixture(&pool, "replay").await;
        let first = session_4883_login(&service, &user).await;
        let (_, second) = service
            .refresh_tokens(&first.refresh_token)
            .await
            .expect("first rotation");
        let (_, third) = service
            .refresh_tokens(&second.refresh_token)
            .await
            .expect("second rotation");
        service
            .validate_access_token_async(&third.access_token)
            .await
            .expect("current access token valid before the replay");

        // `first` was consumed and its successor `second` is spent too, so this
        // is a genuine replay, not a benign double-submit.
        let replay = service.refresh_tokens(&first.refresh_token).await;
        assert!(replay.is_err(), "the replayed refresh token is refused");

        for (label, pair) in [("first", &first), ("second", &second), ("third", &third)] {
            assert_refused(
                service
                    .validate_access_token_async(&pair.access_token)
                    .await,
                &format!("{label} access token after refresh replay"),
            );
        }

        session_4883_cleanup(&pool, user.id).await;
    }

    /// A password change (the change-password handler's sequence: new
    /// `password_changed_at`, local watermark, user-wide refresh revocation)
    /// refuses the old access token. Covered by the credential watermark; this
    /// pins that it composes with the family check.
    #[tokio::test]
    async fn test_4883_access_token_refused_after_password_change() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (service, user) = session_4883_fixture(&pool, "pwchange").await;
        let pair = session_4883_login(&service, &user).await;
        service
            .validate_access_token_async(&pair.access_token)
            .await
            .expect("valid before the password change");

        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        sqlx::query("UPDATE users SET password_changed_at = NOW() WHERE id = $1")
            .bind(user.id)
            .execute(&pool)
            .await
            .expect("change password");
        invalidate_user_tokens(user.id);
        service
            .revoke_all_refresh_token_families(user.id)
            .await
            .expect("revoke refresh families");

        assert_refused(
            service
                .validate_access_token_async(&pair.access_token)
                .await,
            "Bearer replay after a password change",
        );

        session_4883_cleanup(&pool, user.id).await;
    }

    /// Signing out one session leaves the user's other sessions alone.
    #[tokio::test]
    async fn test_4883_logout_leaves_other_sessions_valid() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (service, user) = session_4883_fixture(&pool, "scope").await;
        let signed_out = session_4883_login(&service, &user).await;
        let other = session_4883_login(&service, &user).await;
        assert_ne!(
            session_4883_family(&service, &signed_out),
            session_4883_family(&service, &other),
            "two logins are two families"
        );

        service
            .revoke_refresh_token_family(session_4883_family(&service, &signed_out))
            .await
            .expect("logout");

        assert_refused(
            service
                .validate_access_token_async(&signed_out.access_token)
                .await,
            "the signed-out session",
        );
        service
            .validate_access_token_async(&other.access_token)
            .await
            .expect("another session's access token stays valid");
        service
            .validate_access_token(&other.access_token)
            .expect("and passes the sync validator");
        service
            .refresh_tokens(&other.refresh_token)
            .await
            .expect("and keeps refreshing");

        session_4883_cleanup(&pool, user.id).await;
    }

    /// The user-wide refresh revocation alone (what the TOTP toggle runs after
    /// exempting the caller, #1370) does not end the caller's access token:
    /// only a sign-out or a replay records the family. A later logout of that
    /// session still does, although its jti rows are already revoked.
    #[tokio::test]
    async fn test_4883_user_wide_revocation_keeps_access_token_until_logout() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (service, user) = session_4883_fixture(&pool, "userwide").await;
        let pair = session_4883_login(&service, &user).await;

        service
            .revoke_all_refresh_token_families(user.id)
            .await
            .expect("user-wide revocation");
        service
            .validate_access_token_async(&pair.access_token)
            .await
            .expect("the access token is not ended by the user-wide sweep alone");

        let revoked_rows = service
            .revoke_refresh_token_family(session_4883_family(&service, &pair))
            .await
            .expect("logout");
        assert_eq!(revoked_rows, 0, "the jti rows were already revoked");
        assert_refused(
            service
                .validate_access_token_async(&pair.access_token)
                .await,
            "Bearer replay after logout of an already-swept family",
        );

        session_4883_cleanup(&pool, user.id).await;
    }

    /// Cross-replica bound: a sign-out recorded by another replica (a row this
    /// process did not write) is seen on a cache miss at once, and through a
    /// cached "not revoked" verdict once that verdict's TTL lapses.
    #[tokio::test]
    async fn test_4883_remote_revocation_seen_within_cache_ttl() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let insert_remote = |family: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO session_family_revocations (family_id, reason, expires_at) \
                     VALUES ($1, 'logout', NOW() + INTERVAL '1 hour')",
                )
                .bind(family)
                .execute(&pool)
                .await
                .expect("remote revocation row");
            }
        };

        // Miss path: never seen here, revoked elsewhere, refused on first use.
        let (service, user) = session_4883_fixture(&pool, "remote").await;
        let pair = session_4883_login(&service, &user).await;
        let family = session_4883_family(&service, &pair);
        insert_remote(family).await;
        assert_refused(
            service
                .validate_access_token_async(&pair.access_token)
                .await,
            "a family revoked by another replica, first lookup",
        );

        // Cached verdict: valid until the TTL lapses, refused after.
        let ttl = std::time::Duration::from_millis(400);
        let cached = Uuid::new_v4();
        assert!(!is_session_family_revoked_with_ttl(&pool, cached, ttl)
            .await
            .unwrap());
        insert_remote(cached).await;
        assert!(
            !is_session_family_revoked_with_ttl(&pool, cached, ttl)
                .await
                .unwrap(),
            "inside the TTL the cached verdict answers"
        );
        tokio::time::sleep(ttl + std::time::Duration::from_millis(100)).await;
        assert!(
            is_session_family_revoked_with_ttl(&pool, cached, ttl)
                .await
                .unwrap(),
            "after the TTL the DB is asked again and the revocation is seen"
        );

        // TTL 0: no negative caching, every lookup asks the DB.
        let uncached = Uuid::new_v4();
        let zero = std::time::Duration::ZERO;
        assert!(!is_session_family_revoked_with_ttl(&pool, uncached, zero)
            .await
            .unwrap());
        insert_remote(uncached).await;
        assert!(is_session_family_revoked_with_ttl(&pool, uncached, zero)
            .await
            .unwrap());

        for f in [family, cached, uncached] {
            let _ = sqlx::query("DELETE FROM session_family_revocations WHERE family_id = $1")
                .bind(f)
                .execute(&pool)
                .await;
        }
        session_4883_cleanup(&pool, user.id).await;
    }

    /// The revocation row outlives every token of the family and is pruned by
    /// the refresh-token janitor once past `expires_at` plus the grace.
    #[tokio::test]
    async fn test_4883_revocation_row_lifetime_and_pruning() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let service = AuthService::new(pool.clone(), make_test_config());
        let family = Uuid::new_v4();
        service
            .revoke_refresh_token_family(family)
            .await
            .expect("logout of a family with no jti rows");
        let (reason, lifetime_secs): (String, f64) = sqlx::query_as(
            "SELECT reason, EXTRACT(EPOCH FROM expires_at - revoked_at)::float8 \
             FROM session_family_revocations WHERE family_id = $1",
        )
        .bind(family)
        .fetch_one(&pool)
        .await
        .expect("the family is recorded even without jti rows");
        assert_eq!(reason, "logout");
        let refresh_secs = (make_test_config().jwt_refresh_token_expiry_days * 86_400) as f64;
        assert!(
            lifetime_secs > refresh_secs,
            "row lifetime {lifetime_secs}s must cover the refresh lifetime {refresh_secs}s"
        );

        let stale = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO session_family_revocations (family_id, reason, revoked_at, expires_at) \
             VALUES ($1, 'refresh_replay', NOW() - INTERVAL '10 days', NOW() - INTERVAL '2 days')",
        )
        .bind(stale)
        .execute(&pool)
        .await
        .expect("stale row");
        AuthService::cleanup_expired_refresh_token_jti(&pool, Duration::hours(1))
            .await
            .expect("janitor");
        let left: Vec<Uuid> = sqlx::query_scalar(
            "SELECT family_id FROM session_family_revocations WHERE family_id = ANY($1)",
        )
        .bind(vec![family, stale])
        .fetch_all(&pool)
        .await
        .expect("query");
        assert_eq!(left, vec![family], "only the expired row is pruned");

        let _ = sqlx::query("DELETE FROM session_family_revocations WHERE family_id = $1")
            .bind(family)
            .execute(&pool)
            .await;
    }

    #[test]
    fn test_4883_session_family_cache_semantics() {
        let ttl = std::time::Duration::from_secs(5);
        let t0 = Instant::now();
        let later = |secs| t0 + std::time::Duration::from_secs(secs);
        let mut cache = SessionFamilyCache::new(16);
        let (live, revoked) = (Uuid::new_v4(), Uuid::new_v4());

        assert_eq!(cache.get(live, t0, ttl), None, "unknown family: ask the DB");
        cache.record(live, false, t0, ttl);
        assert_eq!(cache.get(live, later(4), ttl), Some(false));
        assert_eq!(
            cache.get(live, later(5), ttl),
            None,
            "negative verdict expires"
        );

        cache.record(revoked, true, t0, ttl);
        assert_eq!(
            cache.get(revoked, later(3600), ttl),
            Some(true),
            "a revocation is sticky"
        );
        cache.record(revoked, false, later(1), ttl);
        assert_eq!(
            cache.get(revoked, later(2), ttl),
            Some(true),
            "a racing not-revoked read never resurrects a revoked family"
        );
        cache.record(live, true, later(1), ttl);
        assert_eq!(
            cache.get(live, later(2), ttl),
            Some(true),
            "live -> revoked"
        );

        let mut uncached = SessionFamilyCache::new(16);
        uncached.record(live, false, t0, std::time::Duration::ZERO);
        assert!(uncached.entries.is_empty(), "TTL 0 caches no negatives");
    }

    #[test]
    fn test_4883_session_family_cache_is_bounded() {
        let ttl = std::time::Duration::from_secs(5);
        let t0 = Instant::now();
        let mut cache = SessionFamilyCache::new(4);
        let revoked = Uuid::new_v4();
        cache.record(revoked, true, t0, ttl);
        for _ in 0..3 {
            cache.record(Uuid::new_v4(), false, t0, ttl);
        }
        assert_eq!(cache.entries.len(), 4);

        // Full of fresh entries: the negatives go, the revocation stays.
        let newcomer = Uuid::new_v4();
        cache.record(newcomer, false, t0, ttl);
        assert!(cache.entries.len() <= 4);
        assert_eq!(cache.get(revoked, t0, ttl), Some(true));
        assert_eq!(cache.get(newcomer, t0, ttl), Some(false));

        // Full of revocations: everything is dropped rather than growing.
        let mut full = SessionFamilyCache::new(2);
        full.record(Uuid::new_v4(), true, t0, ttl);
        full.record(Uuid::new_v4(), true, t0, ttl);
        full.record(Uuid::new_v4(), true, t0, ttl);
        assert!(full.entries.len() <= 2);

        // Held near capacity by fresh revocations, one sweep frees a quarter
        // of the bound, so the next inserts do not each sweep again.
        let mut busy = SessionFamilyCache::new(8);
        for _ in 0..8 {
            busy.record(Uuid::new_v4(), true, t0, ttl);
        }
        busy.record(Uuid::new_v4(), true, t0, ttl);
        assert!(
            busy.entries.len() <= 8 - 8 / 4,
            "one eviction leaves headroom, len {}",
            busy.entries.len()
        );
    }

    #[test]
    fn test_4883_session_revocation_cache_ttl_parsing() {
        let secs = |raw| parse_session_revocation_cache_ttl(raw).as_secs();
        assert_eq!(secs(None), 5, "default");
        assert_eq!(secs(Some("")), 5);
        assert_eq!(secs(Some("abc")), 5);
        assert_eq!(secs(Some("-1")), 5);
        assert_eq!(secs(Some("0")), 0, "0 disables the negative cache");
        assert_eq!(secs(Some(" 2 ")), 2);
        assert_eq!(
            secs(Some("86400")),
            300,
            "clamped to the API-token cache TTL"
        );
        assert!(!SESSION_SIGNED_OUT_MESSAGE
            .to_ascii_lowercase()
            .contains("expired"));
    }

    /// #4987: a verified API token is recorded on the request in flight, on
    /// the first validation and on a cache hit alike, so an audit row written
    /// for the request (`PROXY_SCAN_BLOCKED`) can name the token.
    #[tokio::test]
    async fn test_4987_validated_api_token_is_recorded_on_the_request() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::request_span::{recorded_api_token, with_request_span};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let svc = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, token_id) = svc
            .generate_api_token(user_id, "audit-4987", vec!["read:artifacts".into()], None)
            .await
            .expect("mint API token");

        let (svc_ref, token_ref) = (&svc, token.as_str());
        let seen = || {
            with_request_span(tracing::Span::none(), async move {
                assert_eq!(recorded_api_token(), None, "nothing before auth");
                svc_ref
                    .validate_api_token(token_ref)
                    .await
                    .expect("validates");
                recorded_api_token()
            })
        };
        let first = seen().await;
        let cached = seen().await;
        let refused = with_request_span(tracing::Span::none(), async {
            let _ = svc.validate_api_token("ak_nottoken_garbage").await;
            recorded_api_token()
        })
        .await;
        tdh::cleanup_user(&pool, user_id).await;

        assert_eq!(first, Some(token_id), "cache miss");
        assert_eq!(cached, Some(token_id), "cache hit");
        assert_eq!(refused, None, "a refused token records nothing");
    }

    // -----------------------------------------------------------------------
    // #6730: read-only PBKDF2 verification through `verify_password`.
    // -----------------------------------------------------------------------

    use crate::services::password_pbkdf2::{self, phc_for_tests, Digest as Pbkdf2Digest};

    fn pbkdf2_hash_6730(digest: Pbkdf2Digest, secret: &str) -> String {
        phc_for_tests(digest, password_pbkdf2::MIN_ITERATIONS, &[0x5a; 16], secret)
    }

    #[tokio::test]
    async fn pbkdf2_6730_verify_password_accepts_both_digests() {
        for digest in [Pbkdf2Digest::Sha256, Pbkdf2Digest::Sha512] {
            let stored = pbkdf2_hash_6730(digest, "Correct-Horse-Battery-2026");
            assert!(
                AuthService::verify_password("Correct-Horse-Battery-2026", &stored)
                    .await
                    .expect("verify"),
                "{digest:?}"
            );
            assert!(
                !AuthService::verify_password("correct-horse-battery-2026", &stored)
                    .await
                    .expect("verify"),
                "{digest:?}"
            );
        }
    }

    #[tokio::test]
    async fn pbkdf2_6730_verify_password_rejects_malformed_and_out_of_range() {
        let good = pbkdf2_hash_6730(Pbkdf2Digest::Sha256, "pw");
        for stored in [
            good.replace("$i=1000$", "$i=999$"),
            good.replace("$i=1000$", "$i=10000001$"),
            good.replace("$pbkdf2-sha256$", "$pbkdf2-sha1$"),
            format!("{good}="),
            "$pbkdf2-sha512$".to_string(),
        ] {
            let err = AuthService::verify_password("pw", &stored)
                .await
                .expect_err(&stored);
            assert!(
                matches!(&err, AppError::Internal(m) if m.contains("malformed PBKDF2 hash")),
                "{stored}: {err:?}"
            );
        }
    }

    /// bcrypt verification is byte-for-byte what it was before #6730: the
    /// same results as calling the `bcrypt` crate directly, the same error
    /// text for a hash it cannot parse, and the timing pad is still bcrypt.
    #[tokio::test]
    async fn bcrypt_6730_verification_is_unchanged() {
        // OpenBSD / John the Ripper bcrypt vector, and fresh `$2b$` hashes at
        // the test cost and at the legacy cost 10.
        let mut cases = vec![(
            "U*U".to_string(),
            "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW".to_string(),
        )];
        for cost in [4, 10] {
            cases.push((
                format!("pw-{cost}"),
                bcrypt::hash(format!("pw-{cost}"), cost).expect("hash"),
            ));
        }
        for (password, stored) in &cases {
            for candidate in [password.as_str(), "not-the-password", ""] {
                assert_eq!(
                    AuthService::verify_password(candidate, stored)
                        .await
                        .expect("verify"),
                    bcrypt::verify(candidate, stored).expect("bcrypt verify"),
                    "{stored} / {candidate}"
                );
            }
            assert!(AuthService::verify_password(password, stored)
                .await
                .expect("verify"));
        }

        // A hash neither scheme can parse keeps bcrypt's error. The last two
        // pin the routing: only a `$pbkdf2-` prefix goes to PBKDF2, so a
        // string without the leading `$` or without the `-` stays on bcrypt.
        for stored in [
            "",
            "plaintext",
            "$2b$04$short",
            "pbkdf2-sha256$i=1000$a$b",
            "$pbkdf2$i=1000$a$b",
        ] {
            let expected = bcrypt::verify("pw", stored).expect_err(stored).to_string();
            let err = AuthService::verify_password("pw", stored)
                .await
                .expect_err(stored);
            assert!(
                matches!(&err, AppError::Internal(m)
                    if *m == format!("Password verification failed: {expected}")),
                "{stored}: {err:?}"
            );
        }

        // The unknown-user timing pad is still a bcrypt hash at the bcrypt
        // cost, not PBKDF2.
        let pad = AuthService::dummy_bcrypt_hash();
        assert!(!password_pbkdf2::is_pbkdf2(pad));
        assert!(
            pad.starts_with(&format!("$2b${:02}$", bcrypt_cost())),
            "{pad}"
        );
        // And `hash_password` still writes bcrypt only.
        let written = AuthService::hash_password("pw").await.expect("hash");
        assert!(written.starts_with("$2b$"), "{written}");
    }

    /// A PBKDF2 verify takes the same auth permit as bcrypt: with the only
    /// slot held elsewhere it sheds to 503 like a bcrypt verify does, and
    /// once the slot frees it runs and returns it.
    ///
    /// Installs a one-slot cap; nextest's process-per-test isolation keeps
    /// the `OnceLock` private to this test.
    #[tokio::test]
    async fn pbkdf2_6730_verify_takes_the_auth_permit() {
        let sem = Arc::new(Semaphore::new(1));
        install_global_auth_semaphore(Some(sem.clone()));
        let installed = installed_global_auth_semaphore().expect("a cap is installed");
        assert!(
            Arc::ptr_eq(&installed, &sem),
            "another cap was installed first in this process"
        );
        let stored = pbkdf2_hash_6730(Pbkdf2Digest::Sha512, "pw");

        let held = sem.clone().acquire_owned().await.expect("permit");
        let shed = AuthService::verify_password("pw", &stored).await;
        assert!(
            matches!(shed, Err(AppError::ServiceUnavailable(_))),
            "a PBKDF2 verify must queue on the auth cap and shed: {shed:?}"
        );
        drop(held);

        assert!(AuthService::verify_password("pw", &stored)
            .await
            .expect("verify"));
        assert_eq!(sem.available_permits(), 1, "the permit came back");
    }

    /// Login against a stored PBKDF2 password hash, and the hash is never
    /// rewritten by a successful login.
    #[tokio::test]
    async fn pbkdf2_6730_login_with_a_pbkdf2_password_hash() {
        let Some((pool, svc)) = login_test_service().await else {
            return;
        };
        for digest in [Pbkdf2Digest::Sha256, Pbkdf2Digest::Sha512] {
            let username = format!("pbkdf2_{}", &Uuid::new_v4().to_string()[..8]);
            let user_id = insert_test_user(&pool, &username).await;
            let password = "Correct-Horse-Battery-2026";
            let stored = pbkdf2_hash_6730(digest, password);
            sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
                .bind(&stored)
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("store PBKDF2 hash");

            let wrong = svc.authenticate(&username, "wrong-password").await;
            let ok = svc.authenticate(&username, password).await;
            let login = svc
                .authenticate_for_login(&username, password, TimingPad::On)
                .await;
            let after: Option<String> =
                sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
                    .bind(user_id)
                    .fetch_one(&pool)
                    .await
                    .expect("read hash");
            drop_test_user(&pool, user_id).await;

            assert!(wrong.is_err(), "{digest:?}: wrong password accepted");
            assert!(ok.is_ok(), "{digest:?}: login failed: {:?}", ok.err());
            assert!(login.is_ok(), "{digest:?}: login endpoint path failed");
            assert_eq!(
                after.as_deref(),
                Some(stored.as_str()),
                "{digest:?}: the PBKDF2 hash must not be rewritten"
            );
        }
    }

    /// An API token whose stored hash is PBKDF2 validates, a token with the
    /// same prefix and a different secret does not, and the row is not
    /// rewritten.
    #[tokio::test]
    async fn pbkdf2_6730_api_token_with_a_pbkdf2_hash() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _uname) = tdh::create_user(&pool).await;
        let minter = AuthService::new(pool.clone(), Arc::new(Config::test_config()));
        let (token, token_id) = minter
            .generate_api_token(user_id, "pbkdf2-6730", vec!["read:artifacts".into()], None)
            .await
            .expect("mint API token");
        let stored = pbkdf2_hash_6730(Pbkdf2Digest::Sha256, &token);
        sqlx::query("UPDATE api_tokens SET token_hash = $1 WHERE id = $2")
            .bind(&stored)
            .bind(token_id)
            .execute(&pool)
            .await
            .expect("store PBKDF2 token hash");

        // Same 8-byte prefix, different secret.
        let mut forged = token.clone();
        let last = forged.pop().expect("non-empty token");
        forged.push(if last == '0' { '1' } else { '0' });

        let forged_result = AuthService::new(pool.clone(), Arc::new(Config::test_config()))
            .validate_api_token(&forged)
            .await;
        let valid = AuthService::new(pool.clone(), Arc::new(Config::test_config()))
            .validate_api_token(&token)
            .await;
        let after: String = sqlx::query_scalar("SELECT token_hash FROM api_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&pool)
            .await
            .expect("read token hash");
        tdh::cleanup_user(&pool, user_id).await;

        assert!(
            forged_result.is_err(),
            "a different secret must not validate"
        );
        assert!(
            valid.is_ok(),
            "PBKDF2 token hash must validate: {:?}",
            valid.err()
        );
        assert_eq!(after, stored, "the token hash must not be rewritten");
    }
}
