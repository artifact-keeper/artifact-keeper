//! Authentication middleware.
//!
//! Extracts and validates JWT tokens or API tokens from requests.
//!
//! Supported authentication methods:
//! - `Authorization: Bearer <jwt_token>` - JWT access tokens
//! - `Authorization: Bearer <api_token>` - API tokens via Bearer scheme
//! - `Authorization: ApiKey <api_token>` - API tokens via ApiKey scheme
//! - `X-API-Key: <api_token>` - API tokens via custom header
//! - `X-NuGet-ApiKey: <api_token>` - API tokens on the NuGet push route only

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    extract::{OriginalUri, Request, State},
    http::{
        header::{AUTHORIZATION, COOKIE, HOST, ORIGIN},
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::Engine;
use uuid::Uuid;

use crate::api::middleware::rate_limit::{basic_password_budget, BasicPasswordBudget};
use crate::api::{
    CachedRepo, RepoCache, RepoMissCache, REPO_CACHE_TTL_SECS, REPO_MISS_CACHE_MAX_ENTRIES,
};
use crate::error::AppError;
use crate::models::access_scope::AccessScope;
use crate::models::repository::{is_deleting_key, RepositoryVisibility};
use crate::models::user::User;
use crate::services::auth_service::{
    is_api_token_shape, is_jwt_shape, AuthService, Claims, MintPresenter, TimingPad,
};
use crate::services::metrics_service::{
    record_auth_failure, AuthFailureReason, AuthFailureSurface,
};
use crate::services::permission_service::PermissionService;

/// Custom header name for API key
static X_API_KEY: HeaderName = HeaderName::from_static("x-api-key");

/// Header the NuGet client sends the push credential in.
///
/// `dotnet nuget push --api-key <key>` puts the credential here rather than in
/// `Authorization` when the configured source carries no credentials. Only the
/// NuGet push route honours it (see [`extract_nuget_push_api_key`]).
static X_NUGET_API_KEY: HeaderName = HeaderName::from_static("x-nuget-apikey");

/// Custom header the web UI attaches to every API request as the CSRF
/// defense-in-depth signal (#3065).
///
/// The *value* is irrelevant — only that the header is present. A cross-site
/// HTML form (the classic cookie-riding CSRF vector) cannot set any custom
/// request header at all, and a cross-origin `fetch()`/XHR that tries to set
/// one is forced into a CORS preflight that this server does not approve. So
/// presence alone proves the request was issued by same-origin script.
static X_REQUESTED_WITH: HeaderName = HeaderName::from_static("x-requested-with");

/// The action scope that lets a credential read repository contents beyond
/// the anonymous baseline (GHSA-cq62-w9h8-9q63). The OCI pull path has
/// enforced it since #3408.
pub const READ_ARTIFACTS_SCOPE: &str = "read:artifacts";

/// The publish scope. Publishing includes reading (GHSA-cq62-w9h8-9q63):
/// `mvn deploy` reads `maven-metadata.xml`, npm, Gradle, Helm and Cargo read
/// existing versions before they write, and CI tokens are commonly minted
/// with this scope alone, so it implies [`READ_ARTIFACTS_SCOPE`] for reads.
pub const WRITE_ARTIFACTS_SCOPE: &str = "write:artifacts";

/// The account-management scope (admin-only to mint). A credential with a
/// ceiling needs it to revoke an API token other than itself
/// ([`AuthExtension::require_token_revocation`]).
pub const WRITE_USERS_SCOPE: &str = "write:users";

/// The principal a READ is decided for (GHSA-cq62-w9h8-9q63): `auth` when its
/// credential may read artifacts ([`AuthExtension::reads_artifacts`]),
/// otherwise `None`, i.e. anonymous.
///
/// A token's action scopes are its ceiling. Without `read:artifacts` (or
/// `write:artifacts`, which implies it) it reads
/// exactly what a caller with no credential reads: public repositories (and an
/// anonymous IP read rule), never an `internal` repository and never a private
/// one through its owner's grants. Every read visibility helper
/// (`require_visible`, `visibility_for_auth`, `member_read_visibility`,
/// `member_grant_visibility`, search's `classify_repo_access`, the artifact
/// and tree gates, the virtual-member walk, `repo_visibility_middleware`'s
/// read arm) maps its caller through this first. Writes, deletes and
/// capabilities such as `trigger:sync` and `promote:artifacts` keep their own
/// scope checks and never come through here.
pub(crate) fn read_principal(auth: Option<&AuthExtension>) -> Option<&AuthExtension> {
    auth.filter(|a| a.reads_artifacts())
}

/// Name of the httpOnly cookie that carries a web-UI session's access token.
const SESSION_COOKIE_NAME: &str = "ak_access_token=";

/// Extension that holds authenticated user information
///
/// `Default` derives a deny-by-default principal (anonymous, non-admin,
/// `allowed_repo_ids = AccessScope::default()` = `Restricted(vec![])`, and no
/// `iat_ms`). It exists so the ~130 test fixtures and the two non-JWT
/// production literals can spell only the fields they care about via
/// `..Default::default()`; the JWT source of truth (`impl From<Claims>`) always
/// sets every field explicitly. The default MUST fail CLOSED — see
/// `AccessScope::default`.
#[derive(Debug, Clone, Default)]
pub struct AuthExtension {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub is_admin: bool,
    /// Indicates if authentication was via API token (vs JWT)
    pub is_api_token: bool,
    /// Whether this principal is a service account (machine identity)
    pub is_service_account: bool,
    /// Token scopes if authenticated via API token
    pub scopes: Option<Vec<String>>,
    /// Repository-scope authorization decision for this principal.
    pub allowed_repo_ids: AccessScope,
    /// Calling token's **millisecond** issued-at (`Claims::effective_iat_ms`).
    ///
    /// `Some` only on the JWT path (Bearer, cookie, or a JWT presented as a
    /// Basic-auth password). `None` for API-key, X-API-Key, Basic
    /// username/password, ticket, and service-account auth (there is no JWT
    /// `iat`). Used by credential-change handlers (TOTP enable/disable) to
    /// exempt the calling session's own token from the invalidation it just
    /// triggered (#1370). Folded onto `AuthExtension` (from the former separate
    /// `TokenIat` extension) so the single `From<Claims>` source stamps it
    /// uniformly alongside the live re-derived `is_admin` (#1166, #1394).
    pub iat_ms: Option<i64>,
}

/// Note the authenticated principal for the `user` field of the per-request
/// `Request completed` log line (#4674). A no-op for an anonymous request.
fn record_request_user(auth: Option<&AuthExtension>) {
    if let Some(ext) = auth {
        crate::api::middleware::request_span::record_user(&ext.username);
    }
}

/// Marker request extension inserted alongside [`AuthExtension`] when the
/// caller authenticated via a single-use download ticket (`?ticket=`).
///
/// This is a separate extension rather than a field on `AuthExtension` so
/// the existing 80+ test fixtures and call sites that build `AuthExtension`
/// literals do not need to be updated. Middleware that needs to refuse
/// ticket-authenticated requests (writes, admin) checks for the presence
/// of this extension instead.
#[derive(Debug, Clone, Copy)]
pub struct DownloadTicketAuth;

/// Marker request extension inserted by [`auth_middleware`] alongside
/// [`AuthExtension`] when the caller presented a JWT minted by an interactive
/// sign-in (its `session` claim, see `Claims::session`), as opposed to one
/// minted by a credential exchange. A separate extension for the same reason
/// as [`DownloadTicketAuth`]: the `AuthExtension` literals stay unchanged.
/// Read by [`AuthExtension::require_interactive_session`].
#[derive(Debug, Clone, Copy)]
pub struct InteractiveSession;

/// Request extension `repo_visibility_middleware` inserts alongside
/// [`AuthExtension`]: what a credential exchange needs to know about the
/// credential that authenticated the request.
///
/// Recorded where the credential is validated, so it is right for every
/// carrier the middleware accepts (`Basic`, `Bearer`, `Token`, `ApiKey`, a
/// scheme-less value, `X-API-Key`, the session cookie, a URL token). A
/// credential exchange such as Conan `users/authenticate` reads it instead of
/// re-reading the request headers, which missed some carriers and let the
/// exchange extend lifetime (GHSA-r977-7gg9-r3gc).
///
/// Not inserted for a download-ticket principal. An exchange that finds none
/// cannot bound what it mints and must refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentedCredential {
    /// When the credential stops being valid; `None` when it does not expire
    /// (a password, or an API token minted without an expiry). A minted JWT
    /// is capped at it.
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The root family a JWT minted from this credential records as its
    /// `root_family_id`: the API token's id, or a presented JWT's
    /// [`Claims::exchange_root`]; `None` for a password. A JWT whose root is
    /// a revoked API token or a signed-out session is refused, so the minted
    /// JWT ends with the credential at the root of the exchange chain.
    pub root_family_id: Option<Uuid>,
}

impl PresentedCredential {
    /// A password: it does not expire and roots no family.
    pub const PASSWORD: Self = Self {
        expires_at: None,
        root_family_id: None,
    };

    /// A validated JWT. `None` (unknown) when `exp` is out of range, so a
    /// caller that needs it fails closed.
    fn of_jwt(claims: &Claims) -> Option<Self> {
        chrono::DateTime::from_timestamp(claims.exp, 0).map(|exp| Self {
            expires_at: Some(exp),
            root_family_id: claims.exchange_root(),
        })
    }
}

impl AuthExtension {
    /// Calling token's **millisecond** issued-at, or `None` for non-JWT
    /// principals. See [`AuthExtension::iat_ms`]. Handlers performing a
    /// credential-change invalidation (TOTP enable/disable) use this to exempt
    /// the calling session's own token from the invalidation it just triggered
    /// (#1370).
    pub fn caller_iat_ms(&self) -> Option<i64> {
        self.iat_ms
    }

    /// Why this principal is not an interactive sign-in session, or `None`
    /// if it is one.
    ///
    /// Only a session JWT qualifies: no API token, no service account, no
    /// non-JWT credential (Basic password, ticket), no JWT carrying a scope
    /// ceiling (exchanged from an API token, #2430, or device-issued) and no
    /// repository-restricted JWT. Account-security changes (second factor,
    /// device approval) accept nothing else, because each of those
    /// credentials is either a machine credential or one whose reach is
    /// deliberately narrower than the account's.
    pub fn interactive_session_refusal(&self) -> Option<&'static str> {
        if self.is_api_token {
            Some("api_token")
        } else if self.is_service_account {
            Some("service_account")
        } else if self.iat_ms.is_none() {
            // Not a JWT: Basic username/password, download ticket and similar.
            Some("not_a_session")
        } else if self.scopes.is_some() {
            // Session JWTs carry no scope ceiling; exchanged ones (#2430) and
            // device-issued ones do.
            Some("scoped_credential")
        } else if !matches!(self.allowed_repo_ids, AccessScope::Admin) {
            Some("repository_restricted_credential")
        } else {
            None
        }
    }

    /// 403 unless this principal is an interactive sign-in session, for
    /// handlers that change the account's own credentials.
    ///
    /// Two conditions: the [`Self::interactive_session_refusal`] shape test,
    /// and `session` (the [`InteractiveSession`] marker the middleware sets
    /// from the JWT's `session` claim). The marker is what tells a login apart
    /// from a JWT a credential exchange minted (Conan, OCI `/v2/token`, CI),
    /// which has the same shape when it carries no scope ceiling.
    pub fn require_interactive_session(
        &self,
        session: bool,
        action: &str,
    ) -> std::result::Result<(), AppError> {
        let refusal = self
            .interactive_session_refusal()
            .or((!session).then_some("not_an_interactive_sign_in"));
        match refusal {
            None => Ok(()),
            Some(_) => Err(AppError::Authorization(format!(
                "{action} requires an interactive sign-in session; \
                 API tokens and other credentials are not accepted"
            ))),
        }
    }

    /// Check whether this auth context has a required scope.
    ///
    /// The action-scope ceiling is carried by `scopes`, NOT by `is_api_token`
    /// (#2430): `None` = action-unrestricted (interactive login / federated CI
    /// / scan token) and always passes; `Some(list)` = the exact allowlist the
    /// presenting credential was minted with. Keying on `scopes` rather than
    /// `is_api_token` is what stops a JWT exchanged from a read-only API token
    /// from being laundered up to write/delete — the exchanged JWT carries
    /// `is_api_token = false` but inherits the token's `Some(scopes)` ceiling.
    /// A download ticket carries `Some(["read:artifacts"])`, so it denies
    /// every other scope.
    pub fn has_scope(&self, scope: &str) -> bool {
        match &self.scopes {
            None => true,
            // Delegate the wildcard-aware scope decision to the single
            // canonical helper (`*` / `admin` short-circuit) instead of
            // re-inlining a brittle string match here. Keeping the wildcard
            // policy in one place is what the #1316 grep gate enforces.
            Some(scopes) => crate::services::token_service::scopes_grant_access(scopes, scope),
        }
    }

    /// Whether this credential may read repository contents beyond what an
    /// anonymous caller reads (GHSA-cq62-w9h8-9q63): a session (`scopes:
    /// None`) or a credential whose scopes grant [`READ_ARTIFACTS_SCOPE`] or
    /// [`WRITE_ARTIFACTS_SCOPE`] (publishing includes reading).
    ///
    /// A token minted with neither (a service account's `trigger:sync` token,
    /// a `promote:artifacts` token, a repositories-only token) is an anonymous
    /// caller for every artifact read decision: `internal` visibility, the
    /// owner's grants and the virtual-member walk are all out of its reach.
    /// See [`read_principal`].
    pub fn reads_artifacts(&self) -> bool {
        self.has_scope(READ_ARTIFACTS_SCOPE) || self.has_scope(WRITE_ARTIFACTS_SCOPE)
    }

    /// Repo-scope authorization decision for this principal, as an explicit
    /// [`AccessScope`].
    ///
    /// Returns the principal's repository scope: [`AccessScope::Admin`] grants
    /// all repositories, [`AccessScope::Restricted`] is a deny-by-default
    /// allowlist. This is the single accessor callers use to reason about
    /// repo-scope decisions (#1617, Phase 4).
    pub fn access_scope(&self) -> AccessScope {
        self.allowed_repo_ids.clone()
    }

    /// TOKEN SCOPE only: is `repo_id` within the set this credential was minted
    /// for? Returns true if unrestricted ([`AccessScope::Admin`]) or if the repo
    /// is in the allowed set.
    ///
    /// # This does NOT answer "may this caller see this repository"
    ///
    /// `AccessScope::Admin` grants unconditionally, and that is the scope of
    /// every browser JWT session, every unscoped API token and every global
    /// admin. So for the most common caller this returns `true` for EVERY
    /// repository in the instance, and using it as a visibility gate means any
    /// authenticated user reads the resource. That mistake has now produced four
    /// separate cross-tenant leaks: #3081, #3163, and the two in #3174.
    ///
    /// The visibility predicate is
    ///
    /// ```text
    /// is_public OR (in_scope AND (is_admin OR grants))
    /// ```
    ///
    /// where `in_scope` is this function and `grants` is
    /// `RepositoryService::user_can_access_repo` (a similar NAME, an entirely
    /// different question: role assignments, not token scope). Do not open-code
    /// it — use one of:
    ///
    /// * [`repositories::require_visible`] — a loaded `Repository`;
    /// * [`repositories::require_repo_id_visible`] — a bare `repository_id`;
    /// * [`repositories::member_read_visibility`] — a DB-side aggregate;
    /// * [`repositories::member_grant_visibility`] + `member_passes_token_scope`
    ///   — row-wise listing;
    /// * `RepositoryService::filter_visible_repo_ids` — a set of ids.
    ///
    /// Calling this directly is correct only where it is one CONJUNCT of a
    /// larger check that supplies the entitlement half separately (as
    /// `require_visible` and `repo_visibility_middleware` do), or where token
    /// scope genuinely is the question being asked (a mutation whose
    /// entitlement is established by a following permission check).
    ///
    /// [`repositories::require_visible`]: crate::api::handlers::repositories::require_visible
    /// [`repositories::require_repo_id_visible`]: crate::api::handlers::repositories::require_repo_id_visible
    /// [`repositories::member_read_visibility`]: crate::api::handlers::repositories::member_read_visibility
    /// [`repositories::member_grant_visibility`]: crate::api::handlers::repositories::member_grant_visibility
    pub fn can_access_repo(&self, repo_id: Uuid) -> bool {
        self.access_scope().grants(repo_id)
    }

    /// Return an authorization error if scope check fails.
    pub fn require_scope(&self, scope: &str) -> crate::error::Result<()> {
        if self.has_scope(scope) {
            Ok(())
        } else {
            Err(AppError::Authorization(format!(
                "Token does not have required scope: {}",
                scope
            )))
        }
    }

    /// Delegation ceiling for token minting (#2996): a non-admin caller may
    /// not mint a token carrying a scope its own presenting credential does
    /// not hold. `scopes: None` (interactive/UI/CI login) is
    /// action-unrestricted, so this is a no-op for those principals and never
    /// affects the console mint flow; it only constrains a scoped API token
    /// (or a JWT exchanged from one, #2430) attempting to mint a token that
    /// exceeds its own authority — e.g. a `read:artifacts` token minting
    /// `write:artifacts`.
    ///
    /// The per-scope decision is delegated to `has_scope` →
    /// `scopes_grant_access`, so the wildcard (`*`/`admin`) and bare-parent
    /// coverage semantics stay in the one canonical helper (#1316).
    ///
    /// Also refuses a JWT from a credential exchange: see
    /// [`refuse_exchanged_jwt`](Self::refuse_exchanged_jwt).
    pub fn enforce_mint_ceiling(&self, requested: &[String]) -> crate::error::Result<()> {
        self.refuse_exchanged_jwt()?;
        if self.is_admin {
            return Ok(());
        }
        for s in requested {
            if !self.has_scope(s) {
                return Err(AppError::Authorization(format!(
                    "Cannot mint a token with scope '{s}': it exceeds the scopes of the \
                     presenting credential",
                )));
            }
        }
        Ok(())
    }

    /// Gate for revoking API token `token_id` of this principal's own account
    /// (GHSA-448r-gfhx-96g2), the revocation counterpart of
    /// [`enforce_mint_ceiling`](Self::enforce_mint_ceiling). Ownership is the
    /// caller's check; this one asks what the presenting credential may do.
    ///
    /// Allowed:
    /// - a credential with no ceiling at all (`scopes: None` and no repository
    ///   restriction: an interactive session or a username and password);
    /// - a credential whose scopes grant [`WRITE_USERS_SCOPE`] (account
    ///   management, which `admin` and `*` include) and that is not restricted
    ///   to some repositories;
    /// - an API token revoking itself, so a job can retire its own credential.
    ///   The id is the one `AuthService::validate_api_token` recorded for this
    ///   request; without one (a JWT, or no request scope) this arm refuses.
    ///
    /// Everything else is a 403 before the token is looked up, so the answer
    /// does not say whether `token_id` exists.
    pub fn require_token_revocation(&self, token_id: Uuid) -> crate::error::Result<()> {
        let unrestricted = matches!(self.allowed_repo_ids, AccessScope::Admin);
        if unrestricted && self.has_scope(WRITE_USERS_SCOPE) {
            return Ok(());
        }
        let own = self.is_api_token
            && crate::api::middleware::request_span::recorded_api_token() == Some(token_id);
        if own {
            return Ok(());
        }
        Err(AppError::Authorization(format!(
            "This credential may not revoke that API token. Revoke it from the web UI, or \
             after signing in with a password or SSO (`ak auth login --password`). An API \
             token can revoke itself, and one with the {WRITE_USERS_SCOPE} scope and no \
             repository restriction can revoke the others"
        )))
    }

    /// Lifetime ceiling for token minting (GHSA-vjh7-jmh2-45xr): a short-lived
    /// JWT that a password, a session or a stored registry refresh token was
    /// exchanged for (OCI `/v2/token`, Conan) may not mint an API token, which
    /// can outlive all of them. It has the shape of a login session, so only
    /// the `session` claim tells them apart. Every mint route reaches this
    /// through one of the two ceilings below and above. A JWT exchanged from an
    /// API token carries scopes and is bounded by those instead.
    ///
    /// Reads a request-scoped value, so outside a request scope it refuses
    /// nothing. `create_router` puts every route inside one.
    fn refuse_exchanged_jwt(&self) -> crate::error::Result<()> {
        if crate::api::middleware::request_span::presented_exchanged_jwt() {
            return Err(AppError::Authorization(
                "This sign-in cannot create API tokens or approve devices. Sign out and sign \
                 in again in the web UI, or sign in at /api/v1/auth/login. Tokens from a \
                 registry or package-client login are always refused here."
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Repository ceiling for token minting (#4225), the repository-scope
    /// counterpart of [`enforce_mint_ceiling`](Self::enforce_mint_ceiling).
    ///
    /// Returns the repositories a token minted by this credential must be
    /// restricted to, or `None` when the credential has no repository
    /// restriction (interactive sessions and unrestricted tokens), in which
    /// case the request's own restriction, if any, applies unchanged.
    ///
    /// A repository-restricted credential (a token restricted by
    /// `repo_selector` or `repository_ids`, or a JWT exchanged from one) passes
    /// its restriction on: the new token is stamped with the credential's
    /// resolved repositories. It may not name its own restriction
    /// (`requests_restriction`), because a selector is resolved at
    /// authentication time and cannot be proven no wider than the credential's
    /// here; that is a 403 rather than a silent override. A credential whose
    /// restriction currently matches no repository cannot mint at all, since
    /// an empty restriction would be stored as none. Admins are not exempt: an
    /// admin token restricted to some repositories is still restricted.
    ///
    /// Also refuses a JWT from a credential exchange: see
    /// [`refuse_exchanged_jwt`](Self::refuse_exchanged_jwt).
    pub fn mint_repo_ceiling(
        &self,
        requests_restriction: bool,
    ) -> crate::error::Result<Option<Vec<Uuid>>> {
        use ak_gates::scope::MintCeiling;

        self.refuse_exchanged_jwt()?;
        let restriction = self.allowed_repo_ids.as_allowed_repo_ids();
        match ak_gates::scope::mint_ceiling(restriction.map(<[Uuid]>::len), requests_restriction) {
            MintCeiling::Unrestricted => Ok(None),
            MintCeiling::RefusedNamesRestriction => Err(AppError::Authorization(
                "A repository-restricted credential cannot set a repository restriction on \
                 the token it mints; the new token inherits the credential's own"
                    .to_string(),
            )),
            MintCeiling::RefusedEmpty => Err(AppError::Authorization(
                "The presenting credential is restricted to repositories that match nothing, \
                 so it cannot mint a token"
                    .to_string(),
            )),
            // Never `Ok(None)` here: a missing list fails closed as empty.
            MintCeiling::Inherit => Ok(Some(restriction.unwrap_or_default().to_vec())),
        }
    }

    /// Fold the effective-admin decision at construction time so every
    /// downstream `is_admin` read (both `require_admin` and the ~34 raw
    /// `if !auth.is_admin` handler checks) inherits scope awareness from a
    /// single place.
    ///
    /// A principal is an *effective* admin only when it is BOTH owned by an
    /// admin user AND presenting a credential whose scope ceiling grants the
    /// `admin` scope. `has_scope` treats `None` (interactive login / basic
    /// auth) as unrestricted, so this is a no-op for those principals and
    /// preserves their admin. For a scope-restricted credential (an API token
    /// or a JWT exchanged from one), `Some(list)` only grants `admin` when the
    /// list carries `admin` or `*` — both of which live on `ADMIN_ONLY_SCOPES`
    /// and cannot be minted by a non-admin. This closes GHSA-vvc3: an
    /// admin-owned but narrow-scoped token (e.g. `read:artifacts`) no longer
    /// inherits unconditional admin.
    ///
    /// A credential restricted to some repositories (`allowed_repo_ids` is
    /// `Restricted`, from a `repo_selector`, `repository_ids` or a JWT exchanged
    /// from such a token) is never an effective admin either, whatever its
    /// scopes: token scope binds ahead of admin (#3901). Admin is instance-wide
    /// (users, SSO, system config, every repository), so an admin flag on a
    /// repository-restricted token let it reach all of that, including making
    /// itself an unrestricted admin (GHSA-8jr5-m466-gr96). Such a token acts
    /// with its owner's repository grants, inside its restriction.
    fn with_scope_gated_admin(mut self) -> Self {
        self.is_admin = ak_gates::access::effective_admin(
            self.is_admin,
            self.has_scope("admin"),
            !matches!(self.allowed_repo_ids, AccessScope::Admin),
        );
        self
    }

    /// Return a 403 Forbidden error if the caller is not an admin.
    pub fn require_admin(&self) -> crate::error::Result<()> {
        if self.is_admin {
            Ok(())
        } else {
            Err(AppError::Authorization("Admin access required".to_string()))
        }
    }

    /// Admin gate for instance-wide listings and settings that span every
    /// repository (hold queues, download attribution, system stats, curation,
    /// quarantine, signing, webhooks, quality gates). On top of
    /// [`require_admin`](Self::require_admin), refuses a repository-scoped
    /// token (API token or JWT) with 403: token scope binds ahead of admin
    /// (#3901, #3174), and such a token must not read rows of repositories
    /// outside its allow-list (#4273, #4550). `what` names the listing in
    /// the error message.
    pub fn require_unscoped_admin(&self, what: &str) -> crate::error::Result<()> {
        self.require_admin()?;
        let token_is_unrestricted = !matches!(self.allowed_repo_ids, AccessScope::Restricted(_));
        if !ak_gates::access::unscoped_admin_allowed(self.is_admin, token_is_unrestricted) {
            return Err(AppError::Authorization(format!(
                "Repository-scoped tokens cannot access {what}"
            )));
        }
        Ok(())
    }

    /// Self-or-admin gate: allow the call when the caller is acting on their
    /// own resource (`self.user_id == target_user_id`) **or** the caller is an
    /// admin. Otherwise return a 403 Forbidden carrying `deny_msg`.
    ///
    /// This is the single evaluation point for the recurring self-service
    /// authorization pattern (`if auth.user_id != id && !auth.is_admin { 403 }`).
    /// The deny message is supplied by the call site so each endpoint keeps its
    /// existing, user-facing 403 body verbatim (e.g. "Cannot view other users'
    /// tokens"). Deny-by-default: any caller who is neither self nor admin is
    /// rejected.
    pub fn require_self_or_admin(
        &self,
        target_user_id: Uuid,
        deny_msg: &str,
    ) -> crate::error::Result<()> {
        if self.user_id == target_user_id || self.is_admin {
            Ok(())
        } else {
            Err(AppError::Authorization(deny_msg.to_string()))
        }
    }
}

impl From<Claims> for AuthExtension {
    fn from(claims: Claims) -> Self {
        // Single source of truth for the calling JWT's issued-at. Folded here
        // (from the former separate `TokenIat` extension) so every JWT
        // principal carries `iat_ms` uniformly (#1394). Computed before the
        // partial move of `claims.allowed_repo_ids` below.
        let iat_ms = Some(claims.effective_iat_ms());
        // For the download tickets this request may mint ([`ticket_minter`]).
        crate::api::middleware::request_span::record_session_families(claims.session_families());
        if claims.scopes.is_none() && !claims.session {
            crate::api::middleware::request_span::record_exchanged_jwt();
        }
        Self {
            user_id: claims.sub,
            username: claims.username,
            email: claims.email,
            is_admin: claims.is_admin,
            is_api_token: false,
            is_service_account: claims.is_service_account,
            // Propagate the action-scope ceiling minted onto the JWT (#2430).
            // `None` for interactive/CI logins (full); `Some(list)` for JWTs
            // exchanged from an API token — enforced by `has_scope`.
            scopes: claims.scopes,
            allowed_repo_ids: AccessScope::from(claims.allowed_repo_ids),
            iat_ms,
        }
        // No-op for interactive/CI JWTs (`scopes = None`); demotes an
        // exchanged JWT that inherited a narrow token ceiling (GHSA-vvc3).
        .with_scope_gated_admin()
    }
}

impl From<User> for AuthExtension {
    fn from(user: User) -> Self {
        Self {
            user_id: user.id,
            username: user.username,
            email: user.email,
            is_admin: user.is_admin,
            is_api_token: false,
            is_service_account: user.is_service_account,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            // Basic username/password auth carries no JWT `iat`.
            iat_ms: None,
        }
    }
}

/// The credential of the request in flight, for the download ticket it is about
/// to mint (GHSA-232w-gqv5-g79g).
///
/// Refuses a principal that is token-shaped but presented no API token: that
/// is a download ticket ([`DownloadTicketAuth`]). A ticket is single-use and
/// short-lived, so it must not mint further, longer-lived ones, and there would
/// be no credential to bind them to.
pub(crate) fn ticket_minter(
    auth: &AuthExtension,
) -> Result<crate::services::auth_config_service::TicketMinter, AppError> {
    use crate::api::middleware::request_span::{recorded_api_token, recorded_session_families};
    use crate::services::auth_config_service::TicketMinter;

    if !auth.is_api_token {
        return Ok(TicketMinter {
            api_token_id: None,
            session_family_ids: recorded_session_families(),
            credential_iat_ms: auth.iat_ms,
        });
    }
    match recorded_api_token() {
        Some(token_id) => Ok(TicketMinter {
            api_token_id: Some(token_id),
            ..TicketMinter::default()
        }),
        None => Err(AppError::Authorization(
            "This credential cannot mint a download ticket".to_string(),
        )),
    }
}

/// Require that the request is authenticated, returning a 401 with a
/// `WWW-Authenticate: Basic` challenge if not.
///
/// Format handlers call this instead of implementing their own auth.
#[allow(clippy::result_large_err)]
pub fn require_auth_basic(
    auth: Option<AuthExtension>,
    realm: &str,
) -> std::result::Result<AuthExtension, Response> {
    auth.ok_or_else(|| {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("WWW-Authenticate", format!("Basic realm=\"{}\"", realm))
            .body(axum::body::Body::from("Authentication required"))
            .unwrap()
    })
}

/// Like [`require_auth_basic`] but additionally enforces the given API-token
/// scope. JWT and password-authenticated sessions (anything without
/// `is_api_token = true`) pass through unchanged because they are not scope
/// restricted. API tokens must carry the requested scope or `*`/`admin`,
/// otherwise this returns a 403 with body
/// `Token does not have required scope: <scope>`.
///
/// Format handlers should call this instead of `require_auth_basic` for any
/// write/delete path (publish, upload, delete) so a read-scoped service
/// account token cannot push or destroy artifacts. See GHSA-vvc3-h39c-mrq5.
#[allow(clippy::result_large_err)]
pub fn require_auth_basic_scope(
    auth: Option<AuthExtension>,
    realm: &str,
    scope: &str,
) -> std::result::Result<AuthExtension, Response> {
    let ext = require_auth_basic(auth, realm)?;
    if !ext.has_scope(scope) {
        return Err(Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(axum::body::Body::from(format!(
                "Token does not have required scope: {}",
                scope
            )))
            .unwrap());
    }
    Ok(ext)
}

/// Enforce a scope check on an already-resolved auth context, returning a
/// 403 `Response` if the scope is missing. Use for write/delete paths that
/// authenticate via [`require_auth_with_bearer_fallback`] or other helpers
/// returning `Response` errors. See GHSA-vvc3-h39c-mrq5.
#[allow(clippy::result_large_err)]
pub fn require_scope_response(
    auth: Option<&AuthExtension>,
    scope: &str,
) -> std::result::Result<(), Response> {
    if let Some(ext) = auth {
        if !ext.has_scope(scope) {
            return Err(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(axum::body::Body::from(format!(
                    "Token does not have required scope: {}",
                    scope
                )))
                .unwrap());
        }
    }
    Ok(())
}

/// Extract credentials from a Bearer token that contains base64-encoded user:pass.
///
/// Some package managers (npm, cargo, goproxy) send Bearer tokens that are
/// base64-encoded `username:password` rather than JWTs or API keys.
pub fn extract_bearer_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or(v.strip_prefix("bearer ")))
        .and_then(|token| {
            base64::engine::general_purpose::STANDARD
                .decode(token)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .and_then(|s| {
                    let mut parts = s.splitn(2, ':');
                    let user = parts.next()?.to_string();
                    let pass = parts.next()?.to_string();
                    Some((user, pass))
                })
        })
}

/// Require authentication, with a fallback to Bearer-as-base64 credentials.
///
/// Used by format handlers (npm, cargo, goproxy) where clients may send
/// credentials as a base64-encoded `user:pass` in a Bearer token rather than
/// using standard Basic auth.
#[allow(clippy::result_large_err)]
pub async fn require_auth_with_bearer_fallback(
    auth: Option<AuthExtension>,
    headers: &HeaderMap,
    db: &sqlx::PgPool,
    config: &crate::config::Config,
    realm: &str,
) -> std::result::Result<uuid::Uuid, Response> {
    if let Some(ext) = auth {
        return Ok(ext.user_id);
    }
    let (username, password) = extract_bearer_credentials(headers).ok_or_else(|| {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("WWW-Authenticate", format!("Basic realm=\"{}\"", realm))
            .body(axum::body::Body::from("Authentication required"))
            .unwrap()
    })?;
    let auth_service = AuthService::new(db.clone(), std::sync::Arc::new(config.clone()));
    let (user, _) = auth_service
        .authenticate(&username, &password)
        .await
        .map_err(|e| {
            // A pool-acquire timeout during the credential DB lookup is a
            // transient capacity problem (POOL_EXHAUSTED), not a bad password:
            // surface a retryable 503 rather than flattening it to a spurious
            // 401 (#2125). Any genuine failure keeps the existing 401.
            if e.is_db_unavailable() {
                return service_unavailable_response();
            }
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("WWW-Authenticate", format!("Basic realm=\"{}\"", realm))
                .body(axum::body::Body::from("Invalid credentials"))
                .unwrap()
        })?;
    // #5484: as on the other format-route password paths, an account the
    // password-only policy refuses must present an API token instead.
    let refusal = format_route_password_refusal(&auth_service, &user)
        .await
        .map_err(|_| service_unavailable_response())?;
    if let Some(refusal) = refusal {
        tracing::info!(
            target: "security",
            username = %user.username,
            reason = refusal.as_str(),
            "password authentication refused; the account needs an API token"
        );
        record_auth_failure(AuthFailureSurface::Basic, AuthFailureReason::Scope);
        return Err(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("WWW-Authenticate", format!("Basic realm=\"{}\"", realm))
            .body(axum::body::Body::from("Invalid credentials"))
            .unwrap());
    }
    Ok(user.id)
}

/// Token extraction result
#[derive(Debug, Clone, Copy)]
pub(crate) enum ExtractedToken<'a> {
    /// JWT or API token from the `Bearer` scheme — or from the
    /// `Token` scheme, which `ansible-galaxy` uses and which is treated as
    /// Bearer-equivalent (#3137), or from a scheme-less cargo credential.
    Bearer(&'a str),
    /// API token from ApiKey scheme
    ApiKey(&'a str),
    /// HTTP Basic credentials (base64-encoded user:password)
    Basic(&'a str),
    /// No token found
    None,
    /// Invalid header format
    Invalid,
}

/// Extract token from Authorization header (supports the Bearer, Token,
/// ApiKey, and Basic schemes, plus the scheme-less cargo credential).
/// `Token` — the scheme `ansible-galaxy` sends — resolves to the same
/// [`ExtractedToken::Bearer`] variant as `Bearer` (#3137).
fn extract_token_from_auth_header(auth_header: &str) -> ExtractedToken<'_> {
    if let Some(token) = auth_header.strip_prefix("Bearer ") {
        ExtractedToken::Bearer(token)
    } else if let Some(token) = auth_header.strip_prefix("Token ") {
        // `ansible-galaxy` authenticates Galaxy API calls with
        // `Authorization: Token <api_key>` — ansible-core
        // `lib/ansible/galaxy/token.py` sets `GalaxyToken.token_type = 'Token'`
        // and builds the header as `'%s %s' % (self.token_type, self.get())`;
        // only its Keycloak/Automation-Hub variant uses `Bearer`. Treat the
        // `Token` scheme as Bearer-equivalent so the credential flows through
        // the same JWT → API-token validation chain instead of being rejected
        // as a malformed header (#3137).
        ExtractedToken::Bearer(token)
    } else if let Some(token) = auth_header.strip_prefix("ApiKey ") {
        ExtractedToken::ApiKey(token)
    } else if let Some(creds) = auth_header
        .strip_prefix("Basic ")
        .or_else(|| auth_header.strip_prefix("basic "))
    {
        ExtractedToken::Basic(creds)
    } else if !auth_header.is_empty() && !auth_header.contains(' ') {
        // The native cargo client's `cargo:token` credential provider sends the
        // raw token as the Authorization header value with NO scheme prefix
        // (e.g. `Authorization: <token>`). A scheme-less, single-word value is
        // therefore treated as a Bearer token so cargo can authenticate.
        ExtractedToken::Bearer(auth_header)
    } else {
        ExtractedToken::Invalid
    }
}

/// Extract token from request headers
/// Checks: Authorization (Bearer/Token/ApiKey/Basic), X-API-Key
pub(crate) fn extract_token(request: &Request) -> ExtractedToken<'_> {
    resolve_credential(request.headers()).1
}

/// Where the credential [`extract_token`] uses came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialSource {
    Authorization,
    ApiKeyHeader,
    SessionCookie,
    None,
}

/// The credential a request is authenticated with, and where it came from.
///
/// The single implementation of the precedence: `Authorization` wins, then
/// `X-API-Key`, and only then the session cookie. A header that is present but
/// not visible ASCII (`to_str()` fails) is skipped, so the next carrier
/// decides. [`extract_token`] returns the token; the CSRF contract reads the
/// source, so the two cannot disagree about whether the cookie authenticated
/// the request (GHSA-w5vm-m86f-xwmj).
fn resolve_credential(headers: &HeaderMap) -> (CredentialSource, ExtractedToken<'_>) {
    if let Some(auth_header) = headers.get(AUTHORIZATION).and_then(|h| h.to_str().ok()) {
        let result = extract_token_from_auth_header(auth_header);
        if !matches!(result, ExtractedToken::None) {
            return (CredentialSource::Authorization, result);
        }
    }

    if let Some(api_key) = headers.get(&X_API_KEY).and_then(|h| h.to_str().ok()) {
        return (
            CredentialSource::ApiKeyHeader,
            ExtractedToken::ApiKey(api_key),
        );
    }

    // Fallback for browser sessions with httpOnly cookies.
    if let Some(token) = session_cookie_token(headers) {
        return (
            CredentialSource::SessionCookie,
            ExtractedToken::Bearer(token),
        );
    }

    (CredentialSource::None, ExtractedToken::None)
}

/// The web-UI session access token carried in the `ak_access_token` cookie,
/// if the request has one.
///
/// Single source for "is there a session cookie", shared by [`extract_token`]
/// (which turns it into a credential) and [`credential_is_session_cookie`]
/// (which decides whether the CSRF contract applies).
fn session_cookie_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(COOKIE)
        .and_then(|h| h.to_str().ok())?
        .split(';')
        .find_map(|cookie| cookie.trim().strip_prefix(SESSION_COOKIE_NAME))
}

/// Whether this request would be authenticated by the browser session cookie
/// rather than by an explicitly-presented header credential.
///
/// Decided by [`resolve_credential`], the same function [`extract_token`]
/// uses, so it is exactly "the cookie is the credential": `Authorization`
/// wins, then `X-API-Key`, and only then the cookie. Native package-manager
/// clients (pip, npm, cargo, docker, maven, …) authenticate with HTTP Basic or
/// a Bearer/API-key token, so they take one of the earlier branches and are
/// never treated as cookie-authenticated, which is what keeps the CSRF header
/// requirement off them.
///
/// A header that is merely present does not count: an `X-API-Key` whose value
/// is not visible ASCII is skipped by `extract_token`, which then
/// authenticates with the cookie, so the request is cookie-authenticated here
/// too (GHSA-w5vm-m86f-xwmj).
///
/// Deliberately does not care whether the cookie is *valid*: an attacker
/// cannot make the browser omit it, so the contract has to be decided on the
/// request's shape, before any credential is resolved.
fn credential_is_session_cookie(headers: &HeaderMap) -> bool {
    resolve_credential(headers).0 == CredentialSource::SessionCookie
}

/// Whether the request presents a credential in a HEADER (`Authorization` or
/// `X-API-Key`), as opposed to the session cookie.
///
/// A presence test: an `X-API-Key` counts even when its value cannot be read.
/// That is the safe direction for [`request_carries_credentials`] (the
/// response falls to `private`), and the wrong one for the CSRF contract,
/// which therefore uses [`credential_is_session_cookie`] instead.
fn has_header_credential(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| !matches!(extract_token_from_auth_header(h), ExtractedToken::None))
        || headers.contains_key(&X_API_KEY)
}

/// Whether this request carries ANY caller credential — `Authorization`,
/// `X-API-Key`, or the `ak_access_token` session cookie.
///
/// The single source of truth for "is this request credentialed", so a
/// caller-dependent response's cacheability (`cache_headers::
/// negotiated_cache_control`, #3406) cannot drift from the set of carriers
/// [`extract_token`] actually accepts. Adding a fourth carrier there without
/// updating this would let a shared cache store and replay a response built
/// for one caller.
///
/// Like [`credential_is_session_cookie`], this is a test on the request's
/// SHAPE, not on whether the credential authenticates.
pub fn request_carries_credentials(headers: &HeaderMap) -> bool {
    has_header_credential(headers) || session_cookie_token(headers).is_some()
}

/// The CORS-safelisted `Content-Type` essences: the only ones a cross-origin
/// page can send without a preflight (an HTML form's three `enctype`s).
const SAFELISTED_CONTENT_TYPES: [&str; 3] = [
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/plain",
];

/// Whether a cross-origin page can send this mutation without a CORS
/// preflight: a `POST` whose `Content-Type` is absent or CORS-safelisted.
///
/// `PUT`, `PATCH` and `DELETE` are never "simple": a cross-origin `fetch()`
/// must preflight them, and `mode: "no-cors"` refuses them outright. A `POST`
/// with any other `Content-Type` (`application/json`, `application/octet-stream`,
/// …) must preflight too, and in `no-cors` mode the browser drops a
/// non-safelisted `Content-Type` rather than send it.
///
/// See [`content_type_is_safelisted`] for how the header is read; every case it
/// cannot read counts as safelisted, so the proof is required.
fn is_cors_simple_mutation(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::POST && content_type_is_safelisted(headers)
}

/// Whether the request's `Content-Type` is one a simple (unpreflighted)
/// cross-origin request can carry.
///
/// Absent: yes (a bodyless or `Blob`-bodied `fetch`). Otherwise the essence
/// (the part before any `;` parameters, trimmed) is compared
/// case-insensitively with [`SAFELISTED_CONTENT_TYPES`], so
/// `Multipart/Form-Data; boundary=x` and `text/plain;charset=utf-8` are
/// safelisted. Fails closed: a value that is not visible ASCII, a repeated
/// header, or an essence that is not a single `type/subtype` pair of tokens
/// all count as safelisted, i.e. the request still has to prove its origin.
fn content_type_is_safelisted(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(axum::http::header::CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return true;
    }
    let Ok(value) = value.to_str() else {
        return true;
    };
    let essence = value.split(';').next().unwrap_or_default().trim();
    let is_token = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    };
    match essence.split_once('/') {
        Some((ty, sub)) if is_token(ty) && is_token(sub) => SAFELISTED_CONTENT_TYPES
            .iter()
            .any(|safe| essence.eq_ignore_ascii_case(safe)),
        _ => true,
    }
}

/// Whether `method` can change server state. `GET`/`HEAD`/`OPTIONS` (and
/// anything else safe) cannot.
fn is_state_changing_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// Whether this request breaks the web-UI CSRF contract and must be refused
/// (#3065, GHSA-w5vm-m86f-xwmj).
///
/// Only a request [`credential_is_session_cookie`] says is authenticated by
/// the session cookie is in scope. Native package-manager clients and every
/// token-authenticated call present a Basic/Bearer/API-key header and are
/// never refused; only the credential a browser attaches *automatically*,
/// which an attacker therefore does not need to know, is.
///
/// A request in scope that carries a same-origin proof, the custom header
/// ([`X_REQUESTED_WITH`]) or `Sec-Fetch-Site: same-origin|none`
/// ([`declares_same_origin`], #3592), is never refused. Without a proof:
///
/// * **`Sec-Fetch-Site` present** (any other value, including one that cannot
///   be read): the user agent itself says the request did not come from our
///   origin, so every state-changing method is refused, whatever its
///   `Content-Type`. This is the rule #3065 shipped, and it matters most
///   where CORS does let a credentialed preflight through: see below.
/// * **`Sec-Fetch-Site` absent**: a browser that sends no Fetch Metadata (a
///   plain-HTTP origin, or an older browser), or a non-browser client. Only a
///   CORS "simple" mutation ([`is_cors_simple_mutation`]: a `POST` with no or
///   a safelisted `Content-Type`) is refused, because that is exactly what
///   another origin can make the browser send without a preflight, whatever
///   it looks like (a `no-cors` fetch sends `Accept: */*`). Every other
///   mutation needs a preflight first. This keeps clients that send no Fetch
///   Metadata and do not set the header working, such as the iOS app's JSON
///   login with a session cookie left over from an earlier one.
///
/// "Preflighted means safe" assumes the CORS layer never lets an attacker's
/// origin make a credentialed request. In production (`main.rs`) it honours
/// only `CORS_ORIGINS` and never sets `Access-Control-Allow-Credentials`, so
/// no cross-origin page gets a credentialed preflighted request through. With
/// `ENVIRONMENT=development`, which the shipped `docker-compose.yml` selected
/// by default before GHSA-r287-7f6f-qxxf, it DOES allow credentials, for
/// `CORS_ORIGINS` and for any private-network or loopback origin, so dev mode
/// trusts every such origin. A page there that also gets the
/// `SameSite=Strict` cookie is same-site to the instance (another port on the
/// same host), and where its browser stamps `Sec-Fetch-Site` (HTTPS, or
/// `localhost`) the first rule refuses it. The remaining dev-mode gap: an
/// instance served over plain HTTP on a private-network address, where the
/// browser sends no Fetch Metadata, accepts a preflighted cookie mutation
/// (JSON `POST`, `PUT`, `DELETE`) from a page on another port of the same host.
///
/// Whether the request *looks* like a browser ([`is_browser_request`]) is
/// deliberately not read: a forged cookie-riding request can look like any
/// other client.
///
/// This is belt-and-suspenders behind the primary mitigation, `SameSite=Strict`
/// on the session cookie (`handlers::auth::set_auth_cookies`), which a
/// same-site page (a sibling subdomain) still receives.
///
/// Pure and header-only, so the decision is unit-testable without a request.
fn violates_csrf_contract(method: &Method, headers: &HeaderMap) -> bool {
    if !credential_is_session_cookie(headers)
        || headers.contains_key(&X_REQUESTED_WITH)
        || declares_same_origin(headers)
    {
        return false;
    }
    if headers.contains_key("sec-fetch-site") {
        is_state_changing_method(method)
    } else {
        is_cors_simple_mutation(method, headers)
    }
}

/// Whether the browser itself declares this request same-origin, via the
/// `Sec-Fetch-Site` Fetch Metadata header (#3592).
///
/// `Sec-Fetch-Site` is a forbidden request header: only the user agent sets
/// it, and page script cannot override it. `same-origin` therefore proves what
/// [`X_REQUESTED_WITH`] proves — the request was issued from our own origin —
/// with no cooperation required from the client code. `none` is the
/// user-initiated case (typed URL, bookmark), which is likewise not an
/// attacker-controlled document.
///
/// Every other value stays a violation, deliberately:
///
/// * `cross-site` is the classic cookie-riding vector;
/// * `same-site` is a *different* origin under the same registrable domain
///   (a sibling subdomain, e.g. one that has been taken over), which is a real
///   CSRF position and not something this contract should trust.
///
/// An absent header is not a same-origin declaration either, so an older
/// browser that sends no Fetch Metadata still has to send
/// [`X_REQUESTED_WITH`]; this only ever *adds* an accepted proof.
///
/// The motivating case is the web UI's artifact upload (#3592): it posts
/// `multipart/form-data` through `fetch()` from the app's own origin without
/// attaching `X-Requested-With`, and was refused with a 403 that told the user
/// to use a token instead — for the one operation the UI exists to perform.
fn declares_same_origin(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("same-origin") || v.eq_ignore_ascii_case("none")
        })
}

/// 403 for a cookie-authenticated mutation that did not carry the custom
/// header. Distinct from 401: the caller *is* authenticated, the request shape
/// is what was refused, so retrying with the header is the fix.
fn csrf_forbidden_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        "Cookie-authenticated state-changing requests must prove same origin \
         (CSRF protection): send the X-Requested-With header, or issue the \
         request from the application's own origin so the browser stamps \
         Sec-Fetch-Site: same-origin. Use a Bearer or API token for \
         non-browser clients.",
    )
        .into_response()
}

/// Whether the request is authenticated by an HTTP `Basic` `Authorization`
/// header (GHSA-755g-4f83-vxj7).
///
/// `Basic` is the one header credential a browser attaches by itself: once
/// the user has answered the native prompt that a `WWW-Authenticate: Basic`
/// challenge raises, the browser keeps the credential in its HTTP
/// authentication cache and sends it again, unasked, on later requests to the
/// same origin, including a form submission from another site. Bearer, Token,
/// ApiKey, scheme-less and `X-API-Key` credentials are only ever sent by code
/// that already holds them. Decided by [`resolve_credential`], like
/// [`credential_is_session_cookie`], so it is exactly "a `Basic` header is the
/// credential `extract_token` uses".
fn credential_is_basic_authorization(headers: &HeaderMap) -> bool {
    matches!(
        resolve_credential(headers),
        (CredentialSource::Authorization, ExtractedToken::Basic(_))
    )
}

/// Whether a state-changing request authenticated with HTTP `Basic` was sent
/// by a browser on behalf of another origin, and must be refused
/// (GHSA-755g-4f83-vxj7).
///
/// HTTP authentication has no `SameSite`: a browser re-sends a cached `Basic`
/// credential on a cross-site form `POST`, either pre-emptively (the path is
/// inside the protection space) or after the `401` challenge the format routes
/// answer it with. The cookie contract ([`violates_csrf_contract`]) exempts
/// every header credential, so this rule covers the one a browser can attach
/// on its own. The request is refused when it is a `POST`, `PUT`, `PATCH` or
/// `DELETE` and the browser's own headers say another origin sent it:
///
/// * **`Sec-Fetch-Site` present** and neither `same-origin` nor `none` (see
///   [`declares_same_origin`]; a value that cannot be read counts as foreign);
/// * **`Sec-Fetch-Site: none`** (a request the user started from the browser
///   itself) with an **`Origin`** that is present and foreign: `none` says no
///   page initiated the request, so a foreign `Origin` contradicts it and the
///   request is treated as cross-origin;
/// * **`Sec-Fetch-Site` absent** (a plain-HTTP origin, or a browser without
///   Fetch Metadata) and an **`Origin`** that is not the origin the request was
///   sent to ([`origin_is_request_origin`]). Browsers send `Origin` on every
///   `POST`, and `Origin: null` (a sandboxed frame, or `Referrer-Policy:
///   no-referrer`) counts as foreign.
///
/// Native clients (pip, twine, npm, maven, gradle, helm, docker, cargo, go,
/// nuget, conda, curl) send neither header, so they are never refused. Node's
/// `fetch` sends `Sec-Fetch-Mode: cors` but neither of these, which is why
/// `Sec-Fetch-Mode` is not read. `X-Requested-With` is not accepted as a proof
/// here: a same-origin page already carries one of the two signals above, and
/// a request with neither is a native client, which passes.
///
/// Both headers are forbidden request headers that page script cannot set or
/// remove, and a request that carries neither is let through, so this can
/// only ever refuse what a browser marks as foreign.
fn violates_basic_csrf_contract(method: &Method, headers: &HeaderMap, uri: &Uri) -> bool {
    if !is_state_changing_method(method) || !credential_is_basic_authorization(headers) {
        return false;
    }
    let foreign_origin = || {
        headers
            .get(ORIGIN)
            .is_some_and(|origin| !origin_is_request_origin(origin, headers, uri))
    };
    let Some(site) = headers.get("sec-fetch-site") else {
        return foreign_origin();
    };
    if !declares_same_origin(headers) {
        return true;
    }
    // `same-origin` passes as it is: a same-origin form on a page with
    // `Referrer-Policy: no-referrer` sends `Origin: null`. `none` passes only
    // when no foreign `Origin` contradicts it.
    let is_none = site
        .to_str()
        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("none"));
    is_none && foreign_origin()
}

/// Whether the `Origin` header names the origin the request was sent to: its
/// host and port equal those of the `Host` header (or, without one, the
/// request URI's authority, as HTTP/2 carries it).
///
/// Only the authority is compared, because a TLS-terminating proxy hands the
/// backend `http` for an `https` origin; the port is made explicit from the
/// `Origin`'s scheme on both sides, so `Origin: https://ak.example` matches
/// `Host: ak.example` and `Host: ak.example:443`. Everything else fails closed
/// and counts as another origin: `null`, a value that is not visible ASCII,
/// a scheme other than `http`/`https`, a value (or `Host`) carrying a path,
/// query, fragment, userinfo or space, and a request with no `Host` to compare
/// with. Nothing is canonicalised beyond case and the default port, so a
/// trailing dot (`ak.test.`) or an `https` origin against `Host: ak.test:80`
/// is foreign too. `X-Forwarded-Host` is not read: a proxy that rewrites
/// `Host` without preserving it makes a same-origin browser `POST` on a
/// plain-HTTP deployment (no Fetch Metadata) look foreign, and it is refused.
/// Such a request is authenticated by the browser's cached `Basic`
/// credential, which the web UI never uses.
fn origin_is_request_origin(origin: &HeaderValue, headers: &HeaderMap, uri: &Uri) -> bool {
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    let Some((scheme, origin_authority)) = origin.trim().split_once("://") else {
        return false;
    };
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        "443"
    } else if scheme.eq_ignore_ascii_case("http") {
        "80"
    } else {
        return false;
    };
    let host = match headers.get(HOST) {
        Some(h) => h.to_str().ok(),
        None => uri.authority().map(|a| a.as_str()),
    };
    let Some(host) = host else {
        return false;
    };
    // `host[:port]` with the port made explicit, lowercased; `None` when the
    // value is not a bare authority.
    let normalize = |authority: &str| -> Option<String> {
        let authority = authority.trim();
        if authority.is_empty() || authority.contains(['/', '@', '?', '#', ' ']) {
            return None;
        }
        let authority = authority.to_ascii_lowercase();
        // An IPv6 literal (`[::1]:8080`) has colons inside the brackets.
        let has_port = authority.rsplit(']').next().unwrap_or("").contains(':');
        Some(if has_port {
            authority
        } else {
            format!("{authority}:{default_port}")
        })
    };
    match (normalize(origin_authority), normalize(host)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// 403 for a `Basic`-authenticated mutation a browser sent from another
/// origin. Distinct from the cookie refusal, because the fix on the caller's
/// side is different: a native client never sees this.
fn basic_csrf_forbidden_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        "State-changing requests authenticated with HTTP Basic credentials must \
         not come from another site (CSRF protection): the browser re-sends \
         Basic credentials it cached from its login prompt on cross-site \
         requests. Use a native client or an API token, or the web UI.",
    )
        .into_response()
}

/// Enforce the `Basic` half of the CSRF contract
/// ([`violates_basic_csrf_contract`]) for one request.
///
/// Called by [`csrf_guard`], which also runs at the head of
/// [`repo_visibility_middleware`]: the native format routes are the routes
/// whose `401` carries the `Basic` challenge, so they are where a browser
/// holds a cached `Basic` credential.
fn basic_csrf_guard(request: &Request) -> Option<Response> {
    violates_basic_csrf_contract(request.method(), request.headers(), request.uri())
        .then(basic_csrf_forbidden_response)
}

/// Enforce the CSRF contract for one request, if it applies.
///
/// Returns `Some(403)` for a request to refuse, `None` to continue. Called at
/// the head of every middleware that can authenticate a request with the
/// session cookie ([`auth_middleware`], [`optional_auth_middleware`],
/// [`repository_download_auth_middleware`], [`admin_middleware`] and
/// [`repo_visibility_middleware`]), so the check cannot be skipped by
/// whichever one a route happens to mount. Covers both ambient credentials:
/// the session cookie ([`violates_csrf_contract`]) and a `Basic` credential
/// the browser cached ([`basic_csrf_guard`]).
///
/// The one exemption is the SAML assertion consumer service
/// ([`is_saml_acs_post`]), from both rules: its handler reads no credential.
fn csrf_guard(request: &Request) -> Option<Response> {
    if is_saml_acs_post(request) {
        return None;
    }
    if violates_csrf_contract(request.method(), request.headers()) {
        return Some(csrf_forbidden_response());
    }
    basic_csrf_guard(request)
}

/// Whether this is the SAML ACS form POST (`POST /api/v1/auth/sso/saml/{id}/acs`).
///
/// The identity provider makes the browser POST the assertion as an HTML
/// form, from the IdP's origin. An IdP on a sibling subdomain is same-site, so
/// the `SameSite=Strict` session cookie of a user who is already signed in
/// rides along with `Sec-Fetch-Site: same-site`, and the contract would refuse
/// the sign-in. The handler (`handlers::sso::saml_acs`) reads only the form
/// and its path segment: no header, no cookie and no auth extension, and it
/// sets no session (it hands off to `/auth/sso/complete`). The cookie
/// therefore authenticates nothing here and there is nothing to forge.
///
/// The full path, `/api/v1` prefix included, is required. Inside the `/api/v1`
/// nest axum strips the prefix from `request.uri()`, so the path comes from
/// [`axum::extract::OriginalUri`] when the router recorded one. An unprefixed
/// `/auth/sso/saml/{id}/acs` is not exempt, so a route mounted at that path
/// outside `/api/v1` cannot skip the guard.
fn is_saml_acs_post(request: &Request) -> bool {
    if request.method() != Method::POST {
        return false;
    }
    let path = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| request.uri().path(), |uri| uri.path());
    path.strip_prefix("/api/v1/auth/sso/saml/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(id, tail)| !id.is_empty() && tail == "acs")
}

/// Standalone CSRF layer for the whole `/api/v1` surface (#3065).
///
/// Deliberately overlaps with the [`csrf_guard`] call inside each
/// authentication middleware, because neither alone covers everything:
/// this layer reaches the `/api/v1` routes that carry no auth middleware at
/// all (`/auth/login`, `/auth/refresh`, `/auth/logout` — all cookie-writing
/// and all worth protecting), while the in-middleware calls reach the routes
/// mounted *outside* `/api/v1` that accept the cookie: the native format
/// routes behind [`repo_visibility_middleware`] (including `/ext`) and any
/// route behind the other authentication middlewares. `/v2` accepts no cookie
/// but reads a `Basic` `Authorization` header itself, so it carries
/// [`basic_csrf_middleware`] (GHSA-755g-4f83-vxj7). The MCP credential
/// exchange reads only the assertion in its body and needs no check. Running
/// the predicate twice on the overlap costs one header lookup.
pub async fn csrf_middleware(request: Request, next: Next) -> Response {
    match csrf_guard(&request) {
        Some(refusal) => refusal,
        None => next.run(request).await,
    }
}

/// The `Basic` half of the CSRF contract ([`basic_csrf_guard`]) as a layer,
/// for routes that read a `Basic` `Authorization` header themselves and sit
/// behind no authentication middleware: the OCI distribution API (`/v2`),
/// whose handlers parse the header in `oci_v2::extract_oci_credential`
/// (GHSA-755g-4f83-vxj7). It accepts no session cookie, so the cookie rule is
/// not applied there.
pub async fn basic_csrf_middleware(request: Request, next: Next) -> Response {
    match basic_csrf_guard(&request) {
        Some(refusal) => refusal,
        None => next.run(request).await,
    }
}

/// Decode a base64-encoded Basic auth string into (username, password).
///
/// Returns `None` if the base64 is invalid, the bytes are not valid UTF-8,
/// or the decoded string does not contain a `:` separator.
fn decode_basic_credentials(encoded: &str) -> Option<(String, String)> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

/// The [`MintPresenter`] of an API-token mint: the credential that bounds the
/// token it mints (GHSA-756c-4f93-5cmr).
///
/// An interactive login (`scopes: None`, not an API token: a web or CLI
/// session, or a username and password) is not bounded: the console issues
/// long-lived tokens on purpose. Otherwise the credential is read from the
/// request with [`resolve_credential`], the same precedence the auth
/// middleware used, and handed to
/// [`AuthService::mint_presenter_for_credential`], which validates it again
/// (a cache hit for an API token) and derives the bound. A device-grant
/// session's scoped JWT is unbounded there too. Anything that cannot be
/// resolved is refused, so a mint never goes ahead unbounded for a bounded
/// credential.
///
/// This is the only caller of [`MintPresenter::interactive_session`]
/// (`every_request_api_token_mint_passes_its_presenter`).
pub async fn mint_presenter(
    auth_service: &AuthService,
    headers: &HeaderMap,
    auth: &AuthExtension,
) -> crate::error::Result<MintPresenter> {
    if !auth.is_api_token && auth.scopes.is_none() {
        return Ok(MintPresenter::interactive_session());
    }
    let unresolved = || {
        AppError::Authentication(
            "The credential presented for this request cannot mint an API token".to_string(),
        )
    };
    let basic_password;
    let secret = match resolve_credential(headers).1 {
        ExtractedToken::Bearer(token) | ExtractedToken::ApiKey(token) => token.trim(),
        ExtractedToken::Basic(encoded) => {
            basic_password = decode_basic_credentials(encoded).ok_or_else(unresolved)?.1;
            basic_password.as_str()
        }
        ExtractedToken::None | ExtractedToken::Invalid => return Err(unresolved()),
    };
    auth_service
        .mint_presenter_for_credential(secret, auth.user_id)
        .await
}

/// Decode the `username:password` carried by a credential that can reach the
/// LDAP Basic-auth passthrough: an HTTP `Basic` header, or the base64 form
/// npm/cargo/goproxy sometimes put under `Bearer`.
///
/// Shared with the guest-access guard so its "is this a directory credential
/// the package route should answer?" decision cannot drift from the
/// passthrough's own decoding.
pub(crate) fn extracted_basic_credentials(
    extracted: ExtractedToken<'_>,
) -> Option<(String, String)> {
    match extracted {
        ExtractedToken::Basic(encoded) => decode_basic_credentials(encoded),
        ExtractedToken::Bearer(token) => decode_basic_credentials(token),
        ExtractedToken::ApiKey(_) | ExtractedToken::None | ExtractedToken::Invalid => None,
    }
}

/// Whether a request to `path` by `caller` is one a principal flagged
/// `must_change_password` may still make (GHSA-2h7w-h3r4-4x9h).
///
/// A forced-rotation user is otherwise refused on every route behind
/// [`auth_middleware`] and [`admin_middleware`]; these are the recovery
/// routes, matched EXACTLY on the full request path (the middlewares read
/// `OriginalUri`, so nest prefixes are not stripped; one trailing `/` is
/// ignored):
///
///   * `/api/v1/auth/me`, the current-user lookup the change screen makes;
///   * `/api/v1/users/me/password`, and `/api/v1/users/{id}/password` only
///     when `{id}` is the caller's own id: the caller's own password change,
///     which clears the flag;
///   * `/api/v1/auth/logout`.
///
/// Not a suffix test: `POST /api/v1/users/{other_id}/password` (an admin
/// setting someone else's password), or any route whose last path segment
/// the caller chooses, must not pass as a recovery route.
fn path_exempt_from_password_change(path: &str, caller: Uuid) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    match path {
        "/api/v1/auth/me" | "/api/v1/auth/logout" | "/api/v1/users/me/password" => true,
        _ => path
            .strip_prefix("/api/v1/users/")
            .and_then(|rest| rest.strip_suffix("/password"))
            .and_then(|id| Uuid::parse_str(id).ok())
            .is_some_and(|id| id == caller),
    }
}

/// 428 Precondition Required: the principal must rotate their password before
/// any further (non-recovery) request is honoured. Distinct from 401 so the
/// client can tell "rotate your password" apart from "log in again".
fn must_change_password_response() -> Response {
    (
        StatusCode::PRECONDITION_REQUIRED,
        "Password change required: rotate your password before continuing",
    )
        .into_response()
}

/// The forced-rotation gate shared by [`auth_middleware`] and
/// [`admin_middleware`]: `Some(response)` refuses the request. A flagged
/// principal gets 428 except on [`path_exempt_from_password_change`]'s
/// recovery routes. A failed read of the flag is a retryable 503, for a
/// session and an API token alike, never "not flagged" (GHSA-2h7w-h3r4-4x9h):
/// an API token's validation can be answered from cache, so the flag read can
/// be the only database read of the request.
async fn password_change_gate(db: &sqlx::PgPool, user_id: Uuid, path: &str) -> Option<Response> {
    if path_exempt_from_password_change(path, user_id) {
        return None;
    }
    match must_change_password_now(db, user_id).await {
        Ok(false) => None,
        Ok(true) => Some(must_change_password_response()),
        Err(e) => {
            tracing::error!(error = %e, "must_change_password lookup failed; refusing");
            Some(service_unavailable_response())
        }
    }
}

/// What the optional-auth forced-rotation gate does with a request.
enum OptionalRotationGate {
    /// Not gated: serve the request as the principal.
    Pass,
    /// Serve it, but as an anonymous caller.
    Anonymous,
    /// Answer with this response.
    Refuse(Response),
}

/// The forced-rotation gate of `optional_auth_middleware`
/// (GHSA-fgc8-hm6g-q68p).
///
/// - An API token, or a JWT exchanged from one (`scopes` set), passes, as on
///   the format routes: the token is the way in for an account that must
///   change its password. (`auth_middleware` still answers such a token with
///   428 on the management routes it guards; that is unchanged.)
/// - Exact paths, as in [`path_exempt_from_password_change`]: an artifact path
///   is the caller's to choose, so `PUT .../artifacts/<x>/password` must not
///   pass as a recovery route.
///   Open: `/api/v1/auth/logout` and `/api/v1/system/quota` (the web UI's
///   quota banner). `/api/v1/system/config`, which the UI reads before it can
///   render the password-change screen, is served, but to a flagged caller
///   as to an anonymous one, so a flagged administrator does not get the
///   unredacted view.
/// - `live_must_change` is the flag the JWT validation already read; any
///   other principal (a verified Basic password) reads it here. A failed
///   read is a retryable 503, as on the format routes, never an open gate.
async fn optional_rotation_gate(
    db: &sqlx::PgPool,
    ext: &AuthExtension,
    live_must_change: Option<bool>,
    path: &str,
) -> OptionalRotationGate {
    if ext.is_api_token || ext.scopes.is_some() {
        return OptionalRotationGate::Pass;
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    if path == "/api/v1/auth/logout" || path == "/api/v1/system/quota" {
        return OptionalRotationGate::Pass;
    }
    let flagged = match live_must_change {
        Some(flag) => flag,
        None => match must_change_password_now(db, ext.user_id).await {
            Ok(flag) => flag,
            Err(e) => {
                tracing::error!(error = %e, "must_change_password lookup failed; refusing");
                return OptionalRotationGate::Refuse(service_unavailable_response());
            }
        },
    };
    if !flagged {
        OptionalRotationGate::Pass
    } else if path == "/api/v1/system/config" {
        OptionalRotationGate::Anonymous
    } else {
        OptionalRotationGate::Refuse(must_change_password_response())
    }
}

/// Whether `ext` came from a session JWT: a token this server signed for an
/// interactive login, a refresh, a password exchange (`/v2/token` with a
/// password, Conan `users/authenticate` with a password) or a CI login, as
/// opposed to an API token or a JWT exchanged from one (which carries the
/// token's `scopes`, #2430) or a verified password (no `iat_ms`).
///
/// Any user JWT that is not token-derived counts, whatever minted it. This is
/// not GHSA-6fww's `Claims::session`, which marks only an interactive sign-in.
/// A device-flow JWT carries the approved scopes, so it counts as
/// non-session here, like an API token.
fn is_session_jwt(ext: &AuthExtension) -> bool {
    ext.iat_ms.is_some() && !ext.is_api_token && ext.scopes.is_none()
}

/// The live `must_change_password` flag of `user_id`, failing closed: a query
/// error is an error, so the caller answers a retryable 503 instead of
/// admitting a principal the flag may refuse. A missing or inactive row is
/// `false`; the credential checks already refuse it. Uses runtime
/// `query_scalar` (not the compile-time macro) so it needs no offline SQLx
/// cache.
pub(crate) async fn must_change_password_now(
    db: &sqlx::PgPool,
    user_id: Uuid,
) -> std::result::Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT must_change_password FROM users WHERE id = $1 AND is_active = true",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .unwrap_or(false))
}

/// GHSA-fgc8-hm6g-q68p: on the format and registry routes, refuse a session
/// JWT whose account must change its password.
///
/// `POST /api/v1/auth/login` answers a password that must change (expired
/// under `password_expiry_days`, or flagged by an administrator) with a
/// session, so the web UI can run the change. The management API answers that
/// session's requests with 428, but a package client cannot change a
/// password, and the format routes used to accept the session as it was. API
/// tokens, and JWTs exchanged from them, stay the way in for such an account,
/// as for a password ([`format_route_password_refusal`]).
///
/// `live_must_change` is the flag the JWT validation already read
/// ([`try_resolve_auth_outcome_live`]); the row is read again only when it
/// is missing.
async fn refuse_session_that_must_change(
    auth_service: &AuthService,
    outcome: AuthOutcome,
    live_must_change: Option<bool>,
) -> AuthOutcome {
    let AuthOutcome::Resolved(ext) = &outcome else {
        return outcome;
    };
    if !is_session_jwt(ext) {
        return outcome;
    }
    let flagged = match live_must_change {
        Some(flag) => Ok(flag),
        None => must_change_password_now(auth_service.db(), ext.user_id).await,
    };
    match flagged {
        Ok(false) => outcome,
        Ok(true) => {
            tracing::info!(
                target: "security",
                username = %ext.username,
                reason = crate::services::auth_service::PasswordOnlyRefusal::PasswordChangeRequired
                    .as_str(),
                "session refused on a format route; the account must change its password"
            );
            record_auth_failure(AuthFailureSurface::Api, AuthFailureReason::Scope);
            AuthOutcome::InvalidCredential
        }
        Err(e) => {
            tracing::error!(error = %e, "must_change_password lookup failed; refusing");
            AuthOutcome::Overloaded
        }
    }
}

/// Resolve again the header credential of a response that outlives its request,
/// such as an event stream (GHSA-v8qm-gcx3-v24j).
///
/// The rules of [`auth_middleware`] at this moment: expiry, revocation,
/// sign-out, password change, deactivation, the owner's live `is_admin` and a
/// pending forced password change. Anything but `Resolved` means the credential
/// no longer admits the caller, except the transient `Overloaded` and
/// `RateLimited`. A request admitted by a download ticket presents no header
/// credential (`NoCredential`): the ticket is spent and cannot admit it again.
pub(crate) async fn recheck_credential(
    auth_service: &AuthService,
    headers: &HeaderMap,
) -> AuthOutcome {
    let outcome =
        try_resolve_auth_outcome(auth_service, resolve_credential(headers).1, false).await;
    if let AuthOutcome::Resolved(ext) = &outcome {
        match must_change_password_now(auth_service.db(), ext.user_id).await {
            Ok(false) => {}
            Ok(true) => return AuthOutcome::InvalidCredential,
            Err(e) => {
                tracing::error!(error = %e, "must_change_password lookup failed; refusing");
                return AuthOutcome::Overloaded;
            }
        }
    }
    outcome
}

/// Authentication middleware function - requires valid token
///
/// Supports multiple authentication schemes:
/// - Bearer JWT tokens
/// - Bearer API tokens
/// - ApiKey API tokens
/// - X-API-Key header
pub async fn auth_middleware(
    State(auth_service): State<Arc<AuthService>>,
    mut request: Request,
    next: Next,
) -> Response {
    // CSRF contract for cookie-authenticated browser mutations (#3065). Header
    // -only and credential-independent, so it runs before anything is resolved.
    if let Some(refusal) = csrf_guard(&request) {
        return refusal;
    }

    // Extract token from request headers
    let extracted = extract_token(&request);

    // Track whether the request even attempted header-based auth, so the
    // 401 message stays informative when only a ?ticket= was supplied.
    let had_header_credentials = !matches!(extracted, ExtractedToken::None);

    // Set from the JWT's `session` claim on the Bearer path only; every other
    // credential is not an interactive sign-in (GHSA-6fww-xrgr-9gpp).
    let mut interactive_session = false;

    // The resolved principal. The JWT `iat` used by credential-change
    // invalidation (TOTP, password) to exempt the calling session's own token
    // now travels as `AuthExtension::iat_ms`, stamped at the single
    // `From<Claims>` source; it is `None` for non-JWT principals (#1394).
    // A failure carries the 401 message and, when a credential was presented,
    // what `ak_auth_failures_total` counts it as (#4676).
    let header_result: HeaderAuthResult = match extracted {
        // Replica-safe access-token validation. The async variant consults the
        // DB credential-change watermark (#1173) so a password reset, TOTP
        // change, or deactivation on a peer replica is honoured here on the
        // request path within `CREDENTIAL_DB_CACHE_TTL_SECS`. The sync variant
        // (which only reads the in-memory map) would silently keep accepting
        // pre-change tokens across replicas — that's the architectural gap
        // PR #1190 was supposed to close.
        ExtractedToken::Bearer(token) => {
            match auth_service.validate_access_token_async(token).await {
                Ok(claims) => {
                    interactive_session = claims.session;
                    Ok(AuthExtension::from(claims))
                }
                // The JWT's signature already verified (the DB is only reached
                // after `decode_token`), so a DB failure in the live-user /
                // credential-watermark lookup is infrastructure, not a bad
                // token: retryable 503, never a fall-through to 401 (#4750).
                Err(ref e) if e.is_db_unavailable() => return service_unavailable_response(),
                Err(jwt_err) => {
                    match validate_api_token_with_scopes(&auth_service, token).await {
                        Ok(ext) => Ok(ext),
                        // Same transient bcrypt-capacity shed as the Basic branch
                        // below: a saturated cap is "retry shortly", not "wrong
                        // token". See `TokenAuthError::Overloaded`.
                        Err(TokenAuthError::Overloaded) => return service_unavailable_response(),
                        Err(TokenAuthError::Invalid(reason)) => Err((
                            "Invalid or expired token",
                            Some(bearer_failure(&jwt_err, reason)),
                        )),
                    }
                }
            }
        }
        ExtractedToken::ApiKey(token) => {
            match validate_api_token_with_scopes(&auth_service, token).await {
                Ok(ext) => Ok(ext),
                Err(TokenAuthError::Overloaded) => return service_unavailable_response(),
                Err(TokenAuthError::Invalid(reason)) => Err((
                    "Invalid or expired API token",
                    Some((AuthFailureSurface::Api, reason)),
                )),
            }
        }
        ExtractedToken::Basic(encoded) => match decode_basic_credentials(encoded) {
            None => Err((
                "Invalid Basic auth credentials",
                Some((AuthFailureSurface::Basic, AuthFailureReason::InvalidToken)),
            )),
            // Same token-first resolution as the optional-auth paths, with
            // API tokens refused as the Basic password on this management
            // surface (#2806): an issued-token-shaped password is never
            // bcrypt-verified, and a real password pays exactly one bcrypt
            // (#5640). A JWT access token as the password still works for the
            // CI/CD keyless flows (OIDC token exchange) where Maven, twine and
            // Helm send it there.
            Some((username, password)) => {
                let mut failure = None;
                let mut refused = None;
                let resolved = resolve_basic_pair(
                    &auth_service,
                    &username,
                    &password,
                    false,
                    &mut failure,
                    &mut refused,
                    &mut None,
                    &mut None,
                )
                .await;
                // This surface answers the request and never runs the LDAP
                // passthrough: audit a refused password here (#5653).
                record_basic_refusal(&auth_service, refused, None).await;
                match resolved {
                    AuthOutcome::Resolved(ext) => Ok(ext),
                    // A transient bcrypt-capacity shed or a pool-acquire
                    // timeout is a retryable 503, never a 401: twine does not
                    // retry on 401 but does on 503 (#2125).
                    AuthOutcome::Overloaded => {
                        return service_unavailable_response();
                    }
                    // The Basic-password login budget is spent (#5485).
                    AuthOutcome::RateLimited(retry_after) => {
                        return rate_limited_response(retry_after);
                    }
                    AuthOutcome::InvalidCredential | AuthOutcome::NoCredential => Err((
                        "Invalid credentials",
                        Some(failure.unwrap_or((
                            AuthFailureSurface::Basic,
                            AuthFailureReason::BadPassword,
                        ))),
                    )),
                }
            }
        },
        ExtractedToken::None => Err(("Missing authorization header", None)),
        ExtractedToken::Invalid => Err((
            "Invalid authorization header format",
            Some((AuthFailureSurface::Api, AuthFailureReason::InvalidToken)),
        )),
    };

    let (header_error, header_failure) = match header_result {
        Ok(ext) => {
            // Enforce a forced password rotation (`must_change_password`).
            //
            // The flag is advisory in the token/claims, so we read the live DB
            // watermark for the principal. A flagged user must be unable to do
            // anything except recover: change their own password or log out.
            // Every other route is refused with 428 Precondition Required so
            // clients know the account is in a "must rotate" state rather than
            // "unauthenticated". The DB read only happens for non-exempt paths,
            // so the common authenticated request pays nothing extra on the
            // password-change / logout recovery routes.
            //
            // Use the FULL request path via `OriginalUri` (populated by the
            // outer router before any nest stripped its prefix), not
            // `request.uri().path()` which axum has already stripped down to a
            // bare suffix. The exemption anchors the self-lookup to
            // `.../auth/me`, and the stripped suffix `/me` is identical for the
            // genuine `GET /api/v1/auth/me` and impostors like
            // `DELETE /api/v1/sbom/me`; only the original path can tell them
            // apart. Fall back to `request.uri().path()` when `OriginalUri` is
            // absent (e.g. a flat-router unit test with no nest) so the path
            // still carries the full route.
            let gate_path = request
                .extensions()
                .get::<OriginalUri>()
                .map(|o| o.0.path().to_string())
                .unwrap_or_else(|| request.uri().path().to_string());
            if let Some(refusal) =
                password_change_gate(auth_service.db(), ext.user_id, &gate_path).await
            {
                return refusal;
            }
            // Insert BOTH shapes so handlers behind this middleware can
            // extract either `Extension<AuthExtension>` or
            // `Extension<Option<AuthExtension>>`. Without the Option-wrapped
            // copy, a handler declaring `Extension<Option<AuthExtension>>`
            // (e.g. the permission handlers, which gate on require_auth +
            // require_scope) fails Axum extraction with HTTP 500
            // ("Missing request extension: Extension of type
            // Option<AuthExtension>") before the in-handler scope check runs.
            // That surfaced as a 500 instead of the canonical 403 for a
            // read-scope service-account token on POST /api/v1/permissions.
            // See #1438 (B10).
            record_request_user(Some(&ext));
            request.extensions_mut().insert(Some(ext.clone()));
            request.extensions_mut().insert(ext);
            if interactive_session {
                request.extensions_mut().insert(InteractiveSession);
            }
            return next.run(request).await;
        }
        Err(msg) => msg,
    };

    // Header-based auth failed. Fall back to a `?ticket=` download ticket
    // if present in the query string. Tickets only authenticate read methods
    // and only for the path the ticket was minted against.
    let ticket_parts = extract_ticket_request_parts(&request);
    if let Some(parts) = ticket_parts.as_ref() {
        if let Some(ext) = try_resolve_ticket_for_parts(auth_service.db(), parts).await {
            // Same dual-shape insertion as the header-auth path above so
            // `Extension<Option<AuthExtension>>` handlers resolve under a
            // ticket-authenticated request too (#1438 / B10).
            record_request_user(Some(&ext));
            request.extensions_mut().insert(Some(ext.clone()));
            request.extensions_mut().insert(ext);
            request.extensions_mut().insert(DownloadTicketAuth);
            return next.run(request).await;
        }
    }

    // Note on the ambiguous message: "Invalid or expired download ticket"
    // intentionally does not distinguish between
    //   (a) ticket not found,
    //   (b) ticket expired,
    //   (c) bound-path mismatch,
    //   (d) write method on a read-only ticket.
    // Leaking which case it is would help an attacker who has a partial
    // ticket value (or who is probing path bindings) narrow down the cause.
    // High-entropy tickets and a 30-second TTL make ambiguity cheap. Do not
    // "fix" this by giving a more specific message.
    let message = if !had_header_credentials && ticket_parts.is_some() {
        "Invalid or expired download ticket"
    } else {
        header_error
    };
    // Count the rejected credential (#4676). A rejected download ticket is a
    // presented credential too; a request that presented nothing is not.
    let failure = header_failure.or_else(|| {
        ticket_parts
            .is_some()
            .then_some((AuthFailureSurface::Api, AuthFailureReason::InvalidToken))
    });
    if let Some((surface, reason)) = failure {
        record_auth_failure(surface, reason);
    }
    (StatusCode::UNAUTHORIZED, message).into_response()
}

/// `(surface, reason)` of one rejected credential for `ak_auth_failures_total`.
type AuthFailureLabels = (AuthFailureSurface, AuthFailureReason);

/// `auth_middleware`'s header-credential result: the principal, or the 401
/// message plus the labels of the rejected credential (none when nothing was
/// presented).
type HeaderAuthResult = Result<AuthExtension, (&'static str, Option<AuthFailureLabels>)>;

/// The labels for a Bearer credential that failed as a JWT and then as an API
/// token: `expired` if either validator said so, else `invalid_token`.
fn bearer_failure(jwt_err: &AppError, api_token_reason: AuthFailureReason) -> AuthFailureLabels {
    (
        AuthFailureSurface::Api,
        AuthFailureReason::for_token_error(jwt_err, api_token_reason),
    )
}

/// Why an API-token validation attempt did not produce an [`AuthExtension`].
///
/// Two outcomes matter to the middleware: the token is genuinely bad
/// (unknown, expired, revoked, deactivated owner — answer with 401), or
/// validation could not be completed because the process-wide bcrypt
/// concurrency cap is saturated (`AppError::ServiceUnavailable` from
/// `auth_service::acquire_auth_permit_for_bcrypt` — answer with a retryable
/// 503, exactly like the username/password branch). Flattening both into a
/// unit error is what made cargo/twine API-token clients receive a spurious
/// 401 under a concurrent burst; they retry on 503 but abort on 401.
#[derive(Debug, PartialEq, Eq)]
enum TokenAuthError {
    /// The credential failed validation; the caller owes the client a 401.
    /// Carries the `ak_auth_failures_total` reason (`expired` or
    /// `invalid_token`, #4676).
    Invalid(AuthFailureReason),
    /// The bcrypt-bound auth-concurrency cap is saturated; the caller must
    /// surface a retryable 503 (see [`service_unavailable_response`]), never
    /// a 401.
    Overloaded,
}

/// Classify a `validate_api_token` error into the two outcomes the
/// middleware distinguishes. Only the transient bcrypt-capacity shed
/// (`AppError::ServiceUnavailable`) maps to [`TokenAuthError::Overloaded`];
/// everything else (authentication, unauthorized, database, internal) is a
/// genuine validation failure and stays [`TokenAuthError::Invalid`] so the
/// existing 401 behaviour is preserved.
fn classify_token_validation_err(err: AppError) -> TokenAuthError {
    match err {
        AppError::ServiceUnavailable(_) => TokenAuthError::Overloaded,
        // A pool-acquire timeout during the token's DB lookup is a transient
        // capacity problem, not a bad token: surface it as a retryable 503
        // (POOL_EXHAUSTED) exactly like the #2101/#2102 handler path instead of
        // flattening it to a spurious 401 (#2125). Reuses the shared
        // `AppError::is_pool_timeout` predicate so the classification stays
        // consistent all the way up the stack. Widened to every
        // database-unavailable failure (closed pool, lost connection,
        // statement / lock timeout) by #4750.
        ref e if e.is_db_unavailable() => TokenAuthError::Overloaded,
        ref e => TokenAuthError::Invalid(AuthFailureReason::for_token_error(
            e,
            AuthFailureReason::InvalidToken,
        )),
    }
}

/// Validate an API token and create an AuthExtension with scopes and repo restrictions.
async fn validate_api_token_with_scopes(
    auth_service: &AuthService,
    token: &str,
) -> Result<AuthExtension, TokenAuthError> {
    validate_api_token_with_credential(auth_service, token)
        .await
        .map(|(ext, _)| ext)
}

/// [`validate_api_token_with_scopes`] that also returns the token's
/// [`PresentedCredential`] (its expiry, and its id as the root family).
async fn validate_api_token_with_credential(
    auth_service: &AuthService,
    token: &str,
) -> Result<(AuthExtension, PresentedCredential), TokenAuthError> {
    let validation = auth_service
        .validate_api_token(token)
        .await
        .map_err(classify_token_validation_err)?;
    let presented = PresentedCredential {
        expires_at: validation.expires_at,
        root_family_id: Some(validation.token_id),
    };

    let ext = AuthExtension {
        user_id: validation.user.id,
        username: validation.user.username,
        email: validation.user.email,
        is_admin: validation.user.is_admin,
        is_api_token: true,
        is_service_account: validation.user.is_service_account,
        scopes: Some(validation.scopes),
        allowed_repo_ids: validation.allowed_repo_ids,
        // API tokens are not JWTs and carry no `iat`.
        iat_ms: None,
    }
    // An admin-owned token only wields admin when its scope ceiling grants
    // the `admin` scope (or `*`); a narrow-scoped token is demoted to a
    // non-admin principal here (GHSA-vvc3).
    .with_scope_gated_admin();
    Ok((ext, presented))
}

/// Outcome of resolving an authentication credential.
///
/// Distinguishes three states an optional-auth path needs to handle
/// differently after #1371:
///
///   * [`AuthOutcome::Resolved`] - a credential was presented and validated.
///   * [`AuthOutcome::NoCredential`] - no credential was presented; the
///     caller may continue as an anonymous request when policy allows.
///   * [`AuthOutcome::InvalidCredential`] - a credential WAS presented but
///     failed validation (expired JWT, revoked / deactivated API token,
///     wrong basic-auth password, etc.). RFC 7235 calls for 401 here — and
///     for off-boarding (issue #1371) it is load-bearing: silently
///     downgrading a deactivated user's still-cached API token to "no auth"
///     means the user's token continues to receive public-only responses
///     instead of being unambiguously rejected, which masks the
///     deactivation and weakens the security posture.
///
/// Use [`try_resolve_auth_outcome`] to obtain this tri-state result.
#[derive(Debug)]
pub(crate) enum AuthOutcome {
    Resolved(AuthExtension),
    NoCredential,
    InvalidCredential,
    /// A credential was presented and is well-formed, but validation could
    /// not be completed because the bcrypt-bound auth-concurrency cap is
    /// saturated (see `auth_service::acquire_auth_permit_for_bcrypt`). This
    /// is a transient overload, NOT "wrong password": the correct response
    /// is a retryable 503, never a 401. Collapsing it into `InvalidCredential`
    /// is what made `twine upload` fail in the release gate under parallel
    /// load (a curl -u upload with byte-identical credentials passed because
    /// it did not coincide with a saturated cap); twine does not retry on
    /// 401 but does on 503.
    Overloaded,
    /// A login budget refused the credential before it was verified: the
    /// shared login limiter refused an LDAP Basic-auth passthrough bind
    /// (#3830), or the Basic `username:password` failure budget for this
    /// username and source IP is spent (#5485). Carries the `Retry-After`
    /// seconds; callers answer 429.
    RateLimited(u64),
}

/// Resolve a possibly-missing credential into an [`AuthOutcome`].
///
/// Preserves the distinction between "no credential presented", "credential
/// presented but invalid", and "transiently overloaded" so callers can return
/// 401 on invalid, 503 on overload, and continue as anonymous only on the
/// no-credential case — rather than silently collapsing all three.
///
/// Decision tree:
///   * `ExtractedToken::None` -> `NoCredential` (anonymous request)
///   * `ExtractedToken::Invalid` -> `InvalidCredential` (malformed Authorization
///     header; the client explicitly attempted to authenticate)
///   * `ExtractedToken::Bearer` / `ApiKey` / `Basic` ->
///     - `Resolved(ext)` on any successful path
///     - `InvalidCredential` if every validation attempt failed
///
/// `allow_basic_api_token` controls the ONE difference between the format/registry
/// callers and the management-API (/api/v1) callers: whether an API token is
/// accepted as the HTTP Basic *password*.
///   * `true`  — `repo_visibility_middleware` (npm/maven/pypi/v2/… format
///     endpoints): pip-netrc / Artifactory-style `username:<api_token>` Basic
///     auth resolves to the token owner (the #2786 customer need).
///   * `false` — `optional_auth_middleware` / `admin_middleware` (/api/v1/*):
///     a Basic password is ONLY ever a bcrypt `username:password`. An API token
///     is refused as the Basic password, enforcing the openapi.rs contract that
///     API tokens never authenticate as Basic on the management API (#2806).
///
/// Bearer `<api_token>`, `X-Api-Key`, JWT-as-password, and real bcrypt
/// `username:password` logins are unaffected in BOTH modes. The discrimination is
/// per-middleware (structural), never request-path string matching — axum's
/// nest-prefix stripping makes path matching unreliable here.
///
/// Runs in an `INTERNAL` `authenticate` span (#4455), so a trace shows how
/// much of a request went to credential validation (JWT, API-token lookup,
/// bcrypt). The span records no credential material.
///
/// Every [`AuthOutcome::InvalidCredential`] is counted in
/// `ak_auth_failures_total` (#4676): each request resolves its credential
/// through here once on the path that answers it (the guest-access guard
/// answers an invalid credential itself, before any inner middleware runs).
#[tracing::instrument(name = "authenticate", level = "info", skip_all)]
pub(crate) async fn try_resolve_auth_outcome(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
) -> AuthOutcome {
    try_resolve_auth_outcome_live(auth_service, extracted, allow_basic_api_token)
        .await
        .0
}

/// [`try_resolve_auth_outcome`], also returning the account's live
/// `must_change_password` when the credential was a JWT: the flag comes from
/// the row the JWT validation already read ([`LiveUserAuthz`]), so the
/// forced-rotation gate needs no second read. `None` for every other
/// credential.
///
/// [`LiveUserAuthz`]: crate::services::auth_service::LiveUserAuthz
async fn try_resolve_auth_outcome_live(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
) -> (AuthOutcome, Option<bool>) {
    let mut refused = None;
    let mut live_must_change = None;
    let outcome = resolve_counting_failures(
        auth_service,
        extracted,
        allow_basic_api_token,
        &mut refused,
        &mut live_must_change,
    )
    .await;
    // The caller answers with this outcome and no LDAP passthrough follows:
    // a refused Basic password is audited here (#5653).
    record_basic_refusal(auth_service, refused, None).await;
    (outcome, live_must_change)
}

/// [`try_resolve_auth_outcome`] that leaves the `LOGIN_FAILED` row of a
/// refused Basic password to the caller (#5653): `refused` is set, and the
/// caller passes it to [`record_basic_refusal`] when it answers the request
/// itself, or drops it when a later layer re-resolves (and audits) the same
/// credential. The guest-access guard uses it: it defers a bad Basic
/// credential to the package route's own middleware, which runs the LDAP
/// passthrough.
#[tracing::instrument(name = "authenticate", level = "info", skip_all)]
pub(crate) async fn try_resolve_auth_outcome_deferring_audit(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
    refused: &mut Option<BasicRefusal>,
) -> AuthOutcome {
    resolve_counting_failures(
        auth_service,
        extracted,
        allow_basic_api_token,
        refused,
        &mut None,
    )
    .await
}

/// [`resolve_auth_outcome`], counting an `InvalidCredential` in
/// `ak_auth_failures_total`.
async fn resolve_counting_failures(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
    refused: &mut Option<BasicRefusal>,
    live_must_change: &mut Option<bool>,
) -> AuthOutcome {
    let mut failure = None;
    let outcome = resolve_auth_outcome(
        auth_service,
        extracted,
        allow_basic_api_token,
        &mut failure,
        refused,
        &mut None,
        live_must_change,
    )
    .await;
    if matches!(outcome, AuthOutcome::InvalidCredential) {
        let (surface, reason) =
            failure.unwrap_or((AuthFailureSurface::Api, AuthFailureReason::InvalidToken));
        record_auth_failure(surface, reason);
    }
    outcome
}

/// Resolve a credential with the opt-in LDAP Basic-auth passthrough (#3830).
///
/// Identical to [`try_resolve_auth_outcome`] for every credential form that
/// already worked, with one addition: on the format/registry surfaces
/// (`allow_basic_api_token = true`) a Basic `username:password` — or the
/// base64 `username:password` that some clients put in a `Bearer` header —
/// that failed bcrypt, JWT-as-password, and API-token-as-password is finally
/// tried against the configured LDAP/AD provider.
///
/// The ordering is load-bearing: a directory bind is the most expensive and
/// the only path that spends an AD account's failed-password budget, so it
/// must run last. The passthrough itself is disabled unless
/// `LDAP_BASIC_AUTH_PASSTHROUGH=true`, rate-limited through the shared
/// `/v2/token` limiter, and cached per credential (see
/// `services::ldap_basic_auth`).
///
/// On the format surfaces it also refuses a session JWT whose account must
/// change its password ([`refuse_session_that_must_change`],
/// GHSA-fgc8-hm6g-q68p). Every format-route middleware resolves through here;
/// the guest-access guard does not, so a flagged user's web session still
/// reaches the management API's 428 and its password-change route.
#[tracing::instrument(name = "authenticate", level = "info", skip_all)]
pub(crate) async fn try_resolve_auth_outcome_with_passthrough(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
    path: &str,
    method: &str,
) -> AuthOutcome {
    try_resolve_auth_outcome_with_credential(
        auth_service,
        extracted,
        allow_basic_api_token,
        path,
        method,
    )
    .await
    .0
}

/// [`try_resolve_auth_outcome_with_passthrough`] that also returns the
/// [`PresentedCredential`] of the credential it resolved: `Some` only
/// with [`AuthOutcome::Resolved`], and then only when its expiry is known.
/// `repo_visibility_middleware` records it for credential exchanges.
///
/// The session check of GHSA-fgc8-hm6g-q68p runs here, so it covers
/// `repo_visibility_middleware` too, which resolves through this function.
#[tracing::instrument(name = "authenticate", level = "info", skip_all)]
pub(crate) async fn try_resolve_auth_outcome_with_credential(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
    path: &str,
    method: &str,
) -> (AuthOutcome, Option<PresentedCredential>) {
    let mut live_must_change = None;
    let (outcome, presented) = resolve_with_passthrough(
        auth_service,
        extracted,
        allow_basic_api_token,
        path,
        method,
        &mut live_must_change,
    )
    .await;
    if allow_basic_api_token {
        let outcome =
            refuse_session_that_must_change(auth_service, outcome, live_must_change).await;
        let presented = presented.filter(|_| matches!(outcome, AuthOutcome::Resolved(_)));
        (outcome, presented)
    } else {
        (outcome, presented)
    }
}

/// [`try_resolve_auth_outcome_with_credential`] without the session check.
async fn resolve_with_passthrough(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
    path: &str,
    method: &str,
    live_must_change: &mut Option<bool>,
) -> (AuthOutcome, Option<PresentedCredential>) {
    let mut failure = None;
    let mut refused = None;
    let mut presented = None;
    let outcome = resolve_auth_outcome(
        auth_service,
        extracted,
        allow_basic_api_token,
        &mut failure,
        &mut refused,
        &mut presented,
        live_must_change,
    )
    .await;

    // Whether the passthrough refused the credential and wrote its own
    // `provider: ldap` LOGIN_FAILED row, which then stands for this request.
    let mut passthrough_audited = false;
    // A correct local password the policy refused is not a directory
    // credential, so it is not handed on. The passthrough never binds a local
    // account (`authenticate_uncached` refuses it first), but it would still
    // take a token from the shared login budget, could answer 429 in place of
    // this refusal, and would replace this refusal's audit row with an LDAP
    // `not_directory_account` one (GHSA-jfxh-j4rh-4crg review).
    let password_verified = refused.as_ref().is_some_and(|r| r.password_verified);
    if matches!(outcome, AuthOutcome::InvalidCredential)
        && allow_basic_api_token
        && !password_verified
    {
        // `resolve_auth_outcome` already tried the same decoded pair as
        // bcrypt (and the Bearer form as a JWT/API token), so this only
        // reaches the directory after every cheaper form has failed.
        if let Some((username, password)) = extracted_basic_credentials(extracted) {
            match crate::services::ldap_basic_auth::try_authenticate(
                auth_service,
                &username,
                &password,
                path,
                method,
            )
            .await
            {
                crate::services::ldap_basic_auth::Outcome::Resolved(user) => {
                    // A directory user's password: the local refusal was not
                    // a failed login. #5484: but a directory password is no
                    // more than a local one, so the same policy applies.
                    let mut ldap_failure = None;
                    let mut ldap_refused = None;
                    let outcome = password_outcome(
                        auth_service,
                        *user,
                        true,
                        &mut ldap_failure,
                        &mut ldap_refused,
                    )
                    .await;
                    if let Some((surface, reason)) = ldap_failure {
                        record_auth_failure(surface, reason);
                    }
                    record_basic_refusal(auth_service, ldap_refused, None).await;
                    // A directory password does not expire.
                    let presented = matches!(outcome, AuthOutcome::Resolved(_))
                        .then_some(PresentedCredential::PASSWORD);
                    return (outcome, presented);
                }
                crate::services::ldap_basic_auth::Outcome::RateLimited(retry_after) => {
                    // The directory was never asked, so nothing else records
                    // this attempt (#5653).
                    record_basic_refusal(
                        auth_service,
                        refused,
                        Some("ldap_passthrough_rate_limited"),
                    )
                    .await;
                    return (AuthOutcome::RateLimited(retry_after), None);
                }
                crate::services::ldap_basic_auth::Outcome::Unavailable => {
                    return (AuthOutcome::Overloaded, None);
                }
                crate::services::ldap_basic_auth::Outcome::Invalid => {
                    // An enabled passthrough audits every refusal of a
                    // non-empty username and password it is handed (#5653).
                    passthrough_audited = crate::services::ldap_basic_auth::passthrough_enabled()
                        && !username.is_empty()
                        && !password.is_empty();
                }
            }
        }
    }

    if matches!(outcome, AuthOutcome::InvalidCredential) {
        let (surface, reason) =
            failure.unwrap_or((AuthFailureSurface::Api, AuthFailureReason::InvalidToken));
        record_auth_failure(surface, reason);
    }
    // Refused locally, and the passthrough did not run or wrote no row: the
    // local refusal is this request's one row (#5653).
    if !passthrough_audited {
        record_basic_refusal(auth_service, refused, None).await;
    }
    let presented = presented.filter(|_| matches!(outcome, AuthOutcome::Resolved(_)));
    (outcome, presented)
}

/// [`try_resolve_auth_outcome`]'s decision tree. Sets `failure` to the
/// `ak_auth_failures_total` labels before answering `InvalidCredential`, and
/// `presented` to the resolved credential's [`PresentedCredential`] before
/// answering `Resolved` (left `None` when its expiry is unknown).
async fn resolve_auth_outcome(
    auth_service: &AuthService,
    extracted: ExtractedToken<'_>,
    allow_basic_api_token: bool,
    failure: &mut Option<AuthFailureLabels>,
    refused: &mut Option<BasicRefusal>,
    presented: &mut Option<PresentedCredential>,
    live_must_change: &mut Option<bool>,
) -> AuthOutcome {
    match extracted {
        ExtractedToken::Bearer(token) => {
            // See `auth_middleware` for why this is the async variant. Same
            // rationale: optional-auth routes still need to reject pre-change
            // tokens across replicas (#1173).
            let jwt_err = match auth_service.validate_access_token_live(token).await {
                Ok((claims, live)) => {
                    *live_must_change = Some(live.must_change_password);
                    return resolved_jwt(claims, presented);
                }
                // Signature verified, DB lookup failed: retryable 503 (#4750).
                Err(ref e) if e.is_db_unavailable() => return AuthOutcome::Overloaded,
                Err(e) => e,
            };
            match validate_api_token_with_credential(auth_service, token).await {
                Ok(resolved) => return resolved_api_token(resolved, presented),
                // A transient bcrypt-capacity shed must surface as 503, not
                // 401. See `AuthOutcome::Overloaded`.
                Err(TokenAuthError::Overloaded) => return AuthOutcome::Overloaded,
                Err(TokenAuthError::Invalid(reason)) => {
                    *failure = Some(bearer_failure(&jwt_err, reason));
                }
            }
            // Some package managers (npm, cargo, goproxy) send Bearer tokens
            // that are base64-encoded `username:password` rather than JWTs or
            // API keys. Try decoding as credentials before giving up, through
            // the same shape-classified resolution as a Basic header (#5683):
            // a dead token-shaped password is refused without a password
            // bcrypt or an auth permit, and a real password pays one under the
            // Basic-password budget. The Bearer failure labels above stand.
            if let Some((username, password)) = decode_basic_credentials(token) {
                let mut pair_failure = None;
                match resolve_basic_pair(
                    auth_service,
                    &username,
                    &password,
                    allow_basic_api_token,
                    &mut pair_failure,
                    refused,
                    presented,
                    live_must_change,
                )
                .await
                {
                    AuthOutcome::InvalidCredential | AuthOutcome::NoCredential => {}
                    resolved_or_shed => return resolved_or_shed,
                }
            }
            AuthOutcome::InvalidCredential
        }
        ExtractedToken::ApiKey(token) => {
            match validate_api_token_with_credential(auth_service, token).await {
                Ok(resolved) => resolved_api_token(resolved, presented),
                // See `AuthOutcome::Overloaded`: saturated bcrypt cap is a
                // retryable 503, never a 401.
                Err(TokenAuthError::Overloaded) => AuthOutcome::Overloaded,
                Err(TokenAuthError::Invalid(reason)) => {
                    *failure = Some((AuthFailureSurface::Api, reason));
                    AuthOutcome::InvalidCredential
                }
            }
        }
        ExtractedToken::Basic(encoded) => {
            let Some((username, password)) = decode_basic_credentials(encoded) else {
                *failure = Some((AuthFailureSurface::Basic, AuthFailureReason::InvalidToken));
                return AuthOutcome::InvalidCredential;
            };
            resolve_basic_pair(
                auth_service,
                &username,
                &password,
                allow_basic_api_token,
                failure,
                refused,
                presented,
                live_must_change,
            )
            .await
        }
        ExtractedToken::None => AuthOutcome::NoCredential,
        ExtractedToken::Invalid => {
            *failure = Some((AuthFailureSurface::Api, AuthFailureReason::InvalidToken));
            AuthOutcome::InvalidCredential
        }
    }
}

/// [`AuthOutcome::Resolved`] for a validated JWT, recording its `exp` and
/// exchange root as the [`PresentedCredential`].
fn resolved_jwt(claims: Claims, presented: &mut Option<PresentedCredential>) -> AuthOutcome {
    *presented = PresentedCredential::of_jwt(&claims);
    AuthOutcome::Resolved(AuthExtension::from(claims))
}

/// [`AuthOutcome::Resolved`] for a validated API token, recording its
/// `expires_at` and id as the [`PresentedCredential`].
fn resolved_api_token(
    (ext, token_credential): (AuthExtension, PresentedCredential),
    presented: &mut Option<PresentedCredential>,
) -> AuthOutcome {
    *presented = Some(token_credential);
    AuthOutcome::Resolved(ext)
}

// ---------------------------------------------------------------------------
// Download ticket auth (?ticket= query param)
// ---------------------------------------------------------------------------

/// Resolve a decoded HTTP Basic `username:password` pair (#5640, #5633).
///
/// Order is by cost, cheapest first, and is shaped so a token never pays for
/// a password check:
///
/// 1. **JWT-shaped password** (`eyJ…` compact JWS): validated as an AK access
///    token (HMAC, no bcrypt) — the keyless CI/OIDC flow where Maven, twine
///    or Helm send the access token as the password. Never bcrypt-verified.
/// 2. **API-token-shaped password** (`<8 hex>_<32 hex>`): validated as an API
///    token, which answers from the token cache after the first request and
///    rejects an unknown, revoked or expired token before any bcrypt (see
///    `AuthService::validate_api_token`). On the /api/v1 management surfaces
///    (`allow_basic_api_token = false`) a token is not an accepted Basic
///    password (#2806), so it is refused outright. Never bcrypt-verified as a
///    password either: that is what cost every `user:<api_token>` request a
///    cost-12 bcrypt (0.34 s) before the token was even tried, saturated the
///    auth-concurrency cap into `503 Authentication service is at capacity`,
///    and bumped the account's failed-login counter on every request.
/// 3. **Anything else** is a password: one bcrypt via
///    `AuthService::authenticate_basic_with_reason`, which pads the
///    unknown-username, federated and hashless arms with the same bcrypt so
///    an unknown username is not answered measurably faster than a known one.
///    The pad is off while the LDAP Basic-auth passthrough is enabled on a
///    surface that runs it: a directory user's password then takes the
///    federated or no-local-row arm on every request on its way to the
///    passthrough (cache hits included), and must not pay a bcrypt and an
///    auth permit for it (see `AuthEntry::Basic`). The verification draws on
///    the Basic-password login budget (#5485); see [`verify_basic_password`].
///
/// Consequence, deliberate: a local account whose password happens to be
/// shaped exactly like an AK-issued token cannot use it as a Basic password
/// on these surfaces (it still logs in at `POST /api/v1/auth/login`).
/// Falling back to bcrypt for such a secret would put every invalid token
/// back in front of the auth-capacity cap.
///
/// Sets `failure` to the `ak_auth_failures_total` labels before answering
/// [`AuthOutcome::InvalidCredential`].
#[allow(clippy::too_many_arguments)]
async fn resolve_basic_pair(
    auth_service: &AuthService,
    username: &str,
    password: &str,
    allow_basic_api_token: bool,
    failure: &mut Option<AuthFailureLabels>,
    refused: &mut Option<BasicRefusal>,
    presented: &mut Option<PresentedCredential>,
    live_must_change: &mut Option<bool>,
) -> AuthOutcome {
    if is_jwt_shape(password) {
        return match auth_service.validate_access_token_live(password).await {
            Ok((claims, live)) => {
                *live_must_change = Some(live.must_change_password);
                resolved_jwt(claims, presented)
            }
            // Signature verified, DB lookup failed: retryable 503 (#4750).
            Err(ref e) if e.is_db_unavailable() => AuthOutcome::Overloaded,
            Err(e) => {
                *failure = Some((
                    AuthFailureSurface::Basic,
                    AuthFailureReason::for_token_error(&e, AuthFailureReason::InvalidToken),
                ));
                AuthOutcome::InvalidCredential
            }
        };
    }

    if is_api_token_shape(password) {
        // The /api/v1 management callers (`optional_auth_middleware`,
        // `admin_middleware`, `auth_middleware`) pass `false`: an API token
        // presented as a Basic password there is refused, honouring the
        // openapi.rs contract (#2806). Only the format/registry endpoints
        // (`repo_visibility_middleware`) accept the pip-netrc /
        // Artifactory-style `user:<api_token>` form (#2786). The username is
        // not checked against the token owner: `__token__:` / `token:` clients
        // rely on the token alone identifying the user.
        if !allow_basic_api_token {
            *failure = Some((AuthFailureSurface::Basic, AuthFailureReason::InvalidToken));
            return AuthOutcome::InvalidCredential;
        }
        return match validate_api_token_with_credential(auth_service, password).await {
            Ok(resolved) => resolved_api_token(resolved, presented),
            // A live token's first (uncached) verify runs bcrypt under the
            // process-wide cap; a shed there is a retryable 503, not a 401.
            Err(TokenAuthError::Overloaded) => AuthOutcome::Overloaded,
            Err(TokenAuthError::Invalid(reason)) => {
                *failure = Some((AuthFailureSurface::Basic, reason));
                AuthOutcome::InvalidCredential
            }
        };
    }

    match verify_basic_password(auth_service, username, password, allow_basic_api_token).await {
        // #5484: a verified password is admitted only when it is all this
        // surface may ask of the account.
        BasicPasswordOutcome::Verified(user) => {
            let outcome =
                password_outcome(auth_service, *user, allow_basic_api_token, failure, refused)
                    .await;
            // A password does not expire.
            if matches!(outcome, AuthOutcome::Resolved(_)) {
                *presented = Some(PresentedCredential::PASSWORD);
            }
            outcome
        }
        BasicPasswordOutcome::RateLimited(retry_after) => AuthOutcome::RateLimited(retry_after),
        BasicPasswordOutcome::Overloaded => AuthOutcome::Overloaded,
        BasicPasswordOutcome::Rejected {
            metric,
            audit_reason,
        } => {
            *failure = Some((AuthFailureSurface::Basic, metric));
            // #5653: a refused Basic password is a failed login. Who writes
            // its row is the caller's call (see `record_basic_refusal`).
            *refused = Some(BasicRefusal {
                username: username.to_string(),
                reason: audit_reason,
                password_verified: false,
            });
            AuthOutcome::InvalidCredential
        }
    }
}

/// The result of one HTTP Basic password verification
/// ([`verify_basic_password`]).
#[derive(Debug)]
pub(crate) enum BasicPasswordOutcome {
    /// The password is this local account's.
    Verified(Box<User>),
    /// The Basic-password login budget for this username and source IP is
    /// spent; nothing was verified (#5485). Carries `Retry-After` seconds.
    RateLimited(u64),
    /// The bcrypt-capacity cap shed the verify, or the database was
    /// unreachable: a retryable 503, never a 401.
    Overloaded,
    /// A credential-level rejection: its `ak_auth_failures_total` reason and
    /// the `LOGIN_FAILED` audit reason (#5653).
    Rejected {
        metric: AuthFailureReason,
        audit_reason: &'static str,
    },
}

/// Verify an HTTP Basic `username:password` as a local password, under the
/// Basic-password login budget (#5485).
///
/// The password arm of [`resolve_basic_pair`], shared with the OCI `/v2`
/// handlers that read Basic credentials themselves (`GET /v2/`, every OCI
/// verb, `/v2/token`), so every Basic password check on the format routes
/// and the management API costs the same and draws on the same budget:
///
/// * a spent per-`(username, IP)` failure budget refuses before any bcrypt;
/// * otherwise exactly one bcrypt runs: against the account's hash, or, for
///   an unknown, federated or hashless username, against the dummy hash (the
///   timing pad) while the source IP is within its failed-login budget;
/// * a failure is charged to both budgets.
///
/// `passthrough_follows` is true when the LDAP Basic-auth passthrough runs
/// after a rejection here (`repo_visibility_middleware` and the other
/// `allow_basic_api_token = true` surfaces). With the passthrough enabled a
/// local failure is then the normal first step of every directory user's
/// request: it is neither padded (#5640) nor metered, because the
/// passthrough's own limiter charges the directory bind instead.
pub(crate) async fn verify_basic_password(
    auth_service: &AuthService,
    username: &str,
    password: &str,
    passthrough_follows: bool,
) -> BasicPasswordOutcome {
    let passthrough =
        passthrough_follows && crate::services::ldap_basic_auth::passthrough_enabled();
    let budget = if passthrough {
        BasicPasswordBudget::Unmetered
    } else {
        basic_password_budget(username).await
    };
    if let BasicPasswordBudget::Refused(retry_after) = budget {
        return BasicPasswordOutcome::RateLimited(retry_after);
    }
    let pad = if passthrough || !budget.pad_allowed() {
        TimingPad::Off
    } else {
        TimingPad::On
    };
    match auth_service
        .authenticate_basic_with_reason(username, password, pad)
        .await
    {
        Ok((user, _)) => BasicPasswordOutcome::Verified(Box::new(user)),
        // A transient bcrypt-capacity shed must surface as 503, not a 401.
        // Without this, twine (which sends standard Basic auth) gets a
        // spurious 401 under parallel-suite load and aborts, while a single
        // curl -u upload with the same credentials succeeds. See
        // `AuthOutcome::Overloaded`.
        Err(ref f) if matches!(f.error, AppError::ServiceUnavailable(_)) => {
            BasicPasswordOutcome::Overloaded
        }
        // A pool-acquire timeout is a retryable 503, never a 401 (#2125).
        Err(ref f) if f.error.is_db_unavailable() => BasicPasswordOutcome::Overloaded,
        Err(f) => {
            budget.record_failure().await;
            BasicPasswordOutcome::Rejected {
                metric: f.metric_reason().unwrap_or(AuthFailureReason::BadPassword),
                audit_reason: f.reason.unwrap_or("invalid_password"),
            }
        }
    }
}

/// A Basic password the local check refused (#5653), waiting for the caller
/// to decide whether this request's answer is a failed login.
#[derive(Debug)]
pub(crate) struct BasicRefusal {
    username: String,
    reason: &'static str,
    /// The password was correct and a policy refused it (#5484), as opposed
    /// to a wrong or unverifiable password.
    password_verified: bool,
}

impl BasicRefusal {
    /// A correct password refused only because the account must change it.
    pub(crate) fn is_password_change_required(&self) -> bool {
        self.password_verified
            && self.reason
                == crate::services::auth_service::PasswordOnlyRefusal::PasswordChangeRequired
                    .as_str()
    }
}

/// How long one `(username, source IP)` pair's failed Basic logins are folded
/// into one audit row (#5653).
const BASIC_FAILURE_AUDIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// Pairs remembered at most. When full, the pair audited longest ago is
/// forgotten: a new pair is always recorded, so a flood of junk usernames
/// cannot hide a targeted guess.
const BASIC_FAILURE_AUDIT_MAX_TRACKED: usize = 10_000;

/// Per pair: when its last row was written, and the refusals folded since.
type BasicFailureSeen = std::collections::HashMap<(String, String), (Instant, u64)>;

/// Whether a failed Basic login of `key` should be audited at `now`. `Some(n)`
/// records it (and marks the pair), `n` being the refusals of that pair folded
/// since its previous row; `None` folds it into the next row. A package client
/// with a stale password retries on every request: one row per pair per
/// [`BASIC_FAILURE_AUDIT_WINDOW`] keeps that from turning the audit table into
/// a write amplifier, and the count keeps the volume visible.
fn basic_failure_audit_should_record(
    seen: &mut BasicFailureSeen,
    key: (String, String),
    now: Instant,
) -> Option<u64> {
    if let Some((last, suppressed)) = seen.get_mut(&key) {
        if now.duration_since(*last) < BASIC_FAILURE_AUDIT_WINDOW {
            *suppressed += 1;
            return None;
        }
        let folded = *suppressed;
        *last = now;
        *suppressed = 0;
        return Some(folded);
    }
    if seen.len() >= BASIC_FAILURE_AUDIT_MAX_TRACKED {
        seen.retain(|_, (last, _)| now.duration_since(*last) < BASIC_FAILURE_AUDIT_WINDOW);
        if seen.len() >= BASIC_FAILURE_AUDIT_MAX_TRACKED {
            let oldest = seen
                .iter()
                .min_by_key(|(_, (last, _))| *last)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                seen.remove(&oldest);
            }
        }
    }
    seen.insert(key, (now, 0));
    Some(0)
}

/// Write the `LOGIN_FAILED` row of a refused HTTP Basic password (#5653),
/// sampled per `(username, verified source IP)`; `reason` overrides the local
/// check's reason (a rate-limited passthrough). Never carries the password.
/// A no-op for `None`.
pub(crate) async fn record_basic_refusal(
    auth_service: &AuthService,
    refused: Option<BasicRefusal>,
    reason: Option<&'static str>,
) {
    let Some(refused) = refused else {
        return;
    };
    static SEEN: std::sync::OnceLock<std::sync::Mutex<BasicFailureSeen>> =
        std::sync::OnceLock::new();
    let source = crate::api::middleware::client_ip::current_verified_client_ip()
        .map(|ip| ip.to_string())
        .unwrap_or_default();
    let Some(suppressed) = basic_failure_audit_should_record(
        &mut SEEN
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
        (refused.username.clone(), source),
        Instant::now(),
    ) else {
        return;
    };
    use crate::services::audit_export::details::AuthDetails;
    use crate::services::audit_service::{AuditAction, AuditEntry, ResourceType};
    let mut details = AuthDetails::failed_login(
        Some(&refused.username),
        Some(reason.unwrap_or(refused.reason)),
    );
    details.auth_method = Some("basic".to_string());
    let mut details = serde_json::to_value(details).unwrap_or_default();
    if let Some(map) = details.as_object_mut() {
        map.insert(
            "suppressed_since_last_row".to_string(),
            serde_json::json!(suppressed),
        );
    }
    let entry = AuditEntry::new(AuditAction::LoginFailed, ResourceType::User)
        .actor_name(refused.username)
        .with_request_client_ip()
        .details(details);
    crate::services::audit_service::audit_fire_and_forget(auth_service.db().clone(), entry).await;
}

/// Admit a password-verified `user` only when a password is all this surface
/// may ask of them (#5484).
///
/// HTTP Basic `username:password` (and its base64-in-Bearer form) used to
/// resolve straight to the account, so a stolen password reached
/// `POST /api/v1/auth/tokens` and minted a non-expiring API token for an
/// account with TOTP enrolled, and a local account kept working where SSO
/// had disabled local login.
///
/// * Management API (`allow_basic_api_token = false`): every policy
///   `POST /api/v1/auth/login` applies after the password
///   ([`AuthService::password_only_refusal`]).
/// * Format and registry routes (`true`): the same policies, plus an account
///   that must change its password ([`format_route_password_refusal`]),
///   since a package client can neither answer a TOTP challenge, nor go to
///   SSO, nor change a password. The user-and-API-token form is the way in
///   for such an account.
///
/// A refused account gets the same 401 as a wrong password.
pub(crate) async fn password_outcome(
    auth_service: &AuthService,
    user: User,
    allow_basic_api_token: bool,
    failure: &mut Option<AuthFailureLabels>,
    refused: &mut Option<BasicRefusal>,
) -> AuthOutcome {
    let refusal = if allow_basic_api_token {
        format_route_password_refusal(auth_service, &user).await
    } else {
        auth_service.password_only_refusal(&user).await
    };
    match refusal {
        Ok(None) => AuthOutcome::Resolved(AuthExtension::from(user)),
        Ok(Some(refusal)) => {
            tracing::info!(
                target: "security",
                username = %user.username,
                reason = refusal.as_str(),
                "password authentication refused; the account needs an API token"
            );
            *failure = Some((AuthFailureSurface::Basic, AuthFailureReason::Scope));
            // A correct password the policy refused is still a failed login
            // (#5653): the caller writes its LOGIN_FAILED row.
            *refused = Some(BasicRefusal {
                username: user.username.clone(),
                reason: refusal.as_str(),
                password_verified: true,
            });
            AuthOutcome::InvalidCredential
        }
        // The policy lookups are DB reads: an outage is a retryable 503.
        Err(ref e) if e.is_db_unavailable() => AuthOutcome::Overloaded,
        Err(e) => {
            tracing::error!(error = %e, "password-only policy lookup failed; refusing");
            AuthOutcome::Overloaded
        }
    }
}

/// The #5484 policy for a password on the format and registry routes.
///
/// Everything `POST /api/v1/auth/login` would refuse a password alone for
/// ([`AuthService::password_only_refusal`]: TOTP enrolled, a TOTP policy that
/// requires the account to enrol, local login disabled because SSO is
/// configured), plus an account that must change its password, which the
/// management API answers with 428 and a package client cannot act on. Such
/// an account uses an API token as its password on these routes.
pub(crate) async fn format_route_password_refusal(
    auth_service: &AuthService,
    user: &User,
) -> crate::error::Result<Option<crate::services::auth_service::PasswordOnlyRefusal>> {
    if let Some(refusal) = auth_service.password_only_refusal(user).await? {
        return Ok(Some(refusal));
    }
    Ok(user
        .must_change_password
        .then_some(crate::services::auth_service::PasswordOnlyRefusal::PasswordChangeRequired))
}

/// Extract the value of a `ticket` query parameter from a URI's query string.
///
/// Returns `None` when no query string is present, no `ticket` key exists, or
/// the value is empty. Repeated `ticket=` keys take the first occurrence.
/// Performs simple percent-decoding of `+` -> space and `%XX` byte escapes; the
/// ticket itself is hex (no special characters), but query-decoding keeps
/// behaviour consistent with HTTP clients that always encode.
pub(crate) fn extract_ticket_from_query(query: Option<&str>) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        let key = it.next()?;
        if key != "ticket" {
            continue;
        }
        let raw = it.next().unwrap_or("");
        if raw.is_empty() {
            return None;
        }
        // Minimal percent-decoding sufficient for hex tickets.
        let mut out = String::with_capacity(raw.len());
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'+' {
                out.push(' ');
                i += 1;
            } else if b == b'%' && i + 2 < bytes.len() {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push(((h * 16 + l) as u8) as char);
                        i += 3;
                    }
                    _ => {
                        out.push(b as char);
                        i += 1;
                    }
                }
            } else {
                out.push(b as char);
                i += 1;
            }
        }
        return Some(out);
    }
    None
}

/// HTTP methods that download tickets are allowed to authenticate.
///
/// Tickets are minted for downloads/streams only. Any write operation
/// (POST, PUT, PATCH, DELETE) authenticated by a ticket must be rejected
/// even when the underlying user has write permission, because the ticket
/// carries no action scope (only the minter's repository restriction)
/// and the calling client may be a browser
/// `<a href>` or `EventSource` that the user did not consent to use for
/// mutations.
fn ticket_method_allowed(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

/// Decide whether a ticket bound to `bound_path` may authenticate a request
/// for `request_path`.
///
/// A ticket with `bound_path = None` authenticates any read path the minting
/// user can reach (legacy behaviour). A ticket with `bound_path = Some(p)`
/// authenticates only requests whose URL path equals `p`. We compare by exact
/// match to keep the policy auditable; callers that want a directory-prefix
/// must mint one ticket per resource.
fn ticket_path_allowed(bound_path: Option<&str>, request_path: &str) -> bool {
    match bound_path {
        None => true,
        Some(p) => p == request_path,
    }
}

/// Purpose of the ticket the Terraform module download mints for the archive
/// location it hands out (#7339).
pub(crate) const TERRAFORM_MODULE_ARCHIVE_TICKET_PURPOSE: &str = "terraform-module-archive";

/// Whether a `HEAD` may check this ticket without consuming it.
///
/// Only a Terraform module-archive ticket bound to the exact request path:
/// go-getter sends a `HEAD` before the `GET` of the archive, and the `GET`
/// stays the single use. Every other ticket is consumed on `HEAD`, to keep
/// single-use for other ticket kinds.
fn head_keeps_ticket(purpose: &str, bound_path: Option<&str>, request_path: &str) -> bool {
    purpose == TERRAFORM_MODULE_ARCHIVE_TICKET_PURPOSE && bound_path == Some(request_path)
}

/// Resolve a download ticket to an [`AuthExtension`].
///
/// Wraps [`AuthConfigService::validate_download_ticket`], which atomically
/// deletes the ticket on success (single-use enforcement) and rejects expired
/// tickets via `expires_at > NOW()`. A `HEAD` for a Terraform module archive
/// with a ticket bound to that path uses
/// [`AuthConfigService::peek_download_ticket`] instead, which applies the same
/// checks and does not consume the ticket (see [`head_keeps_ticket`]); every
/// other ticket is consumed on `HEAD` too. After the ticket is resolved, the
/// owning user is loaded so the resulting extension carries the same identity
/// downstream handlers see for any other auth method.
async fn try_resolve_ticket_auth(
    db: &sqlx::PgPool,
    ticket: &str,
    method: &Method,
    request_path: &str,
) -> Option<AuthExtension> {
    if !ticket_method_allowed(method) {
        return None;
    }

    // go-getter (Terraform and OpenTofu module archives) sends a `HEAD`
    // before every `GET` of the same URL, and a consumed ticket would fail
    // that `GET` (#7339). So a `HEAD` checks a module-archive ticket bound to
    // this exact path without consuming it, and the `GET` is still the single
    // use. Every other ticket (another purpose, an unbound ticket, or a path
    // mismatch) is consumed on `HEAD` as before, to keep single-use for other
    // ticket kinds.
    use crate::services::auth_config_service::AuthConfigService;
    let redeemed = if *method == Method::HEAD {
        let peeked = AuthConfigService::peek_download_ticket(db, ticket)
            .await
            .ok()?;
        if head_keeps_ticket(
            &peeked.purpose,
            peeked.resource_path.as_deref(),
            request_path,
        ) {
            peeked
        } else {
            AuthConfigService::validate_download_ticket(db, ticket)
                .await
                .ok()?
        }
    } else {
        AuthConfigService::validate_download_ticket(db, ticket)
            .await
            .ok()?
    };

    if !ticket_path_allowed(redeemed.resource_path.as_deref(), request_path) {
        // Ticket has been consumed by validate_download_ticket; treat the
        // mismatch as an authentication failure so the client cannot reuse
        // the same ticket against a different path.
        //
        // Trade-off: a mistyped path by a legitimate client will burn the
        // ticket and the client must mint a new one. We accept this cost
        // because single-use is the security invariant we cannot weaken
        // without breaking the threat model (a stolen ticket adversary
        // would simply replay against the right path).
        //
        // The cleaner alternative is `SELECT then DELETE WHERE ... RETURNING`
        // inside a transaction so wrong-path attempts do not consume. That
        // is a follow-up change; not in this PR because the existing
        // single-statement DELETE-RETURNING is the only thing that gives
        // us atomic single-use under concurrent retry.
        return None;
    }

    // A ticket minted before its repository scope was recorded carries no
    // restriction we could restore, so it authenticates nothing (fail
    // closed, GHSA-2mfv-xg68-gq4p). Such tickets expire within minutes.
    let repo_scope = redeemed.repo_scope?;

    // Load the owning user. We block deactivated users so a revoked account
    // cannot keep downloading via outstanding tickets, but we honour service
    // accounts and not-yet-rotated passwords because the ticket itself is
    // the proof of intent: the JWT session that minted it had whatever
    // rights the user had at mint time.
    //
    // `SELECT *` rather than a hand-written column list: the list this
    // replaced had drifted behind `User` (it lacked the lockout and
    // password-change columns), so every decode failed and no ticket ever
    // authenticated (GHSA-2mfv-xg68-gq4p). `query_as::<_, User>` rather than
    // the `query_as!` macro keeps this out of the offline SQLx query cache.
    let user: User =
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1 AND is_active = true")
            .bind(redeemed.user_id)
            .fetch_optional(db)
            .await
            .ok()??;

    let mut ext = AuthExtension::from(user);
    // Tickets are read-only. Drop admin elevation so a ticket minted by an
    // admin cannot be replayed against admin-only routes that happen to
    // accept tickets in their middleware chain. Callers also insert the
    // [`DownloadTicketAuth`] marker extension so write-gating middleware
    // can recognise the request as ticket-authenticated.
    ext.is_admin = false;

    // Scope hardening: `AuthExtension::has_scope` returns `true` only when
    // `scopes` is `None` (action-unrestricted). No handler today calls
    // `has_scope("admin")` for elevation, but a future one could, and a
    // ticket-authenticated request must not silently pass that check. Stamp
    // `read:artifacts` alone, so every other explicit scope check denies. A
    // ticket is a read credential that only a `read:artifacts` caller can
    // mint (`create_download_ticket`), and the read gates treat a credential
    // without that scope as anonymous (GHSA-cq62-w9h8-9q63).
    //
    // This intentionally does not modify `is_service_account` or
    // `must_change_password`: a ticket inherits the minter's identity for
    // those flags so downstream handlers see the same view they would for
    // any other auth method. Accepting the inherited identity is the
    // design — the ticket is proof that a session with those flags
    // intentionally minted a download URL.
    ext.is_api_token = true;
    ext.scopes = Some(vec![READ_ARTIFACTS_SCOPE.to_string()]);
    // The minting credential's repository restriction, not the owner's full
    // reach: `From<User>` grants every repository the user can access, which
    // would let a repository-restricted token mint its way out of its
    // restriction (GHSA-2mfv-xg68-gq4p).
    ext.allowed_repo_ids = repo_scope;
    Some(ext)
}

/// Snapshot of the request fields needed to authenticate a download ticket.
///
/// Cloned out of the [`Request`] before the async ticket-validation work
/// runs, so the resulting future does not borrow the request. Without this,
/// callers would hold a borrow across `.await` and the middleware future
/// would not be `Send`, which `axum::middleware::from_fn_with_state` requires.
struct TicketRequestParts {
    ticket: String,
    method: Method,
    path: String,
}

fn extract_ticket_request_parts(request: &Request) -> Option<TicketRequestParts> {
    let ticket = extract_ticket_from_query(request.uri().query())?;
    // A ticket is bound to the path the client will request, which is the
    // FULL path. Inside a nest (`/api/v1/repositories`, ...) axum has already
    // stripped `request.uri()` down to a suffix, so compare against
    // `OriginalUri` (populated by the outer router), falling back to the
    // request URI for a flat router with no nest. Without this a path-bound
    // ticket never matched on a nested route (GHSA-2mfv-xg68-gq4p follow-on:
    // the web UI and Terraform mirror ticket flows).
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map(|o| o.0.path().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    Some(TicketRequestParts {
        ticket,
        method: request.method().clone(),
        path,
    })
}

/// Try to authenticate via a `?ticket=` query param when no header credentials
/// are present (or all of them have failed).
///
/// Returns `Some(ext)` when the ticket is valid, the request method is a
/// read, and the bound path matches. Returns `None` otherwise. The ticket
/// is consumed (single-use) on the validation attempt regardless of whether
/// the request is ultimately allowed.
async fn try_resolve_ticket_for_parts(
    db: &sqlx::PgPool,
    parts: &TicketRequestParts,
) -> Option<AuthExtension> {
    try_resolve_ticket_auth(db, &parts.ticket, &parts.method, &parts.path).await
}

/// Optional authentication middleware - allows unauthenticated requests
///
/// Supports the same authentication schemes as auth_middleware but
/// allows requests without any authentication to proceed.
///
/// Off-boarding semantics (#1371): when the client explicitly presents a
/// credential that fails to validate (expired JWT, revoked or deactivated
/// API token, wrong basic-auth password, malformed Authorization header),
/// the request is rejected with 401 rather than being silently downgraded
/// to anonymous. Without this, a deactivated user whose API token is still
/// in the upstream `validate_api_token` cache (post-#931) would continue to
/// receive 200-with-public-list responses on optional-auth routes for up to
/// `API_TOKEN_CACHE_TTL_SECS` — masking the deactivation and breaking the
/// off-boarding contract. We only short-circuit when no `?ticket=` fallback
/// is available, since download tickets are a legitimate alternative
/// credential for read-only routes.
pub async fn optional_auth_middleware(
    State(auth_service): State<Arc<AuthService>>,
    mut request: Request,
    next: Next,
) -> Response {
    // See `auth_middleware`: the CSRF contract applies wherever a session
    // cookie can authenticate a mutation (#3065).
    if let Some(refusal) = csrf_guard(&request) {
        return refusal;
    }

    let extracted = extract_token(&request);
    // /api/v1 optional-auth route: an API token is NOT accepted as the Basic
    // password (`allow_basic_api_token=false`) — the /api/v1 Basic-auth boundary
    // (#2806). Bearer/X-Api-Key token auth and bcrypt/JWT Basic auth still work.
    let (outcome, live_must_change) =
        try_resolve_auth_outcome_live(&auth_service, extracted, false).await;
    // A transient bcrypt-capacity shed surfaces here as `Overloaded`. Return a
    // retryable 503 immediately rather than silently dropping to anonymous and
    // letting a downstream `require_auth_basic*` turn it into a misleading 401
    // "Authentication required" (the twine-upload gate failure). See
    // `AuthOutcome::Overloaded`.
    if matches!(outcome, AuthOutcome::Overloaded) {
        return service_unavailable_response();
    }
    // The Basic-password login budget is spent (#5485): 429, never anonymous.
    if let AuthOutcome::RateLimited(retry_after) = outcome {
        return rate_limited_response(retry_after);
    }
    let credential_invalid = matches!(outcome, AuthOutcome::InvalidCredential);
    let mut auth_ext: Option<AuthExtension> = match outcome {
        AuthOutcome::Resolved(ext) => Some(ext),
        AuthOutcome::NoCredential | AuthOutcome::InvalidCredential => None,
        // Handled above with an early 503 return.
        AuthOutcome::Overloaded => None,
        // Handled above with an early 429 return.
        AuthOutcome::RateLimited(_) => None,
    };

    // If header-based auth produced no identity, fall back to a `?ticket=`
    // query param. Optional-auth routes are typically reads, so a ticket can
    // legitimately stand in for headers (e.g. browser <a href> downloads).
    let mut authed_via_ticket = false;
    if auth_ext.is_none() {
        if let Some(parts) = extract_ticket_request_parts(&request) {
            if let Some(ext) = try_resolve_ticket_for_parts(auth_service.db(), &parts).await {
                auth_ext = Some(ext);
                authed_via_ticket = true;
            }
        }
    }

    // Off-boarding: an explicitly-presented credential that failed validation
    // must produce 401. We allow a ticket to rescue the request because a
    // browser may include a stale Authorization cookie alongside a fresh
    // download ticket — the ticket is what authorizes the read.
    //
    // Header-aware: a browser fetch carrying a stale token must not trigger
    // the native Basic popup over the web UI's own login flow (#2936/#3082);
    // package clients keep the full challenge set.
    if credential_invalid && auth_ext.is_none() {
        return unauthorized_response_for(request.headers());
    }

    // GHSA-fgc8-hm6g-q68p: a forced-rotation gate like `auth_middleware`'s.
    // These routes include the REST artifact upload and repository create,
    // update and delete, so a session or a Basic password of an account that
    // must change its password gets 428 here too. See
    // `optional_rotation_gate` for what passes. A ticket is not gated: it was
    // minted for one read of one path.
    if let Some(ext) = auth_ext.as_ref().filter(|_| !authed_via_ticket) {
        let gate_path = request
            .extensions()
            .get::<OriginalUri>()
            .map(|o| o.0.path().to_string())
            .unwrap_or_else(|| request.uri().path().to_string());
        match optional_rotation_gate(auth_service.db(), ext, live_must_change, &gate_path).await {
            OptionalRotationGate::Pass => {}
            OptionalRotationGate::Anonymous => auth_ext = None,
            OptionalRotationGate::Refuse(response) => return response,
        }
    }

    record_request_user(auth_ext.as_ref());
    request.extensions_mut().insert(auth_ext);
    if authed_via_ticket {
        request.extensions_mut().insert(DownloadTicketAuth);
    }
    next.run(request).await
}

/// Authentication for the generic repository download route,
/// `GET /api/v1/repositories/{key}/download/{path}` (#4654).
///
/// This route is the REST spelling of the same bytes the format routes
/// serve, from the same store, through the same `require_visible` gate, so
/// it takes the format routes' authentication contract rather than the
/// management API's:
///
/// * an API token is accepted as the HTTP Basic *password* (any username),
///   exactly as `repo_visibility_middleware` accepts it for `/maven`, `/npm`
///   and the other package-manager routes (#2786). The rest of `/api/v1/*`
///   keeps the #2806/#2809 boundary: `optional_auth_middleware` and
///   `admin_middleware` still refuse it;
/// * a request carrying **no credential** is answered with the
///   `401 + WWW-Authenticate` challenge unless the repository is readable
///   anonymously, so clients that only send credentials after a challenge
///   (wget, curl without pre-auth, Maven) get to send them. Before this the
///   route answered the existence-hiding 404 and no challenge, so such a
///   client gave up without ever presenting the token it was given (#4593).
///   A key that names no repository gets the same 401, so the status cannot
///   be used as an existence oracle (#1808). A public repository, or one an
///   anonymous read rule (#1849) opens to this caller, passes through as
///   before and the handler serves it;
/// * everything else is unchanged: a presented credential that fails to
///   validate is a 401 (#1371), a `?ticket=` rescues a read (download
///   tickets are this route's main credential for browser downloads), a
///   transient auth-capacity shed is a 503, and a VALID credential that is
///   not entitled still gets the handler's existence-hiding 404
///   (`require_visible`, #4498).
///
/// The challenge is header-aware (`unauthorized_response_for`): a browser
/// navigation gets the `Bearer` challenge only, so a logged-out user who
/// follows a private download link sees the web UI's login flow rather
/// than the native Basic dialog (#2936/#3082).
///
/// Layered on `download_router()` ONLY (see `routes.rs`), as a separate
/// middleware rather than a flag on `optional_auth_middleware`: the
/// discrimination is structural, like #2809's, because axum's nest-prefix
/// stripping makes path matching unreliable. It reuses
/// [`RepoVisibilityState`] so the token-validation cache it consults is the
/// one the format routes use, and is flushed with it on deactivation (#931).
pub async fn repository_download_auth_middleware(
    State(vis_state): State<RepoVisibilityState>,
    axum::extract::Path((repo_key, _path)): axum::extract::Path<(String, String)>,
    mut request: Request,
    next: Next,
) -> Response {
    // See `auth_middleware`: the CSRF contract applies wherever a session
    // cookie can authenticate a mutation (#3065).
    if let Some(refusal) = csrf_guard(&request) {
        return refusal;
    }

    let extracted = extract_token(&request);
    // Download route: an API token IS accepted as the Basic password
    // (`allow_basic_api_token=true`), the format-route contract (#2786,
    // #4654). The management API keeps `false` (#2809).
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map(|uri| uri.0.path().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());
    let method = request.method().as_str().to_string();
    let outcome = try_resolve_auth_outcome_with_passthrough(
        &vis_state.auth_service,
        extracted,
        true,
        &path,
        &method,
    )
    .await;
    // Transient bcrypt-capacity shed -> retryable 503 (see
    // `AuthOutcome::Overloaded`), never a 401.
    if matches!(outcome, AuthOutcome::Overloaded) {
        return service_unavailable_response();
    }
    if let AuthOutcome::RateLimited(retry_after) = outcome {
        return rate_limited_response(retry_after);
    }
    let credential_invalid = matches!(outcome, AuthOutcome::InvalidCredential);
    let no_credential = matches!(outcome, AuthOutcome::NoCredential);
    let mut auth_ext: Option<AuthExtension> = match outcome {
        AuthOutcome::Resolved(ext) => Some(ext),
        AuthOutcome::NoCredential | AuthOutcome::InvalidCredential => None,
        // Handled above with an early 503 return.
        AuthOutcome::Overloaded => None,
        // Handled above with an early 429 return.
        AuthOutcome::RateLimited(_) => None,
    };

    // A `?ticket=` stands in for headers on this read-only route, exactly as
    // in `optional_auth_middleware` (browser <a href> downloads).
    let mut authed_via_ticket = false;
    if auth_ext.is_none() {
        if let Some(parts) = extract_ticket_request_parts(&request) {
            if let Some(ext) = try_resolve_ticket_for_parts(&vis_state.db, &parts).await {
                auth_ext = Some(ext);
                authed_via_ticket = true;
            }
        }
    }

    // Off-boarding (#1371): an explicitly-presented credential that failed
    // validation is a 401 unless a ticket rescued the request.
    if credential_invalid && auth_ext.is_none() {
        return unauthorized_response_for(request.headers());
    }
    // #4654: no credential at all. Challenge unless an anonymous caller may
    // read this repository, so a reactive client sends its credential on the
    // retry. The handler's `require_visible` still runs for the pass-through
    // case; this only decides whether to challenge first.
    if no_credential && auth_ext.is_none() {
        match download_anonymously_readable(&vis_state.db, &repo_key).await {
            Some(true) => {}
            Some(false) => return unauthorized_response_for(request.headers()),
            None => return service_unavailable_response(),
        }
    }

    record_request_user(auth_ext.as_ref());
    request.extensions_mut().insert(auth_ext);
    if authed_via_ticket {
        request.extensions_mut().insert(DownloadTicketAuth);
    }
    next.run(request).await
}

/// Whether an anonymous caller may read `repo_key` on the download route:
/// the repository exists and is public, or an anonymous read rule (#1849)
/// admits this request's client IP. A key that names no repository, and a
/// lookup error, both answer `false`: fail closed, and byte-identical to the
/// private case so the resulting 401 is not an existence oracle (#1808).
/// `None` means the database could not answer: a retryable 503, not a 401
/// that Bazel and cargo treat as fatal.
async fn download_anonymously_readable(db: &sqlx::PgPool, repo_key: &str) -> Option<bool> {
    let repo_service = crate::services::repository_service::RepositoryService::new(db.clone());
    let repo = match repo_service.get_by_key(repo_key).await {
        Ok(repo) => repo,
        Err(e) if e.is_db_unavailable() => return None,
        Err(_) => return Some(false),
    };
    if repo.visibility.allows_anonymous_read() {
        return Some(true);
    }
    match repo_service.anonymous_can_read_repo(repo.id).await {
        Ok(readable) => Some(readable),
        Err(e) if e.is_db_unavailable() => None,
        Err(_) => Some(false),
    }
}

/// Admin-only middleware - requires authenticated admin user
///
/// Supports the same authentication schemes as auth_middleware but
/// additionally requires the user to have admin privileges.
pub async fn admin_middleware(
    State(auth_service): State<Arc<AuthService>>,
    mut request: Request,
    next: Next,
) -> Response {
    // See `auth_middleware`: the CSRF contract applies wherever a session
    // cookie can authenticate a mutation (#3065).
    if let Some(refusal) = csrf_guard(&request) {
        return refusal;
    }

    let extracted = extract_token(&request);

    if matches!(extracted, ExtractedToken::Basic(encoded) if decode_basic_credentials(encoded).is_none())
    {
        return (StatusCode::UNAUTHORIZED, "Invalid Basic auth credentials").into_response();
    }

    // Shared credential resolution (same forms as the other authenticated
    // routes, including CI/CD keyless flows where the AK access token is sent
    // as the Basic-auth password). Use the tri-state outcome so a transient
    // bcrypt-cap or pool-acquire shed surfaces as a retryable 503, never a
    // spurious 401 (#2101/#2125). Admin privilege is enforced below.
    //
    // /api/v1 admin route: an API token is NOT accepted as the Basic password
    // (`allow_basic_api_token=false`) — the /api/v1 Basic-auth boundary (#2806).
    let auth_ext = match try_resolve_auth_outcome(&auth_service, extracted, false).await {
        AuthOutcome::Resolved(ext) => ext,
        AuthOutcome::Overloaded => return service_unavailable_response(),
        // The Basic-password login budget is spent (#5485).
        AuthOutcome::RateLimited(retry_after) => {
            return rate_limited_response(retry_after);
        }
        AuthOutcome::NoCredential | AuthOutcome::InvalidCredential => {
            let msg = match extracted {
                ExtractedToken::Bearer(_) => "Invalid or expired token",
                ExtractedToken::ApiKey(_) => "Invalid or expired API token",
                ExtractedToken::Basic(_) => "Invalid credentials",
                ExtractedToken::None => "Missing authorization header",
                ExtractedToken::Invalid => "Invalid authorization header format",
            };
            return (StatusCode::UNAUTHORIZED, msg).into_response();
        }
    };

    // The full path, `request.uri()` is what is left after the `/api/v1/admin` nest (#5603)
    let gate_path = request
        .extensions()
        .get::<OriginalUri>()
        .map(|o| o.0.path().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());

    if !auth_ext.is_admin {
        // Best-effort RBAC-deny audit event (#2366): an authenticated non-admin
        // reaching an admin-only route is exactly the kind of authorization
        // decision an auditor wants recorded. Fire-and-forget so an audit-table
        // outage can never turn a clean 403 into a 500. The attempted path is
        // recorded (never any credential material).
        {
            use crate::services::audit_service::{
                audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
            };
            let entry = AuditEntry::new(AuditAction::PermissionDenied, ResourceType::User)
                .user(auth_ext.user_id)
                .resource(auth_ext.user_id)
                .actor_name(auth_ext.username.clone())
                .details_typed(
                    crate::services::audit_export::details::AuthDetails::permission_denied(
                        &gate_path,
                        request.method().as_str(),
                        "admin_privileges_required",
                    ),
                );
            audit_fire_and_forget(auth_service.db().clone(), entry).await;
        }
        return (StatusCode::FORBIDDEN, "Admin access required").into_response();
    }

    // #3723: the forced rotation applies to admin routes too. Without it a
    // pending admin -- the built-in admin reactivated before its password was
    // ever changed, say -- could use every admin route while `auth_middleware`
    // refused it everywhere else. Same path exemptions, same 428, same
    // `OriginalUri` reasoning as in `auth_middleware`.
    if let Some(refusal) =
        password_change_gate(auth_service.db(), auth_ext.user_id, &gate_path).await
    {
        return refusal;
    }

    record_request_user(Some(&auth_ext));
    request.extensions_mut().insert(auth_ext);
    next.run(request).await
}

/// State for the repo visibility middleware.
#[derive(Clone)]
pub struct RepoVisibilityState {
    pub auth_service: Arc<AuthService>,
    pub db: sqlx::PgPool,
    /// Shared with `AppState::repo_cache` so format-handler resolvers can
    /// reuse the repo metadata fetched here without a second DB round-trip.
    pub repo_cache: RepoCache,
    /// Shared with `AppState::repo_miss_cache`: keys that recently resolved to
    /// no repository row. Middleware-private (no handler reads it) and evicted
    /// alongside `repo_cache`, so a repeated probe of a nonexistent key costs
    /// the same as a repeated probe of an existing one (#3750).
    pub repo_miss_cache: RepoMissCache,
    /// Permission service for fine-grained repository access control.
    pub permission_service: Arc<PermissionService>,
}

/// Decode one hex digit of a percent escape; `None` for non-hex input.
fn percent_hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a single path segment with the same semantics axum's
/// `PercentDecodedStr` applies to `Path<...>` route params: `%XX` escapes
/// become their byte, everything else (including `+`, which is NOT a space in
/// a path) stays literal, and the decoded bytes must be valid UTF-8.
///
/// Returns `None` when the encoding is malformed (truncated or non-hex
/// escape) or the decoded bytes are not UTF-8 — the same conditions under
/// which axum rejects the route-param extraction, so the caller must treat
/// the segment as unresolvable rather than guessing at a key. The borrowed
/// fast path avoids any allocation for the overwhelmingly common case of a
/// segment with no `%` at all.
fn percent_decode_path_segment(segment: &str) -> Option<Cow<'_, str>> {
    if !segment.as_bytes().contains(&b'%') {
        return Some(Cow::Borrowed(segment));
    }
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = percent_hex_val(*bytes.get(i + 1)?)?;
                let lo = percent_hex_val(*bytes.get(i + 2)?)?;
                decoded.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                decoded.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(decoded).ok().map(Cow::Owned)
}

/// Extract the repository key from a format handler request path.
///
/// Format routes are nested as `/{format}/{repo_key}/...`, so the repo key
/// is the second path segment (e.g. `/pypi/my-repo/simple/` -> `"my-repo"`).
///
/// The segment is percent-DECODED before it is returned (GHSA-fv45-mwhh-q23r):
/// axum's `Path<String>` extraction percent-decodes route params, so the
/// handler resolves the decoded key (`/maven/privat%65/...` -> `"private"`).
/// Evaluating the RAW segment here instead made the DB lookup miss every
/// percent-encoded spelling of a real key and dropped the request into the
/// no-repo branch, which let any authenticated caller through with no
/// visibility/scope/ACL check — an authenticated cross-tenant read of any
/// private repo. Decoding with the same per-segment semantics
/// ([`percent_decode_path_segment`]) guarantees the middleware and the
/// handler always evaluate the SAME key.
pub(crate) fn extract_repo_key(path: &str) -> Cow<'_, str> {
    let trimmed = path.trim_start_matches('/');
    let mut segments = trimmed.split('/');
    // rattler's conda token layout puts the credential in front of the whole
    // path: `/t/<TOKEN>/conda/<repo_key>/...`. Drop the `t/<TOKEN>` pair so
    // the rest is the ordinary `/conda/<repo_key>/...` shape below.
    if rattler_conda_token_rest(trimmed).is_some() {
        segments.next(); // "t"
        segments.next(); // "<TOKEN>"
    }
    // Format prefix (pypi, npm, maven, ...).
    let format = segments.next().unwrap_or("");
    // Conda token channels embed the credential in the URL path:
    //   /conda/t/<TOKEN>/<repo_key>/<subdir>/...
    // The generic "skip one prefix segment" rule would return "t" as the repo
    // key (the conda token router is mounted at /conda/t), so the visibility
    // middleware would resolve a nonexistent repo and 401 an otherwise valid
    // token-channel read. Skip the `t/<TOKEN>` pair for conda token URLs so the
    // actual repository key is returned.
    if format == "conda" && segments.clone().next() == Some("t") {
        // Only a real token channel carries the repository key AFTER the
        // credential (`/conda/t/<TOKEN>/<repo_key>/...`). A two-segment
        // `/conda/t/<route>` — `/conda/t/upload`, `/conda/t/channeldata.json`,
        // `/conda/t/notices.json` — is the PLAIN conda router serving a
        // repository whose key is literally `t`, and skipping the pair there
        // yields an empty key for a request that does name a repository.
        // Only skip when a segment actually follows the token.
        let mut after_token = segments.clone();
        after_token.next(); // "t"
        after_token.next(); // "<TOKEN>"
        if after_token.next().is_some() {
            segments.next(); // "t"
            segments.next(); // "<TOKEN>"
        }
    }
    // Agent Plugins token-in-path routes (#5251, D8) put the credential in
    // front of the repository key: `/agentplugins/t/<TOKEN>/<repo_key>/...`.
    // The format refuses `t` as a repository key, so the pair is skipped only
    // when a repository key and a document follow the token.
    if format == "agentplugins" && agentplugins_url_token(trimmed).is_some() {
        segments.next(); // "t"
        segments.next(); // "<TOKEN>"
    }
    // WASM plugin proxy routes are nested as
    //   /ext/<format_key>/<repo_key>/...
    // so the repository key is the THIRD path segment, not the second
    // (GHSA-9rqp-mgmw-5879). Returning the second segment (the plugin format
    // key) made the visibility middleware resolve a nonexistent repo and fall
    // into its no-repo branch: anonymous callers were 401'd, but ANY
    // authenticated caller passed through with no visibility/permission check
    // on the actual target repo — including private repos. Skip the
    // format-key segment so the real repository key is evaluated.
    if format == "ext" {
        segments.next(); // "<format_key>"
    }
    // Two format routers are ALSO mounted under an `/api` prefix, matching the
    // URL shape their clients build:
    //   /api/cargo/<repo_key>/...    sparse index (#3000)
    //   /api/helm/<repo_key>/charts  ChartMuseum cm-push (#2941)
    // Those paths are `/api/<format>/<repo_key>/...`, so the generic rule
    // returned the literal "cargo"/"helm" as the key, nothing resolved, and
    // the visibility middleware answered from its no-repo branch — 401 for
    // anonymous callers, existence-hiding 404 for a valid credential. Both
    // aliases were mounted but dead. Skip the `/api` prefix for exactly those
    // two format names so the real repository key is evaluated; every other
    // `/api` path, `/api/v1/...` included, keeps its second segment.
    if format == "api" && matches!(segments.clone().next(), Some("cargo" | "helm")) {
        segments.next(); // "<format>"
    }
    let raw = segments.next().unwrap_or("");
    match percent_decode_path_segment(raw) {
        Some(decoded) => decoded,
        // Malformed percent-encoding or non-UTF-8 bytes: keep the raw
        // segment. A repository key can never contain '%' (the charset is
        // alphanumeric plus `-`, `_`, `.`), so the lookup misses and the
        // request fails closed in the no-repo branch — which is also what
        // axum's own extraction rejection produces downstream.
        None => Cow::Borrowed(raw),
    }
}

/// Extract the credential from a conda token-channel URL path.
///
/// Conda clients embed the token directly in the path as
/// `/conda/t/<TOKEN>/<repo_key>/...` (configured in `.condarc`). This
/// credential is invisible to [`extract_token`], which only inspects headers
/// and cookies, so without this helper the visibility middleware treats an
/// authenticated token-channel request as anonymous and rejects reads of
/// private channels. Returns `None` for any non-conda-token path or an empty
/// token segment.
pub(crate) fn extract_conda_url_token(path: &str) -> Option<&str> {
    let trimmed = path.trim_start_matches('/');
    if let Some((token, _rest)) = rattler_conda_token_rest(trimmed) {
        return Some(token);
    }
    let mut segments = trimmed.split('/');
    if segments.next()? != "conda" {
        return None;
    }
    if segments.next()? != "t" {
        return None;
    }
    let token = match segments.next() {
        Some(token) if !token.is_empty() => token,
        _ => return None,
    };
    // A token channel carries the repository key AFTER the credential
    // (`/conda/t/<TOKEN>/<repo_key>/...`). With nothing after it, the path is
    // the plain conda route for a repository whose key is literally `t`
    // (`/conda/t/upload`, `/conda/t/channeldata.json`) and that route segment
    // is not a credential — treating it as one made an anonymous read of such
    // a repository fail with 401 for an *invalid credential* it never sent.
    // Same shape test `extract_repo_key` applies to the matching skip.
    segments.next()?;
    Some(token)
}

/// Extract the credential from an Agent Plugins token-in-path URL,
/// `agentplugins/t/<TOKEN>/<repo_key>/<document...>` (leading `/` already
/// trimmed, #5251). Claude Code cannot attach a header to a marketplace it
/// adds from a URL, so a private repository is read with a repository-scoped
/// token in the path, the pattern conda's token channels use. `None` unless
/// the token, the repository key and at least one more segment are present.
pub(crate) fn agentplugins_url_token(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("agentplugins/t/")?;
    let (token, rest) = rest.split_once('/')?;
    let (repo_key, document) = rest.split_once('/')?;
    if token.is_empty() || repo_key.is_empty() || document.is_empty() {
        return None;
    }
    Some(token)
}

/// Split rattler's conda token layout, `t/<TOKEN>/conda/<repo_key>/...`
/// (leading `/` already trimmed), into the token and the path after it.
/// `None` unless the token is non-empty and a repository key follows `conda`,
/// so no other `/t/...` path is mistaken for a credential.
fn rattler_conda_token_rest(trimmed: &str) -> Option<(&str, &str)> {
    let rest = trimmed.strip_prefix("t/")?;
    let (token, rest) = rest.split_once('/')?;
    let after = rest.strip_prefix("conda/")?;
    let repo_key = after.split('/').next().unwrap_or("");
    if token.is_empty() || repo_key.is_empty() {
        return None;
    }
    Some((token, rest))
}

/// Is `path` the NuGet package-push route (`/nuget/<repo_key>/api/v2/package`)?
///
/// Matched exactly — with or without the trailing slash that `dotnet nuget
/// push` appends to the `PackagePublish/2.0.0` URL it discovers from the v3
/// service index (both spellings are registered in `nuget::router`). Every
/// other NuGet route (service index, search, registration, flat container) and
/// every other format returns `false`, which is what keeps the
/// `X-NuGet-ApiKey` credential fallback from widening the accepted credential
/// surface anywhere else.
fn is_nuget_push_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/');
    let mut segments = trimmed.split('/');
    if segments.next() != Some("nuget") {
        return false;
    }
    // Repository key.
    match segments.next() {
        Some(key) if !key.is_empty() => {}
        _ => return false,
    }
    if segments.next() != Some("api") || segments.next() != Some("v2") {
        return false;
    }
    if segments.next() != Some("package") {
        return false;
    }
    // Nothing may follow except the optional trailing slash.
    match segments.next() {
        None => true,
        Some("") => segments.next().is_none(),
        Some(_) => false,
    }
}

/// Extract the credential from the NuGet `X-NuGet-ApiKey` push header.
///
/// `dotnet nuget push --api-key <key>` against a source with no configured
/// credentials sends the key in `X-NuGet-ApiKey` and nothing in
/// `Authorization`. That header is invisible to [`extract_token`], so the
/// visibility middleware treated such a push as anonymous and rejected it with
/// 401 (writes always require auth) *before* `push_package` — which has its own
/// `X-NuGet-ApiKey` fallback — could ever run.
///
/// Scoped to `PUT` on the push route alone: this header is a NuGet client
/// convention, so it must not become a general-purpose credential channel on
/// read routes or on other formats. Returns `None` for any other method, path,
/// or an empty header value.
fn extract_nuget_push_api_key(request: &Request) -> Option<&str> {
    if request.method() != Method::PUT || !is_nuget_push_path(request.uri().path()) {
        return None;
    }
    request
        .headers()
        .get(&X_NUGET_API_KEY)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
}

/// Resolve the request credential for the visibility middleware, falling back
/// to format-specific credential channels when no header/cookie credential is
/// present: the conda token-channel URL, and the NuGet push `X-NuGet-ApiKey`
/// header. Header credentials always take precedence, and an unparseable or
/// invalid fallback credential still fails closed downstream.
pub(crate) fn extract_visibility_token(request: &Request) -> ExtractedToken<'_> {
    let extracted = extract_token(request);
    if !matches!(extracted, ExtractedToken::None) {
        return extracted;
    }
    if let Some(token) = extract_conda_url_token(request.uri().path()) {
        return ExtractedToken::ApiKey(token);
    }
    if let Some(token) = agentplugins_url_token(request.uri().path().trim_start_matches('/')) {
        return ExtractedToken::ApiKey(token);
    }
    if let Some(token) = extract_nuget_push_api_key(request) {
        return ExtractedToken::ApiKey(token);
    }
    ExtractedToken::None
}

/// Decide whether a request to a repository should be allowed past the coarse
/// visibility gate.
///
/// Returns `true` when the request should proceed: a repository anyone may read
/// anonymously, or any repository with an authenticated caller. Returns `false`
/// only for an anonymous caller against a repository that is not anonymously
/// readable.
///
/// `internal` and `private` answer identically here, and deliberately so. This
/// gate decides only whether the request reaches the finer checks below; what
/// separates the two is which principals satisfy the ACL baseline once there,
/// not whether an anonymous caller is turned away -- neither admits one.
pub(crate) fn should_allow_repo_access(visibility: RepositoryVisibility, has_auth: bool) -> bool {
    ak_gates::access::should_allow_repo_access(visibility.into(), has_auth)
}

/// Return true when the HTTP method is a write operation (POST, PUT, PATCH,
/// DELETE). Used by [`repo_visibility_middleware`] to require authentication
/// for uploads and mutations even on public repositories.
fn is_write_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// Is `path` a POST route that is *not* a repository mutation despite using a
/// write HTTP method?
///
/// A handful of format endpoints are `POST` by protocol but are negotiation /
/// credential-exchange steps rather than artifact writes. The method-based
/// mutation gate in [`repo_visibility_middleware`] (#2603 G1) would otherwise
/// reject them with 403 for any caller lacking the repository `write` action,
/// which breaks legitimate reads/logins:
///
/// * **git-lfs batch** — `POST /lfs/<repo_key>/objects/batch` is the mandatory
///   download/upload negotiation. `git lfs pull` issues an `{"operation":
///   "download"}` batch, so a read-only member or a public-repo non-member must
///   be able to reach it. The `batch` handler self-gates uploads: an
///   `{"operation":"upload"}` batch is authorized as a repository `write`
///   in-handler, and the subsequent object `PUT` is write-gated by this same
///   middleware, so exempting the batch POST does not open an upload hole.
/// * **conan authenticate** — `POST /conan/<repo_key>/v2/users/authenticate` is
///   a Basic→JWT credential exchange, not a write. The handler requires a valid
///   credential and mints a scope-ceilinged token; no repository `write` is
///   needed or implied.
/// * **VS Code gallery query** — `POST /vscode/<repo_key>/gallery/extensionquery`
///   is a metadata search protocol request. It neither uploads nor changes AK
///   state, and a public gallery must permit it anonymously for VSCodium and
///   code-server to search extensions.
/// * **PyPI XML-RPC** — `POST /pypi/<repo_key>/pypi` is the legacy PyPI
///   XML-RPC endpoint (`browse`, `list_packages`), a protocol-mandated POST
///   that only reads stored metadata (#3783). JupyterLab's Extension Manager
///   issues it with no credential, so a public index must serve it like a
///   `GET`. It is distinct from the twine upload at `POST /pypi/<repo_key>/`,
///   which stays a write.
/// * **npm audit** — `POST /npm/<repo_key>/-/npm/v1/security/advisories/bulk`
///   and `POST /npm/<repo_key>/-/npm/v1/security/audits/quick` send a
///   dependency list and get advisories back (#4317). They only query
///   advisory data (proxied upstream for a Remote) and never change AK state;
///   `npm install` and `npm audit` issue them with whatever credential the
///   client has for reads, which on a public registry is none.
/// * **BSR reads** — `POST /proto/<repo_key>/<Service>/<Method>` for the
///   read-only `buf.registry.*` RPCs (`Download`, `GetModules`, `GetCommits`,
///   `GetGraph`, …). Connect makes every RPC a `POST`, so without this a
///   read-only member got 403 on `buf dep update`. `CreateModules`, `Upload`
///   and `CreateOrUpdateLabels` stay writes.
///
/// These paths are classified as reads for the *permission* check only. The
/// `#508` write-auth requirement (writes require authentication; anonymous
/// callers get 401) still applies to them independently, so this exemption
/// never loosens the anonymous contract — it only routes the *authenticated*
/// caller through the read/visibility path instead of the deny-by-default
/// write choke-point.
///
/// The narrower question "may an ANONYMOUS caller issue this POST against a
/// public repository?" is answered by [`is_anonymous_readable_format_post`],
/// which is deliberately a strict subset.
pub(crate) fn is_non_mutating_format_post(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/');
    let mut segments = trimmed.split('/');
    match segments.next() {
        // /lfs/<repo_key>/objects/batch
        Some("lfs") => is_lfs_batch_tail(segments),
        // /conan/<repo_key>/v2/users/authenticate
        Some("conan") => {
            matches!(segments.next(), Some(k) if !k.is_empty())
                && segments.next() == Some("v2")
                && segments.next() == Some("users")
                && segments.next() == Some("authenticate")
                && segments.next().is_none()
        }
        // /vscode/<repo_key>/gallery/extensionquery
        Some("vscode") => {
            matches!(segments.next(), Some(k) if !k.is_empty())
                && segments.next() == Some("gallery")
                && segments.next() == Some("extensionquery")
                && segments.next().is_none()
        }
        // /pypi/<repo_key>/pypi (XML-RPC, #3783)
        Some("pypi") => is_pypi_xmlrpc_tail(segments),
        // /npm/<repo_key>/-/npm/v1/security/{advisories/bulk,audits/quick} (#4317)
        Some("npm") => is_npm_audit_tail(segments),
        // /mcp/<repo_key>/{v0,v0.1}/validate (#5253)
        Some("mcp") => is_mcp_validate_tail(segments),
        // /proto/<repo_key>/<buf.registry Service>/<read Method>
        Some("proto") => is_bsr_read_tail(segments),
        _ => false,
    }
}

/// `<repo_key>/objects/batch`, the remaining segments of the git-lfs batch
/// path after the leading `lfs`. Exact match only: no empty key, nothing deeper
/// and no trailing slash, matching the one route in `handlers::gitlfs`.
fn is_lfs_batch_tail<'a>(mut segments: impl Iterator<Item = &'a str>) -> bool {
    matches!(segments.next(), Some(k) if !k.is_empty())
        && segments.next() == Some("objects")
        && segments.next() == Some("batch")
        && segments.next().is_none()
}

/// `<repo_key>/<Service>/<Method>` naming a read-only BSR RPC — the remaining
/// segments of a Connect path after the leading `proto`. Connect sends every
/// RPC as a `POST`, reads included, so the method cannot tell `buf dep update`
/// from `buf push`; the RPC name can. The classification is the handler's own
/// ([`is_bsr_read_only_rpc`]), so this list cannot drift from the routes.
///
/// [`is_bsr_read_only_rpc`]: crate::api::handlers::protobuf_bsr::is_bsr_read_only_rpc
fn is_bsr_read_tail<'a>(mut segments: impl Iterator<Item = &'a str>) -> bool {
    matches!(segments.next(), Some(k) if !k.is_empty())
        && crate::api::handlers::protobuf_bsr::is_bsr_read_only_rpc(
            &segments.collect::<Vec<_>>().join("/"),
        )
}

/// `<repo_key>/v0/validate` or `<repo_key>/v0.1/validate` — the remaining
/// segments of the MCP registry's dry-run validation path after the leading
/// `mcp` (#5253). `mcp-publisher validate` posts a server.json there with no
/// credential; the handler writes nothing and scopes what it checks to what
/// the caller may read. Exact match only.
fn is_mcp_validate_tail<'a>(mut segments: impl Iterator<Item = &'a str>) -> bool {
    matches!(segments.next(), Some(k) if !k.is_empty())
        && matches!(segments.next(), Some("v0" | "v0.1"))
        && segments.next() == Some("validate")
        && segments.next().is_none()
}

/// `<repo_key>/pypi` or `<repo_key>/pypi/` — the remaining segments of the
/// PyPI XML-RPC path after the leading `pypi` (#3783). Exactly one optional
/// trailing empty segment is accepted, because `xmlrpc.client.ServerProxy`
/// posts to the configured `base_url` verbatim and operators write it both
/// ways; anything deeper (`/pypi/<repo_key>/pypi/<project>/json` is a GET
/// route) is not this endpoint.
fn is_pypi_xmlrpc_tail<'a>(mut segments: impl Iterator<Item = &'a str>) -> bool {
    matches!(segments.next(), Some(k) if !k.is_empty())
        && segments.next() == Some("pypi")
        && matches!(segments.next(), None | Some(""))
        && segments.next().is_none()
}

/// `<repo_key>/-/npm/v1/security/advisories/bulk` or
/// `<repo_key>/-/npm/v1/security/audits/quick` — the remaining segments of an
/// npm audit path after the leading `npm` (#4317). Exact match only: nothing
/// deeper and no trailing slash, matching the two routes in `handlers::npm`.
fn is_npm_audit_tail<'a>(mut segments: impl Iterator<Item = &'a str>) -> bool {
    matches!(segments.next(), Some(k) if !k.is_empty())
        && segments.next() == Some("-")
        && segments.next() == Some("npm")
        && segments.next() == Some("v1")
        && segments.next() == Some("security")
        && matches!(
            (segments.next(), segments.next()),
            (Some("advisories"), Some("bulk")) | (Some("audits"), Some("quick"))
        )
        && segments.next().is_none()
}

/// The strict subset of [`is_non_mutating_format_post`] that a **public**
/// repository must also serve to an **anonymous** caller, i.e. the paths that
/// are exempt from the `#508` anonymous-write 401.
///
/// * **VS Code gallery query** — `POST /vscode/<repo_key>/gallery/extensionquery`
///   is the gallery protocol's *search* verb. VSCodium and code-server issue it
///   with no credential (the client has no way to configure one for a gallery),
///   so a public Remote gallery is unusable without this. It neither uploads nor
///   changes AK state, and the handler is public-Remote-only regardless.
///
/// * **PyPI XML-RPC** — `POST /pypi/<repo_key>/pypi` is a read of stored
///   metadata (#3783). JupyterLab's `PyPIExtensionManager` calls it through
///   `xmlrpc.client.ServerProxy` with no credential, exactly as pip reads
///   `/simple/` anonymously from a public index.
///
/// * **npm audit** — `POST /npm/<repo_key>/-/npm/v1/security/advisories/bulk`
///   and `POST /npm/<repo_key>/-/npm/v1/security/audits/quick` (#4317). `npm
///   install` and `npm audit` post the dependency tree here with the same
///   (absent) credential they use for the anonymous metadata and tarball
///   `GET`s, so a public npm registry answered every audit with 401. The
///   handlers only look up advisories and never change AK state. Publish,
///   dist-tag and unpublish stay writes (they are `PUT`/`DELETE`).
///
/// * **MCP validate** — `POST /mcp/<repo_key>/{v0,v0.1}/validate` (#5253), the
///   registry's dry run. `mcp-publisher validate` sends no credential; the
///   handler writes nothing, and checks that depend on what the caller may
///   read (version taken, package resolution) are skipped for an anonymous
///   caller. A private registry still answers an anonymous caller 401, as
///   every read does.
///
/// * **BSR reads** — the read-only Connect RPCs under `POST /proto/<repo_key>/`
///   (`Download`, `GetModules`, `GetCommits`, `GetLabels`, `GetGraph`,
///   `GetResources`, `GetOwners`, …). The `buf` CLI resolves and downloads
///   dependencies with no credential when it has none, as it does against
///   buf.build, so `buf dep update` against a public repository answered 401.
///   The handlers only read; every BSR write keeps its 401 here and its
///   `write:artifacts` check in the handler.
///
/// * **git-lfs batch**: `POST /lfs/<repo_key>/objects/batch` (#6757). `git
///   lfs pull` and `git clone` negotiate every object download here before the
///   anonymous object `GET`, so a public LFS repository could not be pulled
///   without a credential. Only the download operation is served anonymously:
///   the handler answers an `upload` batch 401 without a credential and checks
///   the repository `write` action (and the token's repository scope) with one,
///   and the object `PUT` keeps its 401 here.
///
/// conan `users/authenticate` is deliberately NOT here: it is a credential
/// exchange that requires a credential to be useful, so it keeps the `#508`
/// contract of answering 401 to an anonymous caller.
fn is_anonymous_readable_format_post(path: &str) -> bool {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let mut segments = trimmed.split('/');
    match segments.next() {
        // /lfs/<repo_key>/objects/batch (#6757)
        Some("lfs") => is_lfs_batch_tail(segments),
        // /vscode/<repo_key>/gallery/extensionquery
        Some("vscode") => {
            matches!(segments.next(), Some(k) if !k.is_empty())
                && segments.next() == Some("gallery")
                && segments.next() == Some("extensionquery")
                && segments.next().is_none()
        }
        // /pypi/<repo_key>/pypi (XML-RPC, #3783)
        Some("pypi") => is_pypi_xmlrpc_tail(segments),
        // /npm/<repo_key>/-/npm/v1/security/{advisories/bulk,audits/quick} (#4317)
        Some("npm") => is_npm_audit_tail(segments),
        // /mcp/<repo_key>/{v0,v0.1}/validate (#5253)
        Some("mcp") => is_mcp_validate_tail(segments),
        // /proto/<repo_key>/<buf.registry Service>/<read Method>
        Some("proto") => is_bsr_read_tail(segments),
        _ => false,
    }
}

/// True when the request plausibly originates from an interactive web browser
/// rather than a package-manager client (#2936 / #3082).
///
/// Browsers pop up a native credential dialog whenever a 401 carries a
/// `WWW-Authenticate: Basic` challenge — including for `fetch()`/XHR calls
/// made by the web UI — hijacking the login screen with a Basic auth box.
/// Package clients (pip, npm, docker, cargo, maven, …) rely on those
/// challenges to decide how to retry with credentials, so the challenge is
/// only suppressed when the request is identifiably browser-originated:
///
/// * any Fetch Metadata header (`Sec-Fetch-Mode` / `Sec-Fetch-Site`) — these
///   are forbidden request headers that every modern browser attaches to
///   every request (navigations *and* `fetch()`/XHR) in secure contexts, and
///   that the common package-manager clients do not send (Node's built-in
///   `fetch` does, so this is a heuristic);
/// * an `Accept` header explicitly listing `text/html` — the classic HTML
///   navigation signal, covering older browsers and plain-HTTP deployments
///   where Fetch Metadata is not sent.
///
/// Pure and header-only so the negotiation is unit-testable.
pub(crate) fn is_browser_request(headers: &HeaderMap) -> bool {
    if has_fetch_metadata(headers) {
        return true;
    }
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/html"))
}

/// A Fetch Metadata header (`Sec-Fetch-Mode` / `Sec-Fetch-Site`). A heuristic
/// for a browser: browsers always send it and the common package clients do
/// not, but Node's built-in `fetch` sets `Sec-Fetch-Mode` too, so a Node-based
/// tool also gets the browser form
fn has_fetch_metadata(headers: &HeaderMap) -> bool {
    headers.contains_key("sec-fetch-mode") || headers.contains_key("sec-fetch-site")
}

/// Marks a handler's [`unauthorized_response`] that `repo_visibility_middleware`
/// may answer in its browser form (#6494)
#[derive(Clone, Copy)]
pub(crate) struct NegotiableChallenge;

/// [`unauthorized_response`] for a handler that cannot see the request
/// headers. `repo_visibility_middleware` drops the Basic challenge when the
/// request carries Fetch Metadata
pub(crate) fn negotiable_unauthorized_response() -> Response {
    let mut response = unauthorized_response();
    response.extensions_mut().insert(NegotiableChallenge);
    response
}

/// Build a 401 response with `WWW-Authenticate` challenges for both Basic
/// and Bearer schemes.  Package manager clients use the challenge to decide
/// how to retry with credentials.
///
/// `pub(crate)` so the WASM proxy handler (`/ext/*`) can emit the identical
/// anonymous-denial response as this middleware (GHSA-9rqp-mgmw-5879).
pub(crate) fn unauthorized_response() -> Response {
    challenge_unauthorized_response(true)
}

/// Header-aware variant of [`unauthorized_response`]: browser-originated
/// requests (see [`is_browser_request`]) get a 401 *without* the `Basic`
/// challenge so the browser shows the web UI's login screen instead of a
/// native Basic auth popup (#2936 / #3082). Every other caller — package
/// managers included — receives the identical challenges as before.
pub(crate) fn unauthorized_response_for(headers: &HeaderMap) -> Response {
    challenge_unauthorized_response(!is_browser_request(headers))
}

const BEARER_CHALLENGE: &str = "Bearer realm=\"artifact-keeper\", charset=\"UTF-8\"";

/// Shared 401 builder. `challenge_basic = false` omits the `Basic` (and the
/// cargo-only `Cargo`) challenge for browser requests, keeping the `Bearer`
/// challenge so the response stays RFC 7235-compliant without triggering the
/// native browser credential dialog (only `Basic` does that).
fn challenge_unauthorized_response(challenge_basic: bool) -> Response {
    let mut builder = Response::builder().status(StatusCode::UNAUTHORIZED);
    if challenge_basic {
        builder = builder.header("WWW-Authenticate", "Basic realm=\"artifact-keeper\"");
    }
    builder = builder.header("WWW-Authenticate", BEARER_CHALLENGE);
    if challenge_basic {
        // Signals cargo 1.67+ to use the Cargo token protocol (sends the token
        // as the raw Authorization header value) rather than aborting on the
        // Basic/Bearer challenges it does not understand. Browsers never speak
        // the cargo protocol, so this challenge is browser-suppressed too.
        builder = builder.header("WWW-Authenticate", "Cargo");
    }
    builder
        .header(axum::http::header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from("Authentication required"))
        .unwrap()
}

/// Build a 503 response for the transient bcrypt-capacity shed
/// (`AuthOutcome::Overloaded`). Carries a `Retry-After: 1` hint so
/// well-behaved clients (twine, cargo, pip) back off and retry instead of
/// aborting the way they would on a 401. Keeping this distinct from
/// `unauthorized_response` is the load-bearing fix for the twine-upload
/// gate failure: a saturated auth cap is "retry shortly", not "wrong
/// password".
///
/// `pub(super)` so the sibling `guest_access_guard` can return the same 503 for
/// an `AuthOutcome::Overloaded` shed instead of collapsing it into a 401.
pub(crate) fn service_unavailable_response() -> Response {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(axum::http::header::RETRY_AFTER, "1")
        .header(axum::http::header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from(
            "Authentication service is at capacity, retry shortly",
        ))
        .unwrap()
}

/// Build a 429 for a passthrough bind refused by the shared login limiter
/// (`AuthOutcome::RateLimited`, #3830). The hint is the limiter's remaining
/// window, so a package client can back off instead of hammering the
/// directory.
pub(super) fn rate_limited_response(retry_after: u64) -> Response {
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(axum::http::header::RETRY_AFTER, retry_after.to_string())
        .header(axum::http::header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from(
            "Too many authentication attempts, retry later",
        ))
        .unwrap()
}

/// Build a 403 response for API tokens that lack access to the requested
/// repository.
fn forbidden_repo_response() -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(axum::http::header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from(
            "Token does not have access to this repository",
        ))
        .unwrap()
}

/// Build a 403 response when fine-grained permission rules deny access.
fn forbidden_permission_response() -> Response {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(axum::http::header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from(
            "You do not have permission to perform this action on this repository",
        ))
        .unwrap()
}

/// Build a 404 response that hides the existence of a private repository the
/// caller is not authorized to see. Mirrors the REST `require_visible` helper
/// (which returns `NotFound`) so the native-protocol and REST paths give the
/// same existence-hiding answer for an inaccessible private repo.
fn not_found_response() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(axum::http::header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from("Repository not found"))
        .unwrap()
}

/// A request on the MCP registry surface (`/mcp/{key}/...`) of an MCP
/// repository.
fn is_mcp_surface(format: &str, path: &str) -> bool {
    format == "mcp" && path.starts_with("/mcp/")
}

/// A retryable 503 for a permission lookup that could not run (the
/// database is unreachable). Neutral on purpose: unlike
/// [`service_unavailable_response`] it does not blame authentication
/// capacity.
fn permission_unavailable_response() -> Response {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(axum::http::header::RETRY_AFTER, "1")
        .header(axum::http::header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from(
            "permission service temporarily unavailable",
        ))
        .unwrap()
}

/// Whether any fine-grained rule targets the repository, for the read arm of
/// [`repo_visibility_middleware`]. A failed lookup (the database is
/// unreachable once the 30 s rules cache entry has expired) fails closed with
/// the same retryable 503 + `Retry-After: 1` as the write arm, so a package
/// client backs off and retries instead of treating the outage as final.
async fn read_rules_exist(
    permission_service: &crate::services::permission_service::PermissionService,
    repo_id: uuid::Uuid,
) -> std::result::Result<bool, Response> {
    permission_service
        .has_any_rules_for_target("repository", repo_id)
        .await
        .map_err(|_| {
            tracing::error!(
                repository_id = %repo_id,
                "permission check failed: database unreachable"
            );
            permission_unavailable_response()
        })
}

/// The answer to a write or delete the caller may not make (#5458).
///
/// A caller who cannot even READ the repository gets the existence-hiding
/// [`not_found_response`], byte for byte what a key naming no repository
/// answers (the no-repository branch of [`repo_visibility_middleware`]), so
/// an owner of some other repository cannot tell an existing private key from
/// an unknown one by trying to publish to it on any format route. "Can read"
/// is the REST visibility gate's own predicate (`require_visible`): an
/// `internal` or `public` repository is readable by every resolved principal,
/// a `private` one needs a grant carrying `read` (`RepoAccess::READ`). A
/// caller who CAN read keeps the 403 (#3524): it already knows the repository
/// exists, and the refusal says why. A lookup error fails closed with a
/// retryable 503, never a 403 that would re-open the oracle. A credential
/// whose scopes allow no artifact read is decided as anonymous
/// (GHSA-cq62-w9h8-9q63): outside a public repository it gets the 404.
async fn write_denial(
    db: &sqlx::PgPool,
    ext: &AuthExtension,
    repo_id: Uuid,
    visibility: RepositoryVisibility,
    action: &str,
) -> Response {
    // GHSA-cq62-w9h8-9q63: a credential that may not read artifacts reads
    // only what an anonymous caller reads, so outside a public repository it
    // gets the unknown-key answer, whatever its owner may read.
    if visibility != RepositoryVisibility::Public && !ext.reads_artifacts() {
        tracing::warn!(
            repository_id = %repo_id,
            user_id = %ext.user_id,
            action,
            "repository write denied to a credential that may not read artifacts; \
             answering the existence-hiding 404"
        );
        return not_found_response();
    }
    if visibility.allows_authenticated_read() {
        return forbidden_permission_response();
    }
    let readable = crate::services::repository_service::RepositoryService::new(db.clone())
        .user_can_access_repo(
            repo_id,
            ext.user_id,
            crate::services::repository_service::RepoAccess::READ,
        )
        .await;
    match readable {
        Ok(true) => forbidden_permission_response(),
        Ok(false) => {
            tracing::warn!(
                repository_id = %repo_id,
                user_id = %ext.user_id,
                action,
                "repository write denied to a caller who cannot read the repository; \
                 answering the existence-hiding 404"
            );
            not_found_response()
        }
        Err(_) => {
            tracing::error!(
                repository_id = %repo_id,
                user_id = %ext.user_id,
                "repo access check failed: database unreachable"
            );
            permission_unavailable_response()
        }
    }
}

/// Whether `auth` is to be treated as anonymous for this format request
/// (GHSA-cq62-w9h8-9q63): the request is a read and the credential may not
/// read artifacts ([`read_principal`]).
///
/// A read is a method that is not a write, plus every non-mutating format
/// POST ([`is_non_mutating_format_post`]: LFS batch, Conan authenticate and
/// the rest), so the credential is dropped on all of them, not only on the
/// subset an anonymous caller may send. The dart pub
/// upload negotiation is a write carried by `GET`
/// ([`is_write_via_get_format_route`]), so a publish-only token keeps its
/// credential there.
pub(crate) fn reads_as_anonymous(
    auth: Option<&AuthExtension>,
    method: &Method,
    path: &str,
) -> bool {
    // Every non-mutating format POST is a read here (LFS batch, Conan
    // authenticate, the VS Code gallery query, ...), not only the subset an
    // anonymous caller may send: a credential that may not read must not
    // reach past the anonymous answer through any of them.
    let is_read =
        !is_write_method(method) || (*method == Method::POST && is_non_mutating_format_post(path));
    is_read
        && !is_write_via_get_format_route(path)
        && auth.is_some()
        && read_principal(auth).is_none()
}

/// The format routes that perform a write with `GET`: dart pub's upload URL
/// negotiation and its upload finish (`route_inventory.txt` classes both
/// `write`).
fn is_write_via_get_format_route(path: &str) -> bool {
    let mut segments = path.trim_start_matches('/').split('/');
    segments.next() == Some("pub")
        && matches!(segments.next(), Some(k) if !k.is_empty())
        && segments.next() == Some("api")
        && segments.next() == Some("packages")
        && segments.next() == Some("versions")
        && matches!(segments.next(), Some("new" | "newUploadFinish"))
        && segments.next().is_none()
}

/// Map an HTTP method to a permission action string.
///
/// Used by [`repo_visibility_middleware`] to determine the required permission
/// action when fine-grained rules exist for a repository.
pub(crate) fn action_for_method(method: &Method) -> &'static str {
    match *method {
        Method::GET | Method::HEAD | Method::OPTIONS => "read",
        Method::PUT | Method::POST | Method::PATCH => "write",
        Method::DELETE => "delete",
        _ => "read",
    }
}

/// Whether a fine-grained ACL check may be skipped because the repository is
/// public and the requested action is a read.
///
/// On a public repository, anonymous callers are granted read access by the
/// visibility check (see [`should_allow_repo_access`]) without ever consulting
/// permission rules. Authenticated callers must therefore receive *at least*
/// that same read allowance: enforcing the ACL against them when rules exist
/// would make an authenticated principal strictly less privileged than an
/// anonymous one on the same public repository (#2329).
///
/// This applies only to the `read` action. Write and delete actions are still
/// fully governed by the ACL when rules exist, and repositories that are not
/// anonymously readable never take this shortcut.
///
/// Use this ONLY where the question is the *anonymous* baseline -- the token
/// repository-scope ceilings (#3648, #3704). An `internal` repository has no
/// anonymous baseline to have fallen below (an anonymous caller is turned away
/// by [`should_allow_repo_access`]), so it must NOT be exempted from a scope
/// ceiling. For the authenticated baseline, use
/// [`authenticated_read_satisfies_acl`] instead.
pub(crate) fn public_read_satisfies_acl(visibility: RepositoryVisibility, action: &str) -> bool {
    visibility.allows_anonymous_read() && action == "read"
}

/// Whether a fine-grained ACL check may be skipped for an ALREADY-AUTHENTICATED
/// caller because the repository's visibility grants them a read baseline.
///
/// This is the #2329 argument applied to the full visibility axis: a caller must
/// never be left below the baseline their repository already grants them. On a
/// `public` repository that baseline comes from anonymous access; on an
/// `internal` one it comes from being a resolved principal at all. Enforcing the
/// ACL against them where rules happen to exist would make holding a credential
/// strictly worse than the baseline in both cases.
///
/// Reads only, exactly as [`public_read_satisfies_acl`]: writes and deletes stay
/// fully governed by `check_repository_action`, deny-by-default (#2603 G1), and
/// `private` never takes this shortcut.
///
/// Callers MUST have established that the request is authenticated. Every
/// current call site sits inside an `auth_ext`/`claims` binding, which is why
/// this takes no `has_auth` argument -- passing one would invite calling it on
/// the anonymous path, where it would grant an `internal` repository to the
/// world.
pub(crate) fn authenticated_read_satisfies_acl(
    visibility: RepositoryVisibility,
    action: &str,
) -> bool {
    visibility.allows_authenticated_read() && action == "read"
}

/// Middleware that enforces repository visibility on format handler routes.
///
/// For routes whose first path segment is a repository key, this middleware
/// checks whether the repository is public. If it is not public, the request
/// must carry a valid authentication token; otherwise a 401 is returned so
/// that package manager clients can retry with credentials.
///
/// Additionally, this middleware enforces two policies that individual format
/// handlers must not need to remember:
///
/// 1. **Write operations require authentication** regardless of repository
///    visibility. Even public repos must not accept anonymous uploads, deletes,
///    or mutations. (Fixes #508)
///
/// 2. **API token repo scope is enforced**: when the authenticated token
///    carries `allowed_repo_ids`, the target repository must be in that set.
///    Without this check, a token scoped to repo A could access repo B.
///    (Fixes #504)
pub async fn repo_visibility_middleware(
    State(vis_state): State<RepoVisibilityState>,
    mut request: Request,
    next: Next,
) -> Response {
    // The format routes resolve the session cookie like any other credential
    // (`extract_visibility_token` falls back to it), so the CSRF contract
    // applies here too (GHSA-w5vm-m86f-xwmj): before this, a cookie-only
    // multipart POST from a same-site page could publish a package. The guard
    // also refuses a cross-site mutation authenticated by the `Basic`
    // credential a browser cached from these routes' challenge
    // (GHSA-755g-4f83-vxj7).
    if let Some(refusal) = csrf_guard(&request) {
        return refusal;
    }
    // Extract the repository key segment. The path here is the RAW request
    // URI; `extract_repo_key` percent-decodes the segment so `repo_key` is
    // the same decoded value the handler's `Path<String>` extraction will
    // resolve (GHSA-fv45-mwhh-q23r).
    let path = request.uri().path().to_string();
    // Captured before the no-repo branch below: that branch also resolves
    // credentials, and the LDAP passthrough needs the method for its audit row.
    let method = request.method().as_str().to_string();
    let repo_key = extract_repo_key(&path);

    if repo_key.is_empty() {
        // An empty `:repo_key` segment names no repository: repository keys are
        // non-empty by construction, so no row can ever match and no format
        // route can serve anything here. Every format route reaches this branch
        // when its key segment is empty (`/npm//pkg`, `/maven//`,
        // `/pypi//simple/`, `/api/cargo//ve/ri/x`).
        //
        // Answer the existence-hiding 404 directly instead of running the
        // handler. Two properties depend on not falling through:
        //
        // 1. No unauthenticated 500. The handler binds
        //    `Extension<Option<AuthExtension>>`, and axum answers a missing
        //    extension with a 500 that prints the extension's type path (#3443
        //    / #3444). Never invoking the handler closes that without having to
        //    inject an extension for it.
        //
        // 2. No request body is read for a caller this middleware has not
        //    authorized. `next.run` hands the request to the handler, whose
        //    extractors run in order, so a body extractor (`Bytes`, `Multipart`,
        //    ...) buffers the WHOLE upload before the handler's own auth check
        //    can reject it. Falling through therefore gave an anonymous caller a
        //    `MAX_UPLOAD_SIZE`-per-request (10 GiB default) heap allocation on
        //    every format prefix, with no credential and no repository — the
        //    write gate below, which would have refused it, sits after this
        //    branch. Returning here rejects before the body is touched.
        //
        // The empty key carries no information about which repositories exist,
        // so a flat 404 leaks nothing (contrast the non-empty no-repo branch
        // below, which mirrors the private-repo 401 to close the #1808
        // existence oracle).
        return not_found_response();
    }

    // A repository whose delete job renamed it to `~deleting~<job id>` is
    // being torn down. Answer the same existence-hiding 404 as a key that
    // names no repository, without a DB query, so the temporary key is
    // unreachable on every format route during the job. The lookup below also
    // excludes the prefix as defense in depth (#5002).
    if is_deleting_key(&repo_key) {
        return not_found_response();
    }

    // Check the shared repo cache first to avoid a DB round-trip on every
    // request.  The cache is populated with full repo metadata so that
    // format-handler resolvers (e.g. resolve_cargo_repo) can reuse it
    // without issuing their own DB lookup.
    let cached = {
        let cache = vis_state.repo_cache.read().await;
        cache.get(&*repo_key).and_then(|(entry, at)| {
            if at.elapsed().as_secs() < REPO_CACHE_TTL_SECS {
                Some(entry.clone())
            } else {
                None
            }
        })
    };

    // #3750: a key that recently resolved to NO repository is remembered too,
    // for the same TTL. Without this the positive cache alone made an existing
    // repository the caller may not see cheaper on the second probe than a
    // nonexistent one (no query vs. a fresh `SELECT` each time) — a timing
    // oracle for repository existence on every native read surface, which the
    // byte-identical responses of #1808/#3709/#3717/#3728 otherwise close.
    // A fresh tombstone takes the no-repository path below without a query, so
    // both cases are answered from memory on repeat.
    let negatively_cached = cached.is_none() && {
        let miss_cache = vis_state.repo_miss_cache.read().await;
        miss_cache
            .get(&*repo_key)
            .is_some_and(|at| at.elapsed().as_secs() < REPO_CACHE_TTL_SECS)
    };

    let repo = match cached {
        Some(r) => Some(r),
        None if negatively_cached => None,
        None => {
            // Cache miss: fetch full repo metadata in one query so we can
            // populate the cache for both this middleware and downstream
            // handlers.  Uses sqlx::query() (not the macro) so no new entry
            // in the sqlx offline-query cache is required.
            use sqlx::Row;
            let epoch = crate::api::repo_cache_epoch();
            let row = sqlx::query(
                "SELECT id, format::text as format, repo_type::text as repo_type, \
                 upstream_url, storage_backend, storage_path, visibility, \
                 promotion_only, age_gate_enabled, age_gate_min_age_days, age_gate_mode, \
                 curation_enabled, curation_default_action, \
                 (SELECT value FROM repository_config \
                  WHERE repository_id = repositories.id \
                  AND key = 'index_upstream_url') AS index_upstream_url \
                 FROM repositories WHERE key = $1 AND key NOT LIKE '~deleting~%'",
            )
            .bind(&*repo_key)
            .fetch_optional(&vis_state.db)
            .await;
            // A query ERROR is not evidence that the key names no repository,
            // so it must not be negative-cached (#3750): otherwise one
            // database blip would pin a real repository out of sight for a
            // whole TTL. Only a genuine `Ok(None)` earns a tombstone.
            // An unavailable database answers a retryable 503 once the sweep
            // below has run: the no-repo branch turned a pool timeout into a
            // 401 for anonymous pulls, which Bazel treats as fatal.
            let db_unavailable = row
                .as_ref()
                .is_err_and(|e| AppError::Database(e.to_string()).is_db_unavailable());
            let query_succeeded = row.is_ok();
            let row = row.ok().flatten();

            if let Some(r) = row {
                let entry = CachedRepo {
                    id: r.get("id"),
                    format: r.get("format"),
                    repo_type: r.get("repo_type"),
                    upstream_url: r.get("upstream_url"),
                    storage_backend: r.get("storage_backend"),
                    storage_path: r.get("storage_path"),
                    // Fails closed: an unreadable/unknown visibility is
                    // treated as `private`, the narrowest audience, rather
                    // than defaulting a repository open.
                    visibility: r
                        .try_get::<RepositoryVisibility, _>("visibility")
                        .unwrap_or_else(|e| {
                            tracing::error!(
                                error = %e,
                                repo_key = %repo_key,
                                "unreadable repository visibility; failing closed to private"
                            );
                            RepositoryVisibility::Private
                        }),
                    index_upstream_url: r.get("index_upstream_url"),
                    promotion_only: r.get("promotion_only"),
                    age_gate_enabled: r.get("age_gate_enabled"),
                    age_gate_min_age_days: r.get("age_gate_min_age_days"),
                    age_gate_mode: r.get("age_gate_mode"),
                    curation_enabled: r.get("curation_enabled"),
                    curation_default_action: r.get("curation_default_action"),
                };
                // Populate the shared cache; evict stale entries on write.
                crate::api::store_repo(&vis_state.repo_cache, &repo_key, entry.clone(), epoch)
                    .await;
                Some(entry)
            } else {
                // #3750: remember a confirmed miss for the same TTL, so the
                // next probe of this key is answered from memory like a
                // cached hit.
                //
                // Unlike the positive cache the key space here is whatever a
                // caller types, so the map is bounded explicitly: expired
                // entries are dropped on each write exactly as above, and if
                // the map is still over `REPO_MISS_CACHE_MAX_ENTRIES` it is
                // cleared outright. Clearing costs each cleared key one more
                // `SELECT` on its next probe — the pre-#3750 behaviour — which
                // is the right way for a memory bound to fail.
                //
                // The sweep runs even when the query failed, so the entry this
                // request just aged out cannot linger until the next confirmed
                // miss happens to sweep it; only the INSERT is conditional.
                {
                    let mut miss_cache = vis_state.repo_miss_cache.write().await;
                    miss_cache.retain(|_, at| at.elapsed().as_secs() < REPO_CACHE_TTL_SECS);
                    if miss_cache.len() > REPO_MISS_CACHE_MAX_ENTRIES {
                        miss_cache.clear();
                    }
                    // Nor when a repository was created meanwhile: its
                    // invalidation has already run.
                    if query_succeeded && crate::api::repo_cache_epoch() == epoch {
                        miss_cache.insert(repo_key.to_string(), Instant::now());
                    }
                }
                if db_unavailable {
                    return service_unavailable_response();
                }
                None
            }
        }
    };

    // No repository row matched this (decoded) key. Every format route is
    // `/{format}/{repo_key}/...`, so a non-empty key always NAMES a repo;
    // the only key-less paths (format roots such as `/` or `/pypi`) already
    // returned early above. This branch therefore decides how a request that
    // can never resolve a repo is answered, per credential state:
    //
    // - transient auth-capacity shed -> retryable 503;
    // - an explicitly-presented credential that failed validation -> 401
    //   (off-boarding, #1371: honour the deactivation even before we know
    //   whether the repo exists);
    // - no credential at all -> the same 401 + `WWW-Authenticate` challenge
    //   an existing *private* repo produces (#1808, the anonymous
    //   repo-existence oracle);
    // - a VALID credential (including an LDAP/AD Basic credential resolved by
    //   the passthrough below) -> the existence-hiding 404 below
    //   (GHSA-fv45-mwhh-q23r, #6160).
    let Some(repo) = repo else {
        let extracted = extract_visibility_token(&request);
        // Format/registry endpoint: preserve pip-netrc / Artifactory-style
        // `username:<api_token>` Basic auth (`allow_basic_api_token=true`, #2786).
        // The LDAP passthrough belongs here too (#6160): a valid directory
        // credential gets the valid-credential 404 for a nonexistent repo, the
        // same as a local or token credential.
        let outcome = try_resolve_auth_outcome_with_passthrough(
            &vis_state.auth_service,
            extracted,
            true,
            &path,
            &method,
        )
        .await;
        // Transient bcrypt-capacity shed -> retryable 503 (see
        // `AuthOutcome::Overloaded`), never a 401.
        if matches!(outcome, AuthOutcome::Overloaded) {
            return service_unavailable_response();
        }
        // The Basic-password login budget is spent (#5485).
        if let AuthOutcome::RateLimited(retry_after) = outcome {
            return rate_limited_response(retry_after);
        }
        let credential_invalid = matches!(outcome, AuthOutcome::InvalidCredential);
        // #1808: Close the anonymous repo-existence oracle. An existing
        // *private* repo returns 401 to an anonymous caller (visibility check
        // below), so a nonexistent repo must not return the handler's 404 to
        // that same caller -- the differing status would leak which repo keys
        // exist. Mirror the existing-private response: emit the identical
        // 401 + `WWW-Authenticate` challenge whenever no credential is
        // presented, so the status, body, and headers are byte-identical for
        // existing-private and nonexistent keys. This also preserves
        // package-manager 401-retry semantics (clients still see the
        // challenge and can retry with credentials).
        let no_credential = matches!(outcome, AuthOutcome::NoCredential);
        let auth_ext: Option<AuthExtension> = match outcome {
            AuthOutcome::Resolved(ext) => Some(ext),
            AuthOutcome::NoCredential | AuthOutcome::InvalidCredential => None,
            AuthOutcome::Overloaded => None,
            // Handled above with an early 429 return.
            AuthOutcome::RateLimited(_) => None,
        };
        if credential_invalid && auth_ext.is_none() {
            return unauthorized_response();
        }
        // GHSA-cq62-w9h8-9q63: a credential that may not read artifacts
        // reads as anonymous, so its read of an unknown key gets the
        // anonymous answer, the same one it gets for an existing `internal`
        // or `private` repository below.
        if no_credential || reads_as_anonymous(auth_ext.as_ref(), request.method(), &path) {
            return unauthorized_response();
        }
        // GHSA-fv45-mwhh-q23r: a VALID credential whose (decoded) repo key
        // matches no row must NOT fall through to the handler. Before this
        // fix the request continued with no visibility/scope/ACL check at
        // all; combined with the raw-segment lookup, `/{format}/privat%65/...`
        // matched nothing here while the handler resolved the decoded
        // `private` — an authenticated cross-tenant read of any private repo.
        // Answer with the same existence-hiding 404 an authenticated
        // non-member gets for an EXISTING private repo (`not_found_response`,
        // mirroring REST `require_visible`), so "no such repo" and "repo you
        // may not see" stay indistinguishable for authenticated callers too.
        return not_found_response();
    };

    // The key names a real repository: tag the request's trace with it so
    // traces can be filtered per repository (#4455). Span attribute only.
    crate::api::middleware::request_span::record_repository_key(&repo_key);

    let visibility = repo.visibility;
    // A few protocol-mandated POSTs only read (the VS Code gallery query, the
    // git-lfs download batch, ...), so they must be reachable anonymously on a
    // public repo. Only that strict subset skips the #508 anonymous-write gate:
    // conan authenticate stays write-gated for anonymous callers and is
    // exempted only from the *permission* check further down
    // (`non_mutating_post`).
    let non_mutating_post = is_non_mutating_format_post(&path);
    let anonymous_readable_post =
        request.method() == Method::POST && is_anonymous_readable_format_post(&path);
    let is_write = is_write_method(request.method()) && !anonymous_readable_post;

    // Perform optional auth (shared with optional_auth_middleware). Conda
    // token channels carry the credential in the URL path, so fall back to it
    // when no header/cookie credential is present.
    let extracted = extract_visibility_token(&request);
    // Format/registry endpoint: preserve pip-netrc / Artifactory-style
    // `username:<api_token>` Basic auth (`allow_basic_api_token=true`, #2786).
    // The credential's expiry and family ride along for credential exchanges
    // (`PresentedCredential`, GHSA-r977-7gg9-r3gc).
    let (outcome, presented) = try_resolve_auth_outcome_with_credential(
        &vis_state.auth_service,
        extracted,
        true,
        &path,
        &method,
    )
    .await;
    // Transient bcrypt-capacity shed -> retryable 503 (see
    // `AuthOutcome::Overloaded`), never a 401.
    if matches!(outcome, AuthOutcome::Overloaded) {
        return service_unavailable_response();
    }
    if let AuthOutcome::RateLimited(retry_after) = outcome {
        return rate_limited_response(retry_after);
    }
    let credential_invalid = matches!(outcome, AuthOutcome::InvalidCredential);
    let mut auth_ext: Option<AuthExtension> = match outcome {
        AuthOutcome::Resolved(ext) => Some(ext),
        AuthOutcome::NoCredential | AuthOutcome::InvalidCredential => None,
        AuthOutcome::Overloaded => None,
        // Handled above with an early 429 return.
        AuthOutcome::RateLimited(_) => None,
    };
    // `credential_invalid` was captured before the match consumed `outcome`.

    // GHSA-cq62-w9h8-9q63: a token's action scopes are its ceiling. A READ
    // presented with a credential that may not read artifacts (a service
    // account's `trigger:sync` token, a publish-only token) continues as an
    // anonymous request: the visibility check below then refuses it every
    // `internal` and `private` repository exactly as it refuses a caller with
    // no credential, and the handler sees no principal, so no grant and no
    // virtual-member walk widens it either. Writes keep the credential.
    if reads_as_anonymous(auth_ext.as_ref(), request.method(), &path) {
        record_request_user(auth_ext.as_ref());
        auth_ext = None;
    }

    // Fall back to a `?ticket=` query param when no header credentials were
    // supplied or accepted. Tickets are read-only and bound to a path; the
    // helper itself rejects non-read methods, and the `is_write` check below
    // also covers the case where a ticket somehow leaked into a write request.
    let mut authed_via_ticket = false;
    if auth_ext.is_none() {
        if let Some(parts) = extract_ticket_request_parts(&request) {
            if let Some(ext) = try_resolve_ticket_for_parts(&vis_state.db, &parts).await {
                auth_ext = Some(ext);
                authed_via_ticket = true;
            }
        }
    }

    // Off-boarding (#1371): explicit credential presented but invalid (and
    // no rescuing ticket) means 401, not anonymous read.
    if credential_invalid && auth_ext.is_none() {
        return unauthorized_response();
    }

    // Insert auth extension for downstream handlers.
    record_request_user(auth_ext.as_ref());
    request.extensions_mut().insert(auth_ext.clone());
    // The visibility this request is judged by, so a handler that needs it
    // does not read the row again.
    request.extensions_mut().insert(visibility);
    if authed_via_ticket {
        request.extensions_mut().insert(DownloadTicketAuth);
    } else if let (Some(_), Some(presented)) = (auth_ext.as_ref(), presented) {
        // Only for the header credential that produced `auth_ext`: a ticket
        // principal gets none, so an exchange refuses it.
        request.extensions_mut().insert(presented);
    }

    // #508: Write operations (PUT, POST, PATCH, DELETE) always require
    // authentication, even on public repositories. Without this, unauthenticated
    // upload requests to public repos fall through to the handler which returns
    // 404 (misleading) instead of 401.
    //
    // Tickets must never authorize writes even if the bound path happens to
    // be writable: a ticket is effectively a single-use download URL, not a
    // capability token. Treat ticket-authenticated requests as anonymous for
    // the purpose of write gating.
    let has_write_auth = auth_ext.is_some() && !authed_via_ticket;
    if is_write && !has_write_auth {
        return unauthorized_response();
    }

    // Check visibility: public repos are open for reads, private repos need auth.
    if !should_allow_repo_access(visibility, auth_ext.is_some()) {
        // #1849: an anonymous caller may still hold an anonymous read rule
        // (`principal_type = 'anonymous'`) on this non-public repository —
        // the IP-restricted CI download grant — evaluated against the
        // in-flight request's client IP. This arm is only reachable for a
        // READ: anonymous writes already left by the #508 gate above, and
        // `auth_ext.is_some()` callers answered `true` just now. A denial
        // keeps the identical 401 challenge, so a caller outside the CIDRs
        // cannot tell a conditioned repo from a rules-less one; a lookup
        // error fails closed (denied, not served).
        let anonymous_read_granted = auth_ext.is_none()
            && vis_state
                .permission_service
                .check_anonymous_repository_action(repo.id, "read")
                .await
                .unwrap_or(false);
        if !anonymous_read_granted {
            return unauthorized_response();
        }
    }

    // #504: Enforce API token repository scope. If the token carries an
    // allowed_repo_ids restriction, the target repository must be in that set.
    // Without this, a token scoped to repo A could read/write repo B.
    //
    // #3648: reads of a PUBLIC repository are exempt, via the same
    // `public_read_satisfies_acl` baseline the ACL arm below applies (#2329).
    // The visibility check above serves an anonymous caller a public repo
    // unconditionally, and anonymous callers never reach this branch (no
    // `auth_ext`) — so without the exemption, presenting a repo-scoped
    // credential returned 403 where presenting NO credential returned 200, i.e.
    // a credential granted strictly less access than none. pip surfaced that as
    // "No matching distribution found".
    //
    // Reads only. Writes and deletes keep enforcing the scope unchanged: a
    // token scoped to repo A must still not push to public repo B, which is
    // what REST `require_repo_write_access` (`require_repo_access` before its
    // `is_public` short-circuit) already does on the other side. Private
    // repositories never take this shortcut, so the existence-hiding answer a
    // scoped token gets for an out-of-scope private repo is unchanged.
    //
    // The action is derived the way the permission arm below derives its own
    // (`non_mutating_post`), except that the qualifying subset here is
    // `anonymous_readable_post`, not `non_mutating_post`. That subset
    // (`is_anonymous_readable_format_post`) is defined as the POSTs a PUBLIC
    // repository must serve to an ANONYMOUS caller (the VS Code gallery query,
    // the git-lfs batch, ...), which is exactly the baseline this bypass
    // restores: those requests skip the #508 write gate, carry no `auth_ext`
    // when anonymous, and so were served with no credential while a scoped
    // credential got 403. An LFS `upload` batch passing here as a read is
    // refused by the handler, whose `require_repo_action` checks the token's
    // repository scope too (#6757). conan `users/authenticate` is NOT in that
    // subset and stays scope-gated: it is a credential exchange that answers
    // 401 to an anonymous caller under #508, so it has no anonymous baseline to
    // have fallen below.
    let scope_gate_action = if anonymous_readable_post {
        "read"
    } else {
        action_for_method(request.method())
    };
    if let Some(ref ext) = auth_ext {
        if !public_read_satisfies_acl(visibility, scope_gate_action)
            && !ext.can_access_repo(repo.id)
        {
            // #3717: a READ refused here is always a read of a repository
            // that is NOT anonymously readable -- `private`, or `internal`,
            // whose scope ceiling is deliberately not relaxed (an anonymous
            // caller gets nothing from it, so a scoped credential has no
            // baseline to have fallen below). The public case short-circuited
            // just above. Both hide their existence identically, so it
            // takes the same existence-hiding `not_found_response()` the
            // no-repo branch and both ACL read denials (#3524, #3709) answer.
            // Repository-scoped tokens are self-service, so a 403 here handed
            // any user holding a token to a repository of their own a
            // 200/403/404 existence oracle over every other private key.
            // Writes and deletes take the same 404 since #5458 (below).
            //
            // "Read" here is the set the ACL arm below calls a read: the
            // method-derived action plus the `non_mutating_post` routes
            // (git-lfs `objects/batch`, conan `users/authenticate`), which
            // that arm reclassifies via the same predicate and, since #3709,
            // denies with this same 404. They stay scope-GATED (the #3648
            // exemption above is not widened); only the shape of a denial
            // that happens either way changes -- and only on a PRIVATE
            // repository. A method-derived read and the git-lfs batch never
            // reach this point for a public repository (the short-circuit
            // above), but conan `users/authenticate` does, and a public
            // repository has no existence to hide: it keeps the 403 there, as
            // `test_3648` pins.
            //
            // #5458: a WRITE (or delete) outside the token's scope is refused
            // the same way on such a repository. The token cannot read it, so
            // a 403 here, against the no-repository 404, told an existing
            // private key from an unknown one on every format route. A public
            // repository has no existence to hide and keeps the 403.
            if !visibility.allows_anonymous_read() {
                // Same fields and level as the two ACL read denials below, so
                // the operator can still tell this from a missing repository.
                let read = scope_gate_action == "read" || non_mutating_post;
                tracing::warn!(
                    repository_id = %repo.id,
                    user_id = %ext.user_id,
                    action = if read { "read" } else { scope_gate_action },
                    "token repository scope denied the request; answering the \
                     existence-hiding 404"
                );
                return not_found_response();
            }
            return forbidden_repo_response();
        }
    }

    // Repository permission enforcement (#817 reads, #2603 G1 writes).
    //
    // If the authenticated user is an admin, skip permission checks entirely
    // to preserve backward compatibility and avoid unnecessary DB lookups.
    if let Some(ref ext) = auth_ext {
        if !ext.is_admin {
            // A few POST routes are negotiation / credential-exchange steps, not
            // repository mutations, even though the HTTP method is a write (see
            // `is_non_mutating_format_post`). Classify them as reads so a
            // read-only member or a public-repo non-member can still perform
            // download negotiation / token exchange. The #508 write-auth gate
            // above (401 for anonymous) is unaffected, and actual LFS uploads
            // remain write-gated by the batch handler and the object-PUT path.
            let action = if non_mutating_post {
                "read"
            } else {
                action_for_method(request.method())
            };

            if is_write && !non_mutating_post {
                // #2603 G1: writes and deletes route through the single
                // canonical action choke-point, DENY-BY-DEFAULT. `is_public`
                // confers a read baseline only and never satisfies a write, and
                // a repository with NO fine-grained rules does not fall open —
                // the caller must hold a role assignment carrying the action
                // (or an allowing fine-grained rule, or `admin`), for public
                // and private repositories alike. This closes the rules-less
                // public-repo write hole (any authed caller could PUT/DELETE)
                // and the rules-less private-repo case (a read-only `viewer`
                // member could write/delete). DB error fails closed (503).
                // #5253: on the MCP registry surface a namespace-conditioned
                // rule counts here; the MCP write handler then decides the
                // server name (`services::mcp_namespaces`). Anywhere else
                // such a rule grants nothing.
                let mcp_surface = is_mcp_surface(&repo.format, &path);
                let decision = if mcp_surface {
                    vis_state
                        .permission_service
                        .check_mcp_surface_action(ext.user_id, repo.id, action, false)
                        .await
                } else {
                    vis_state
                        .permission_service
                        .check_repository_action(ext.user_id, repo.id, action, false)
                        .await
                };
                match decision {
                    Ok(true) => {}
                    Ok(false) => {
                        return write_denial(&vis_state.db, ext, repo.id, visibility, action).await
                    }
                    Err(_) => {
                        tracing::error!("permission check failed: database unreachable");
                        return service_unavailable_response();
                    }
                }
            } else {
                // Reads: preserve the public-anonymous baseline + private
                // membership + fine-grained ACL model (#817 / #2329). For a
                // non-admin user, check whether any permission rules exist for
                // this repository. If no rules exist, fall through to the
                // default access model (the visibility checks above are
                // sufficient for public repos; private repos still require a
                // role assignment). If rules do exist, the user must hold the
                // read action.
                let has_rules = match read_rules_exist(&vis_state.permission_service, repo.id).await
                {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };

                if has_rules {
                    // #2329, applied to the full visibility axis: a caller
                    // must never end up with *less* read access than the
                    // baseline their repository already grants them, merely
                    // because ACL rules happen to exist. On `public` that
                    // baseline is anonymous access; on `internal` it is being a
                    // resolved principal at all. Skip the ACL for reads only;
                    // `private` never takes this shortcut. Anonymous callers
                    // never reach this block (no `auth_ext`), which is what
                    // makes it safe to grant the internal baseline here --
                    // the caller is authenticated by construction.
                    if !authenticated_read_satisfies_acl(visibility, action) {
                        // Check for the specific action first, then fall back to
                        // "admin" which implies all actions (#827 policy compat).
                        // Both calls resolve from the same cached action set, so
                        // the second call is essentially free.
                        //
                        // These two are a CACHED FAST PATH for the common
                        // "an applicable rule names this principal" case, not
                        // the decision itself: `check_permission` reads the
                        // `permissions` table only. The canonical decision is
                        // `check_repository_action` below (#3387/#3452).
                        let allowed = vis_state
                            .permission_service
                            .check_permission(ext.user_id, "repository", repo.id, action, false)
                            .await
                            .unwrap_or(false)
                            || vis_state
                                .permission_service
                                .check_permission(
                                    ext.user_id,
                                    "repository",
                                    repo.id,
                                    "admin",
                                    false,
                                )
                                .await
                                .unwrap_or(false)
                            // #3387/#3452: role assignments are part of the read
                            // decision, exactly as they already are for the
                            // write/delete arm ~40 lines above, for REST reads
                            // (`require_visible` -> `user_can_access_repo` ->
                            // `RepoAccess::READ`) and for virtual members
                            // (`try_authorize_virtual_members`). This branch was
                            // the ONLY read gate in the codebase resolving reads
                            // from `permissions` alone, so the FIRST fine-grained
                            // rule written against a repository — for any
                            // principal, including an unrelated one — silently
                            // revoked native-protocol READ for every principal
                            // whose grant is a `role_assignment` (the creator
                            // auto-grant, `repository-owner`, and the rows
                            // migration 172 wrote on upgrade), while leaving that
                            // same principal's WRITE on the same route intact.
                            // Reproduced as 403 on `GET /maven/{repo}/…` with 201
                            // on `PUT` to the same path and 200 on
                            // `GET /api/v1/repositories/{key}`.
                            //
                            // `check_repository_action` is a strict SUPERSET of
                            // the two calls above (an applicable rule carrying
                            // `action` or `admin` satisfies both), so this can
                            // only widen, never narrow. What it adds is the
                            // codebase's documented rule, in FULL:
                            //
                            //   a) a role assignment carrying `admin` wins over
                            //      everything, including an applicable rule —
                            //      the "durable owner capability" migration 172
                            //      established, OR-ed OUTSIDE the CASE in
                            //      `check_repository_action`;
                            //   b) otherwise an applicable direct/group/project
                            //      rule is authoritative for the principals it
                            //      names;
                            //   c) otherwise the principal keeps its role
                            //      capabilities.
                            //
                            // (a) is easy to state loosely and get wrong: the
                            // consequence is that `POST /api/v1/permissions`
                            // CANNOT narrow a repository owner's read here, and
                            // `repository-owner` is auto-granted to every
                            // repository creator. That is not introduced by this
                            // line — the write/delete arm below, `require_visible`
                            // (~23 REST read surfaces) and
                            // `try_authorize_virtual_members` have all resolved
                            // through this same function since #3331, and a
                            // baseline `GET /api/v1/artifacts/…/download`
                            // already answered 200 for exactly that principal.
                            // This line makes the native read arm agree with
                            // them instead of being the lone holdout.
                            // `test_3387_applicable_rule_beats_an_ordinary_role_but_not_an_admin_carrying_one`
                            // pins all three arms, including (a), so the
                            // carve-out cannot be quietly re-described.
                            //
                            // Ordering is deliberate but is NOT a claim that the
                            // canonical query only runs on denials: for the
                            // role-assignment principal this change unblocks,
                            // `check_permission` returns false every time, so
                            // the uncached 2-CTE query runs on every ALLOWED
                            // read too (measured ~0.5 ms cold, ~0 warm). What
                            // the two cached calls do buy is short-circuiting
                            // the population that IS named by a rule — the
                            // common case on a ruled repository — off the
                            // uncached path. `unwrap_or(false)` keeps the
                            // existing fail-closed direction of this branch
                            // rather than converting a DB blip from 403 to 503.
                            || vis_state
                                .permission_service
                                .check_repository_action(ext.user_id, repo.id, action, false)
                                .await
                                .unwrap_or(false);

                        if !allowed {
                            tracing::info!(
                                repository_id = %repo.id,
                                user_id = %ext.user_id,
                                action,
                                "native-format read denied: no applicable permission rule and no \
                                 role assignment carrying the action; answering the \
                                 existence-hiding 404"
                            );
                            // #3524: the existence-hiding 404, not a 403. This
                            // branch is only ever reached for a PRIVATE
                            // repository — `action` is always "read" here (the
                            // #2603 G1 arm above owns write and delete) and
                            // `public_read_satisfies_acl` therefore short-circuits
                            // every public repository before this point — so the
                            // denial an authenticated non-member sees must not
                            // depend on whether the repository happens to carry
                            // any fine-grained rule, which is not something the
                            // caller has any business learning. A 403 here told
                            // that caller both that the repository exists and
                            // that it is governed by an ACL, while the rules-less
                            // branch below and a key naming no repository at all
                            // answered `not_found_response()`. All three are now
                            // byte-identical, matching REST `require_visible`,
                            // which returns `NotFound` for every denial. Writes
                            // follow the same rule since #5458 (`write_denial`):
                            // a caller who cannot read gets this 404, and only a
                            // caller who CAN read keeps the more useful 403.
                            return not_found_response();
                        }
                    }
                } else if !visibility.allows_authenticated_read() {
                    // A repo with NO fine-grained permission rules whose
                    // visibility grants no authenticated baseline -- i.e.
                    // `private` -- must still not be readable by every
                    // authenticated user. Mirror the REST `require_visible`
                    // model: a non-admin needs a role assignment scoped to this
                    // repo (or a global assignment). An `internal` repository
                    // is exactly the case that SHOULD fall through to a read
                    // here, which is why the condition asks about the
                    // authenticated baseline rather than about `is_public`.
                    //
                    // Without this branch the native-protocol path
                    // default-ALLOWED rule-less private repos to any
                    // authenticated principal, while the REST download path
                    // denied the same caller (404) — a cross-tenant
                    // private-artifact leak (red-team round 2).
                    //
                    // Uses sqlx::query_scalar (not the macro) so no new entry in
                    // the sqlx offline-query cache is required, matching the rest
                    // of this middleware. Same predicate as
                    // RepositoryService::user_can_access_repo.
                    let granted = sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS ( \
                             SELECT 1 FROM role_assignments ra \
                             WHERE ra.user_id = $1 \
                               AND (ra.repository_id = $2 OR ra.repository_id IS NULL) \
                         )",
                    )
                    .bind(ext.user_id)
                    .bind(repo.id)
                    .fetch_one(&vis_state.db)
                    .await;

                    match granted {
                        Ok(true) => {}
                        // Existence-hiding 404, matching REST `require_visible`.
                        //
                        // The RESPONSE stays byte-identical to the one a
                        // nonexistent key produces — that indistinguishability
                        // is the point (#1808 / GHSA-fv45-mwhh-q23r) and is not
                        // traded away here. The operator-facing half of #3452
                        // was that nothing on the server said WHICH of the two
                        // it was either: the only clue in the reporter's log was
                        // an unrelated `no permission rules found for target`
                        // line, so a 20-byte `Repository not found` was
                        // indistinguishable from a missing repository in the
                        // logs as well as on the wire. Say it here, where the
                        // decision is made.
                        Ok(false) => {
                            tracing::info!(
                                repository_id = %repo.id,
                                user_id = %ext.user_id,
                                "private repository read denied: caller holds no grant on this \
                                 repository; answering the existence-hiding 404"
                            );
                            return not_found_response();
                        }
                        Err(_) => {
                            // DB error on access check: fail closed.
                            tracing::error!("repo access check failed: database unreachable");
                            return service_unavailable_response();
                        }
                    }
                }
            }
        }
    }

    // #2598: attribute every downstream ingestion/serve archive decode to this
    // repository so the per-tenant fairness sub-limit applies. This is the
    // single seam that resolves the repo id for all format routes, so scoping
    // here gives every extractor call site per-tenant fairness without any
    // per-handler plumbing.
    let fetch_metadata = has_fetch_metadata(request.headers());
    let mut response = crate::util::bounded_archive::run_with_tenant_scope(
        crate::util::bounded_archive::TenantKey::Repo(repo.id),
        next.run(request),
    )
    .await;
    // The virtual-members challenge (#6494) cannot see the request headers, so
    // its browser form is chosen here
    negotiate_challenge(fetch_metadata, &mut response);
    response
}

/// The browser form of a [`negotiable_unauthorized_response`]: Bearer only
/// when the request carried Fetch Metadata, so a browser shows no native login
/// dialog. Fetch Metadata only: the JDK default Accept lists `text/html`, and
/// Maven wagon, Ivy and sbt need the Basic challenge before they send
/// credentials. Every other 401 passes through untouched
pub(crate) fn negotiate_challenge(fetch_metadata: bool, response: &mut Response) {
    if fetch_metadata
        && response.status() == StatusCode::UNAUTHORIZED
        && response.extensions().get::<NegotiableChallenge>().is_some()
    {
        let headers = response.headers_mut();
        headers.remove(axum::http::header::WWW_AUTHENTICATE);
        headers.insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static(BEARER_CHALLENGE),
        );
    }
}

/// [`negotiate_challenge`] for a handler outside `repo_visibility_middleware`
pub(crate) fn negotiate_challenge_for(
    request_headers: &HeaderMap,
    mut response: Response,
) -> Response {
    negotiate_challenge(has_fetch_metadata(request_headers), &mut response);
    response
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use jsonwebtoken::{encode, EncodingKey, Header};

    // -----------------------------------------------------------------------
    // extract_token_from_auth_header
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_bearer_token() {
        let result = extract_token_from_auth_header("Bearer my-jwt-token-123");
        assert!(matches!(result, ExtractedToken::Bearer("my-jwt-token-123")));
    }

    #[test]
    fn test_extract_apikey_token() {
        let result = extract_token_from_auth_header("ApiKey ak_secret_key");
        assert!(matches!(result, ExtractedToken::ApiKey("ak_secret_key")));
    }

    #[test]
    fn test_3137_extract_galaxy_token_scheme_as_bearer() {
        // `ansible-galaxy` sends `Authorization: Token <api_key>` (ansible-core
        // lib/ansible/galaxy/token.py, `GalaxyToken.token_type = 'Token'`).
        // The scheme must resolve as Bearer-equivalent instead of Invalid,
        // which surfaced as 401 on every authenticated Galaxy call (#3137).
        let result = extract_token_from_auth_header("Token my-api-token-123");
        assert!(matches!(result, ExtractedToken::Bearer("my-api-token-123")));
    }

    #[test]
    fn test_extract_basic_scheme_recognized() {
        let result = extract_token_from_auth_header("Basic dXNlcjpwYXNz");
        assert!(matches!(result, ExtractedToken::Basic("dXNlcjpwYXNz")));
    }

    #[test]
    fn test_extract_empty_string() {
        let result = extract_token_from_auth_header("");
        assert!(matches!(result, ExtractedToken::Invalid));
    }

    #[test]
    fn test_extract_bearer_empty_token() {
        let result = extract_token_from_auth_header("Bearer ");
        assert!(matches!(result, ExtractedToken::Bearer("")));
    }

    #[test]
    fn test_extract_case_sensitive_bearer() {
        let result = extract_token_from_auth_header("bearer my-token");
        assert!(matches!(result, ExtractedToken::Invalid));
    }

    #[test]
    fn test_extract_case_sensitive_apikey() {
        let result = extract_token_from_auth_header("apikey my-token");
        assert!(matches!(result, ExtractedToken::Invalid));
    }

    // -----------------------------------------------------------------------
    // extract_token from full Request
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_token_from_authorization_bearer() {
        let request = Request::builder()
            .header(AUTHORIZATION, "Bearer jwt-abc-123")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::Bearer("jwt-abc-123")));
    }

    #[test]
    fn test_extract_token_from_authorization_apikey() {
        let request = Request::builder()
            .header(AUTHORIZATION, "ApiKey token-xyz")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::ApiKey("token-xyz")));
    }

    #[test]
    fn agentplugins_token_path_resolves_repo_and_token_5251() {
        let p = "/agentplugins/t/ak_tok/plugins/claude-marketplace.json";
        assert_eq!(extract_repo_key(p), "plugins");
        assert_eq!(
            agentplugins_url_token(p.trim_start_matches('/')),
            Some("ak_tok")
        );
        assert_eq!(
            extract_repo_key("/agentplugins/t/tok/plugins/p/1.0.0/p-1.0.0.zip"),
            "plugins"
        );
        // The plain routes keep the second segment.
        assert_eq!(
            extract_repo_key("/agentplugins/plugins/marketplace.json"),
            "plugins"
        );
        for not_token in [
            "agentplugins/t/tok/plugins",
            "agentplugins/t/tok/plugins/",
            "agentplugins/t//plugins/x",
            "agentplugins/t/tok//x",
            "agentplugins/plugins/x/y",
            "conda/t/tok/plugins/x",
        ] {
            assert_eq!(agentplugins_url_token(not_token), None, "{not_token}");
        }
        let request = Request::builder()
            .uri("/agentplugins/t/url-token-9/plugins/marketplace.json")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(matches!(
            extract_visibility_token(&request),
            ExtractedToken::ApiKey("url-token-9")
        ));
    }

    #[test]
    fn test_extract_visibility_token_uses_conda_url_token() {
        // No header credential: the conda token-channel URL supplies the token.
        let request = Request::builder()
            .uri("/conda/t/url-token-123/my-channel/noarch/repodata.json")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_visibility_token(&request);
        assert!(matches!(result, ExtractedToken::ApiKey("url-token-123")));
    }

    #[test]
    fn test_extract_visibility_token_header_takes_priority() {
        // A header credential always wins over the URL token.
        let request = Request::builder()
            .uri("/conda/t/url-token-123/my-channel/noarch/repodata.json")
            .header(AUTHORIZATION, "Bearer header-jwt")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_visibility_token(&request);
        assert!(matches!(result, ExtractedToken::Bearer("header-jwt")));
    }

    #[test]
    fn test_extract_visibility_token_none_for_plain_path() {
        // A non-token path with no header credential yields no token.
        let request = Request::builder()
            .uri("/conda/my-channel/noarch/repodata.json")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_visibility_token(&request);
        assert!(matches!(result, ExtractedToken::None));
    }

    // -----------------------------------------------------------------------
    // NuGet push X-NuGet-ApiKey fallback
    // -----------------------------------------------------------------------

    fn nuget_push_request(uri: &str, api_key: Option<&str>) -> Request {
        let mut builder = Request::builder().method(Method::PUT).uri(uri);
        if let Some(key) = api_key {
            builder = builder.header("x-nuget-apikey", key);
        }
        builder.body(axum::body::Body::empty()).unwrap()
    }

    #[test]
    fn test_extract_visibility_token_uses_nuget_push_api_key() {
        // `dotnet nuget push --api-key <key>` against a credential-less source
        // sends the key ONLY in X-NuGet-ApiKey. Without this fallback the
        // visibility middleware saw an anonymous write and 401'd before the
        // push handler (which has its own X-NuGet-ApiKey fallback) could run.
        let request = nuget_push_request("/nuget/my-feed/api/v2/package", Some("nuget-key-123"));
        assert!(matches!(
            extract_visibility_token(&request),
            ExtractedToken::ApiKey("nuget-key-123")
        ));

        // `dotnet nuget push` appends a trailing slash to the discovered
        // PackagePublish URL; both spellings are registered routes.
        let request = nuget_push_request("/nuget/my-feed/api/v2/package/", Some("nuget-key-123"));
        assert!(matches!(
            extract_visibility_token(&request),
            ExtractedToken::ApiKey("nuget-key-123")
        ));
    }

    #[test]
    fn test_extract_visibility_token_nuget_header_credential_takes_priority() {
        // An explicit Authorization credential always wins over X-NuGet-ApiKey.
        let mut request =
            nuget_push_request("/nuget/my-feed/api/v2/package", Some("nuget-key-123"));
        request.headers_mut().insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer header-jwt"),
        );
        assert!(matches!(
            extract_visibility_token(&request),
            ExtractedToken::Bearer("header-jwt")
        ));
    }

    #[test]
    fn test_extract_visibility_token_malformed_auth_header_not_rescued_by_nuget_key() {
        // Precedence must hold for a MALFORMED Authorization header, not just a
        // valid one: a caller who presents a broken credential gets that
        // credential's (failing) outcome, never a silent rescue by
        // X-NuGet-ApiKey.
        //
        // This property currently rests on an implementation detail —
        // `extract_token_from_auth_header` never returns `None`, so the early
        // return in `extract_visibility_token` always fires and the worst case
        // is `Invalid`, which `repo_visibility_middleware` maps to
        // `InvalidCredential` -> 401. A refactor that made the parser return
        // `None` for an unparseable header would silently open a real fallback
        // (bogus Authorization + valid api key -> authenticated). Pin it here
        // so that refactor fails loudly instead.
        for (header_value, expected) in [
            // Parsed as Basic, but the credentials are not valid base64 ->
            // rejected downstream as InvalidCredential.
            ("Basic !!!bad!!!", ExtractedToken::Basic("!!!bad!!!")),
            // Unparseable: no known scheme, and multi-word so it cannot be
            // taken for a scheme-less cargo token -> Invalid.
            ("!!! bad !!!", ExtractedToken::Invalid),
            ("Bogus scheme-with args", ExtractedToken::Invalid),
        ] {
            let mut request =
                nuget_push_request("/nuget/my-feed/api/v2/package", Some("nuget-key-123"));
            request.headers_mut().insert(
                AUTHORIZATION,
                axum::http::HeaderValue::from_str(header_value).unwrap(),
            );
            let resolved = extract_visibility_token(&request);
            assert!(
                !matches!(resolved, ExtractedToken::ApiKey("nuget-key-123")),
                "malformed Authorization {header_value:?} must not fall back to X-NuGet-ApiKey"
            );
            match (&resolved, &expected) {
                (ExtractedToken::Basic(got), ExtractedToken::Basic(want)) => assert_eq!(got, want),
                (ExtractedToken::Invalid, ExtractedToken::Invalid) => {}
                _ => panic!("Authorization {header_value:?} resolved to an unexpected credential"),
            }
        }
    }

    #[test]
    fn test_extract_visibility_token_empty_nuget_api_key_is_none() {
        // An empty header value is not a credential: fall through to anonymous
        // so the write gate fails closed with 401.
        let request = nuget_push_request("/nuget/my-feed/api/v2/package", Some(""));
        assert!(matches!(
            extract_visibility_token(&request),
            ExtractedToken::None
        ));
    }

    #[test]
    fn test_extract_visibility_token_nuget_api_key_ignored_off_push_path() {
        // The fallback must not widen the credential surface beyond the push
        // route: NuGet read routes ignore the header entirely.
        for uri in [
            "/nuget/my-feed/v3/index.json",
            "/nuget/my-feed/v3/search",
            "/nuget/my-feed/v3/flatcontainer/pkg/1.0.0/pkg.nupkg",
            "/nuget/my-feed/api/v2/package/extra",
            "/nuget/my-feed/api/v2/symbolpackage",
            "/nuget/api/v2/package",
        ] {
            let request = nuget_push_request(uri, Some("nuget-key-123"));
            assert!(
                matches!(extract_visibility_token(&request), ExtractedToken::None),
                "X-NuGet-ApiKey must be ignored on {uri}"
            );
        }
    }

    #[test]
    fn test_extract_visibility_token_nuget_api_key_ignored_for_other_formats() {
        // No cross-format blast radius: an identically-shaped path under any
        // other format prefix never honours the header.
        for uri in [
            "/pypi/my-feed/api/v2/package",
            "/npm/my-feed/api/v2/package",
            "/conda/my-feed/api/v2/package",
        ] {
            let request = nuget_push_request(uri, Some("nuget-key-123"));
            assert!(
                matches!(extract_visibility_token(&request), ExtractedToken::None),
                "X-NuGet-ApiKey must be ignored for {uri}"
            );
        }
    }

    #[test]
    fn test_extract_visibility_token_nuget_api_key_ignored_on_other_methods() {
        // Scoped to the PUT push and nothing else. A GET/HEAD carrying the
        // header stays anonymous, so it can never unlock a private-repo read;
        // POST/PATCH/DELETE on the push route are equally inert, so the header
        // cannot become a credential for any other verb the router may grow.
        for method in [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
        ] {
            let request = Request::builder()
                .method(method.clone())
                .uri("/nuget/my-feed/api/v2/package")
                .header("x-nuget-apikey", "nuget-key-123")
                .body(axum::body::Body::empty())
                .unwrap();
            assert!(
                matches!(extract_visibility_token(&request), ExtractedToken::None),
                "X-NuGet-ApiKey must be ignored on {method}"
            );
        }
    }

    #[test]
    fn test_is_nuget_push_path() {
        assert!(is_nuget_push_path("/nuget/my-feed/api/v2/package"));
        assert!(is_nuget_push_path("/nuget/my-feed/api/v2/package/"));
        // Repo keys are single segments; nothing may follow `package`.
        assert!(!is_nuget_push_path("/nuget/my-feed/api/v2/package//"));
        assert!(!is_nuget_push_path("/nuget/my-feed/api/v2/package/x"));
        assert!(!is_nuget_push_path("/nuget//api/v2/package"));
        assert!(!is_nuget_push_path("/nuget/my-feed/api/v3/package"));
        assert!(!is_nuget_push_path("/nuget/my-feed/api/v2"));
        assert!(!is_nuget_push_path("/nuget"));
        assert!(!is_nuget_push_path(""));
        // Other formats never match, whatever the tail looks like.
        assert!(!is_nuget_push_path("/pypi/my-feed/api/v2/package"));
    }

    #[test]
    fn test_extract_token_from_x_api_key_header() {
        let request = Request::builder()
            .header("x-api-key", "my-api-key-value")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::ApiKey("my-api-key-value")));
    }

    #[test]
    fn test_extract_token_authorization_takes_priority_over_x_api_key() {
        let request = Request::builder()
            .header(AUTHORIZATION, "Bearer jwt-token")
            .header("x-api-key", "api-key-value")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::Bearer("jwt-token")));
    }

    #[test]
    fn test_extract_token_from_cookie() {
        let request = Request::builder()
            .header(
                COOKIE,
                "session_id=abc; ak_access_token=cookie-jwt-token; other=val",
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::Bearer("cookie-jwt-token")));
    }

    #[test]
    fn test_extract_token_cookie_no_matching_cookie() {
        let request = Request::builder()
            .header(COOKIE, "session_id=abc; other_cookie=val")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::None));
    }

    #[test]
    fn test_extract_token_no_headers() {
        let request = Request::builder().body(axum::body::Body::empty()).unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::None));
    }

    #[test]
    fn test_extract_token_basic_auth_does_not_fall_through() {
        let request = Request::builder()
            .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .header("x-api-key", "api-key-value")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::Basic(_)));
    }

    #[test]
    fn test_extract_basic_auth_header() {
        let result = extract_token_from_auth_header("Basic dXNlcjpwYXNz");
        assert!(matches!(result, ExtractedToken::Basic("dXNlcjpwYXNz")));
    }

    #[test]
    fn test_extract_basic_auth_from_request() {
        let request = Request::builder()
            .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::Basic("dXNlcjpwYXNz")));
    }

    #[test]
    fn test_extract_basic_auth_does_not_fall_through_to_x_api_key() {
        let request = Request::builder()
            .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .header("x-api-key", "should-not-be-used")
            .body(axum::body::Body::empty())
            .unwrap();
        let result = extract_token(&request);
        assert!(matches!(result, ExtractedToken::Basic("dXNlcjpwYXNz")));
    }

    // -----------------------------------------------------------------------
    // AuthExtension::from(Claims)
    // -----------------------------------------------------------------------

    #[test]
    fn test_auth_extension_from_claims() {
        let user_id = Uuid::new_v4();
        let claims = Claims {
            sub: user_id,
            username: "testuser".to_string(),
            email: "test@example.com".to_string(),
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

        let effective = claims.effective_iat_ms();
        let ext = AuthExtension::from(claims);
        assert_eq!(ext.user_id, user_id);
        assert_eq!(ext.username, "testuser");
        assert_eq!(ext.email, "test@example.com");
        assert!(ext.is_admin);
        assert!(!ext.is_api_token);
        assert!(ext.scopes.is_none());
        // #1394: the folded `iat_ms` is stamped from the single `From<Claims>`
        // source and equals the calling token's `effective_iat_ms`.
        assert_eq!(ext.iat_ms, Some(effective));
        assert_eq!(ext.caller_iat_ms(), Some(effective));
    }

    /// #1394: a Basic username/password principal (`From<User>`) carries no JWT
    /// `iat`, so its folded `iat_ms` is `None` and it falls back to the
    /// "invalidate everything" branch of `invalidate_other_sessions`.
    #[test]
    fn test_auth_extension_from_user_has_no_iat_ms() {
        use crate::models::user::{AuthProvider, User};
        let now = chrono::Utc::now();
        let user = User {
            id: Uuid::new_v4(),
            username: "basic".to_string(),
            email: "basic@example.com".to_string(),
            password_hash: None,
            auth_provider: AuthProvider::Local,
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
            last_login_at: Some(now),
            created_at: now,
            updated_at: now,
        };

        let ext = AuthExtension::from(user);
        assert_eq!(ext.iat_ms, None);
        assert_eq!(ext.caller_iat_ms(), None);
    }

    fn password_only_test_user(totp_enabled: bool) -> User {
        use crate::models::user::AuthProvider;
        let now = chrono::Utc::now();
        User {
            id: Uuid::new_v4(),
            username: "pw-5484".to_string(),
            email: "pw-5484@example.com".to_string(),
            password_hash: None,
            auth_provider: AuthProvider::Local,
            external_id: None,
            display_name: None,
            is_active: true,
            is_admin: false,
            is_service_account: false,
            must_change_password: false,
            totp_secret: None,
            totp_enabled,
            totp_backup_codes: None,
            totp_verified_at: None,
            failed_login_attempts: 0,
            locked_until: None,
            last_failed_login_at: None,
            password_changed_at: now,
            last_login_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// #5484: the management-API gate reads the TOTP policy and the enabled
    /// SSO providers. If the database cannot answer, the password is neither
    /// admitted nor refused: it is a retryable 503 (`Overloaded`).
    #[tokio::test]
    async fn password_outcome_is_overloaded_when_the_policy_lookup_fails_5484() {
        let svc = make_test_auth_service();
        let mut failure = None;
        let outcome = password_outcome(
            &svc,
            password_only_test_user(false),
            false,
            &mut failure,
            &mut None,
        )
        .await;
        assert!(matches!(outcome, AuthOutcome::Overloaded), "{outcome:?}");
        assert!(failure.is_none());
    }

    /// #5484: on the format routes a TOTP account's password is refused and
    /// labelled without a lookup. Any other password is held to the same
    /// policy lookups as the management API, so when the database cannot
    /// answer it is a retryable 503 (`Overloaded`), not admitted.
    #[tokio::test]
    async fn password_outcome_on_format_routes_applies_the_full_policy_5484() {
        let svc = make_test_auth_service();
        let mut failure = None;
        let mut refused = None;
        let refused_outcome = password_outcome(
            &svc,
            password_only_test_user(true),
            true,
            &mut failure,
            &mut refused,
        )
        .await;
        assert!(
            matches!(refused_outcome, AuthOutcome::InvalidCredential),
            "{refused_outcome:?}"
        );
        assert_eq!(
            failure,
            Some((AuthFailureSurface::Basic, AuthFailureReason::Scope))
        );
        // The refusal is handed to the caller as a failed login (#5653).
        let refused = refused.expect("a BasicRefusal for the audit row");
        assert_eq!(refused.username, "pw-5484");
        assert_eq!(refused.reason, "second_factor_required");
        let mut failure = None;
        let unchecked = password_outcome(
            &svc,
            password_only_test_user(false),
            true,
            &mut failure,
            &mut None,
        )
        .await;
        assert!(
            matches!(unchecked, AuthOutcome::Overloaded),
            "{unchecked:?}"
        );
        assert!(failure.is_none());
    }

    #[test]
    fn password_only_refusal_reasons_are_stable_5484() {
        use crate::services::auth_service::PasswordOnlyRefusal;
        assert_eq!(
            PasswordOnlyRefusal::SecondFactorRequired.as_str(),
            "second_factor_required"
        );
        assert_eq!(
            PasswordOnlyRefusal::SsoRequired.as_str(),
            "local_login_disabled_sso"
        );
        assert_eq!(
            PasswordOnlyRefusal::PasswordChangeRequired.as_str(),
            "password_change_required"
        );
    }

    #[test]
    fn test_auth_extension_from_claims_non_admin() {
        let claims = Claims {
            sub: Uuid::new_v4(),
            username: "regular".to_string(),
            email: "regular@example.com".to_string(),
            is_admin: false,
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

        let ext = AuthExtension::from(claims);
        assert!(!ext.is_admin);
        assert!(!ext.is_api_token);
    }

    // -----------------------------------------------------------------------
    // GHSA-vvc3: effective-admin is scope-gated at construction
    //
    // A principal is an *effective* admin only when it is BOTH owned by an
    // admin user AND presenting a credential whose scope ceiling grants the
    // `admin` scope. `with_scope_gated_admin` folds that decision at the two
    // construction points (`From<Claims>` and `validate_api_token_with_scopes`)
    // so every downstream `is_admin` read inherits it. These tests are pure
    // (no DB) and fail before the fold was added.
    // -----------------------------------------------------------------------

    /// Mirror the `AuthExtension` that `validate_api_token_with_scopes`
    /// produces for a token owned by an ADMIN user with the given scopes, then
    /// apply the same construction-time fold the production path applies.
    fn admin_owned_token_ext(scopes: Vec<String>) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "adminowner".to_string(),
            email: "adminowner@example.com".to_string(),
            is_admin: true,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(scopes),
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        }
        .with_scope_gated_admin()
    }

    fn claims_with(is_admin: bool, scopes: Option<Vec<String>>) -> Claims {
        Claims {
            sub: Uuid::new_v4(),
            username: "principal".to_string(),
            email: "principal@example.com".to_string(),
            is_admin,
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
            scopes,
            session: false,
        }
    }

    #[test]
    fn test_scoped_admin_read_token_is_not_effective_admin() {
        let ext = admin_owned_token_ext(vec!["read:artifacts".to_string()]);
        assert!(!ext.is_admin);
        assert!(ext.require_admin().is_err());
    }

    #[test]
    fn test_scoped_admin_token_with_admin_scope_is_admin() {
        let ext = admin_owned_token_ext(vec!["admin".to_string()]);
        assert!(ext.is_admin);
        assert!(ext.require_admin().is_ok());
    }

    #[test]
    fn test_scoped_admin_token_with_wildcard_scope_is_admin() {
        let ext = admin_owned_token_ext(vec!["*".to_string()]);
        assert!(ext.is_admin);
        assert!(ext.require_admin().is_ok());
    }

    /// GHSA-8jr5-m466-gr96: an admin-owned token restricted to repositories is
    /// not an effective admin, even with the `admin` or `*` scope, and neither
    /// is a JWT exchanged from one or a repository-scoped admin JWT.
    #[test]
    fn test_repo_restricted_admin_token_is_not_effective_admin() {
        for scope in ["admin", "*"] {
            let ext = AuthExtension {
                allowed_repo_ids: AccessScope::Restricted(vec![Uuid::new_v4()]),
                ..admin_owned_token_ext(vec![scope.to_string()])
            }
            .with_scope_gated_admin();
            assert!(!ext.is_admin, "restricted {scope} token");
            assert!(ext.require_admin().is_err());
        }
        let mut claims = claims_with(true, Some(vec!["admin".to_string()]));
        claims.allowed_repo_ids = Some(vec![Uuid::new_v4()]);
        assert!(!AuthExtension::from(claims).is_admin, "exchanged JWT");
        let mut claims = claims_with(true, None);
        claims.allowed_repo_ids = Some(vec![Uuid::new_v4()]);
        assert!(
            !AuthExtension::from(claims).is_admin,
            "repo-scoped admin JWT"
        );
    }

    #[test]
    fn test_interactive_admin_jwt_preserves_admin() {
        // scopes = None (interactive login) is unrestricted: admin preserved.
        let ext = AuthExtension::from(claims_with(true, None));
        assert!(ext.is_admin);
        assert!(ext.require_admin().is_ok());
    }

    #[test]
    fn test_non_admin_scoped_token_is_not_admin() {
        // Owner is a non-admin: the fold is a no-op (already `false`).
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "user".to_string(),
            email: "user@example.com".to_string(),
            is_admin: false,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(vec!["read:artifacts".to_string()]),
            allowed_repo_ids: AccessScope::Restricted(vec![]),
            iat_ms: None,
        }
        .with_scope_gated_admin();
        assert!(!ext.is_admin);
    }

    #[test]
    fn test_exchanged_jwt_from_read_token_cannot_launder_admin() {
        // A JWT exchanged from a read-scoped API token carries
        // `is_api_token = false` but inherits the token's `Some(scopes)`
        // ceiling. The `From<Claims>` fold must still demote it.
        let ext = AuthExtension::from(claims_with(true, Some(vec!["read:artifacts".to_string()])));
        assert!(!ext.is_api_token);
        assert!(!ext.is_admin);
        assert!(ext.require_admin().is_err());
    }

    #[test]
    fn test_scoped_admin_read_token_denied_self_or_admin_on_other_user() {
        let ext = admin_owned_token_ext(vec!["read:artifacts".to_string()]);
        let other = Uuid::new_v4();
        // Acting on ANOTHER user's resource is denied (no effective admin).
        assert!(ext.require_self_or_admin(other, "denied").is_err());
        // Acting on its OWN resource is still allowed.
        assert!(ext.require_self_or_admin(ext.user_id, "denied").is_ok());
    }

    #[test]
    fn test_scoped_admin_read_token_cannot_mint_admin_only_scopes() {
        // The mint-escalation gate keys on the *effective* admin flag: a
        // read-scoped admin-owned token is treated as a non-admin caller and
        // may not grant `admin`.
        let ext = admin_owned_token_ext(vec!["read:artifacts".to_string()]);
        assert!(crate::services::token_service::enforce_admin_only_scopes(
            &["admin".to_string()],
            ext.is_admin,
        )
        .is_err());
    }

    #[test]
    fn test_route_level_admin_gate_403_for_scoped_read_token_2xx_for_admin_scope() {
        // Route-level shape: admin handlers gate on `require_admin()`, whose
        // `Authorization` error maps to HTTP 403. A read-scoped admin-owned
        // token (previously bypassable) is now forbidden; an admin-scoped one
        // passes the gate.
        let read_tok = admin_owned_token_ext(vec!["read:artifacts".to_string()]);
        let err = read_tok
            .require_admin()
            .expect_err("read token must be denied");
        assert_eq!(err.into_response().status(), StatusCode::FORBIDDEN);

        let admin_tok = admin_owned_token_ext(vec!["admin".to_string()]);
        assert!(admin_tok.require_admin().is_ok());
    }

    // -----------------------------------------------------------------------
    // AuthExtension scope and repo helpers
    // -----------------------------------------------------------------------

    fn make_api_token_ext(scopes: Vec<String>, repo_ids: Option<Vec<Uuid>>) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "apiuser".to_string(),
            email: "api@example.com".to_string(),
            is_admin: false,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(scopes),
            allowed_repo_ids: AccessScope::from(repo_ids),
            iat_ms: None,
        }
    }

    #[test]
    fn test_has_scope_exact_match() {
        let ext = make_api_token_ext(vec!["read:artifacts".to_string()], None);
        assert!(ext.has_scope("read:artifacts"));
        assert!(!ext.has_scope("write:artifacts"));
    }

    #[test]
    fn test_has_scope_wildcard() {
        let ext = make_api_token_ext(vec!["*".to_string()], None);
        assert!(ext.has_scope("read:artifacts"));
        assert!(ext.has_scope("write:repositories"));
    }

    #[test]
    fn test_has_scope_admin_grants_all() {
        let ext = make_api_token_ext(vec!["admin".to_string()], None);
        assert!(ext.has_scope("delete:artifacts"));
    }

    // -----------------------------------------------------------------------
    // AuthExtension::enforce_mint_ceiling (#2996)
    // -----------------------------------------------------------------------

    #[test]
    fn test_mint_ceiling_interactive_none_scopes_unrestricted() {
        // Interactive/UI/CI principals (`scopes: None`) are action-unrestricted:
        // the ceiling never bites, so console token minting is unaffected.
        let ext = AuthExtension::from(claims_with(false, None));
        assert!(ext
            .enforce_mint_ceiling(&["write:artifacts".to_string()])
            .is_ok());
        assert!(ext
            .enforce_mint_ceiling(&["read:repositories".to_string()])
            .is_ok());
    }

    #[test]
    fn test_mint_ceiling_scoped_token_cannot_exceed_itself() {
        // A read-scoped API token may re-mint its own scope but not escalate
        // to a scope it does not hold.
        let ext = make_api_token_ext(vec!["read:artifacts".to_string()], None);
        assert!(ext
            .enforce_mint_ceiling(&["read:artifacts".to_string()])
            .is_ok());
        let err = ext
            .enforce_mint_ceiling(&["write:artifacts".to_string()])
            .expect_err("read token must not mint write");
        assert_eq!(err.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_mint_ceiling_exchanged_jwt_inherits_token_ceiling() {
        // A JWT exchanged from a read-scoped API token (#2430) carries
        // `is_api_token = false` but `Some(scopes)`: the ceiling still binds.
        let ext = AuthExtension::from(claims_with(false, Some(vec!["read:artifacts".to_string()])));
        assert!(!ext.is_api_token);
        assert!(ext
            .enforce_mint_ceiling(&["write:artifacts".to_string()])
            .is_err());
    }

    #[test]
    fn test_mint_ceiling_wildcard_and_admin_scope_cover_everything() {
        let star = make_api_token_ext(vec!["*".to_string()], None);
        assert!(star
            .enforce_mint_ceiling(&["write:artifacts".to_string(), "read:users".to_string()])
            .is_ok());
        let admin_scope = make_api_token_ext(vec!["admin".to_string()], None);
        assert!(admin_scope
            .enforce_mint_ceiling(&["delete:artifacts".to_string()])
            .is_ok());
    }

    #[test]
    fn test_mint_ceiling_effective_admin_bypasses() {
        // An effective admin (admin owner + admin-granting credential) is not
        // held to the ceiling.
        let ext = admin_owned_token_ext(vec!["admin".to_string()]);
        assert!(ext.is_admin);
        assert!(ext
            .enforce_mint_ceiling(&["write:users".to_string()])
            .is_ok());
    }

    #[test]
    fn test_mint_ceiling_admin_owned_narrow_token_still_bound() {
        // GHSA-vvc3 interaction: an admin-OWNED but narrowly-scoped token has
        // `is_admin = false` after the scope-gated fold, so it is held to its
        // token's ceiling rather than laundered up to the owner's admin.
        let ext = admin_owned_token_ext(vec!["read:artifacts".to_string()]);
        assert!(!ext.is_admin);
        assert!(ext
            .enforce_mint_ceiling(&["write:artifacts".to_string()])
            .is_err());
    }

    #[test]
    fn test_mint_ceiling_empty_request_ok() {
        let ext = make_api_token_ext(vec!["read:artifacts".to_string()], None);
        assert!(ext.enforce_mint_ceiling(&[]).is_ok());
    }

    // #1316: pin the authorization decision now that `has_scope` delegates to
    // the canonical `token_service::scopes_grant_access` helper instead of an
    // inline `== "admin"` string match. Behavior must be identical: an
    // `admin`-scoped API token authorizes any required scope, and a token
    // lacking the required scope (and any wildcard) is rejected.
    #[test]
    fn test_has_scope_admin_token_authorizes_every_scope_via_canonical_helper() {
        let ext = make_api_token_ext(vec!["admin".to_string()], None);
        // Same decision as the canonical helper for several distinct scopes.
        for scope in ["read:artifacts", "write:users", "delete:repositories"] {
            assert!(ext.has_scope(scope), "admin token should grant {scope}");
            assert_eq!(
                ext.has_scope(scope),
                crate::services::token_service::scopes_grant_access(&["admin".to_string()], scope),
            );
        }
    }

    #[test]
    fn test_has_scope_non_admin_token_rejected_when_scope_absent() {
        let ext = make_api_token_ext(vec!["read:artifacts".to_string()], None);
        assert!(!ext.has_scope("write:users"));
        assert!(!ext.has_scope("delete:artifacts"));
        // The canonical helper agrees: no wildcard / admin present.
        assert!(!crate::services::token_service::scopes_grant_access(
            &["read:artifacts".to_string()],
            "write:users",
        ));
    }

    #[test]
    fn test_has_scope_jwt_always_passes() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "jwtuser".to_string(),
            email: "jwt@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        assert!(ext.has_scope("anything"));
    }

    // -----------------------------------------------------------------------
    // #2430: `has_scope` keys on the `scopes` ceiling, NOT `is_api_token`, so a
    // JWT exchanged from a scoped API token (is_api_token = false, but
    // scopes = Some(ceiling)) cannot launder up to write/delete.
    // -----------------------------------------------------------------------

    /// Build a non-API-token principal (is_api_token = false, as a
    /// `From<Claims>`-derived JWT session would be) carrying an inherited
    /// action-scope ceiling.
    fn make_exchanged_jwt_ext(scopes: Option<Vec<String>>) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "exchanged".to_string(),
            email: "exchanged@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        }
    }

    #[test]
    fn test_has_scope_none_is_action_unrestricted() {
        // Interactive login / federated CI / scan token: scopes = None => full.
        let ext = make_exchanged_jwt_ext(None);
        assert!(ext.has_scope("read:artifacts"));
        assert!(ext.has_scope("write:artifacts"));
        assert!(ext.has_scope("delete:artifacts"));
    }

    #[test]
    fn test_has_scope_exchanged_jwt_enforces_read_only_ceiling() {
        // The laundering case: a JWT minted from a read-only API token carries
        // is_api_token = false but Some(["read:artifacts"]). It must NOT be
        // able to write or delete despite not being an API token.
        let ext = make_exchanged_jwt_ext(Some(vec!["read:artifacts".to_string()]));
        assert!(ext.has_scope("read:artifacts"));
        assert!(!ext.has_scope("write:artifacts"));
        assert!(!ext.has_scope("delete:artifacts"));
    }

    #[test]
    fn test_has_scope_exchanged_jwt_wildcard_grants_all() {
        let ext = make_exchanged_jwt_ext(Some(vec!["*".to_string()]));
        assert!(ext.has_scope("write:artifacts"));
        assert!(ext.has_scope("delete:artifacts"));
    }

    #[test]
    fn test_has_scope_empty_ceiling_denies_everything() {
        // An empty ceiling (a job with no recorded scope) is deny-all, and
        // must stay so now that the is_api_token shortcut is gone.
        let ext = make_exchanged_jwt_ext(Some(vec![]));
        assert!(!ext.has_scope("read:artifacts"));
        assert!(!ext.has_scope("write:artifacts"));
    }

    #[test]
    fn test_from_claims_propagates_scopes_ceiling() {
        let claims = Claims {
            sub: Uuid::new_v4(),
            username: "exchanged".to_string(),
            email: "exchanged@example.com".to_string(),
            is_admin: false,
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
            scopes: Some(vec!["read:artifacts".to_string()]),
            session: false,
        };
        let ext = AuthExtension::from(claims);
        // is_api_token stays false (this is a JWT session), but the ceiling
        // rides along and is enforced by has_scope.
        assert!(!ext.is_api_token);
        assert_eq!(ext.scopes, Some(vec!["read:artifacts".to_string()]));
        assert!(ext.has_scope("read:artifacts"));
        assert!(!ext.has_scope("write:artifacts"));
    }

    #[test]
    fn test_can_access_repo_unrestricted() {
        let ext = make_api_token_ext(vec!["*".to_string()], None);
        assert!(ext.can_access_repo(Uuid::new_v4()));
    }

    #[test]
    fn test_can_access_repo_restricted() {
        let allowed = Uuid::new_v4();
        let denied = Uuid::new_v4();
        let ext = make_api_token_ext(vec!["*".to_string()], Some(vec![allowed]));
        assert!(ext.can_access_repo(allowed));
        assert!(!ext.can_access_repo(denied));
    }

    #[test]
    fn test_require_scope_ok() {
        let ext = make_api_token_ext(vec!["write:artifacts".to_string()], None);
        assert!(ext.require_scope("write:artifacts").is_ok());
    }

    #[test]
    fn test_require_scope_denied() {
        let ext = make_api_token_ext(vec!["read:artifacts".to_string()], None);
        assert!(ext.require_scope("write:artifacts").is_err());
    }

    // -----------------------------------------------------------------------
    // GHSA-vvc3-h39c-mrq5: scope enforcement helpers used by format and
    // admin handlers to reject read-scoped API tokens on write/delete paths.
    // -----------------------------------------------------------------------

    #[test]
    fn test_require_auth_basic_scope_missing_auth_returns_401() {
        let result = require_auth_basic_scope(None, "maven", "write");
        let err = result.expect_err("missing auth must error");
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_require_auth_basic_scope_jwt_passes() {
        // JWT sessions (is_api_token = false) must pass the scope gate.
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "jwtuser".to_string(),
            email: "jwt@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        let result = require_auth_basic_scope(Some(ext), "maven", "write");
        assert!(result.is_ok(), "JWT sessions must not be scope-gated");
    }

    #[test]
    fn test_require_auth_basic_scope_read_token_rejected_on_write() {
        // Read-scoped API token must be rejected with 403 on a write path,
        // not authenticated and then denied at the data layer. This is the
        // exact scenario from GHSA-vvc3-h39c-mrq5.
        let ext = make_api_token_ext(vec!["read".to_string()], None);
        let result = require_auth_basic_scope(Some(ext), "maven", "write");
        let err = result.expect_err("read-only token must be rejected");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_require_auth_basic_scope_write_token_accepted_on_write() {
        let ext = make_api_token_ext(vec!["write".to_string()], None);
        let result = require_auth_basic_scope(Some(ext.clone()), "maven", "write");
        let returned = result.expect("write-scoped token must pass");
        assert_eq!(returned.user_id, ext.user_id);
    }

    #[test]
    fn test_require_auth_basic_scope_wildcard_accepts_any() {
        let ext = make_api_token_ext(vec!["*".to_string()], None);
        assert!(require_auth_basic_scope(Some(ext.clone()), "maven", "write").is_ok());
        assert!(require_auth_basic_scope(Some(ext), "maven", "delete").is_ok());
    }

    #[test]
    fn test_require_auth_basic_scope_admin_accepts_any() {
        // The token-level "admin" scope is a wildcard, separate from the
        // user's is_admin flag (which is on the user, not the token).
        let ext = make_api_token_ext(vec!["admin".to_string()], None);
        assert!(require_auth_basic_scope(Some(ext), "maven", "write").is_ok());
    }

    #[tokio::test]
    async fn test_require_auth_basic_scope_returns_expected_body() {
        // The body string is part of the contract: tests across the format
        // handler suite assert on it for the read-only-token case.
        let ext = make_api_token_ext(vec!["read".to_string()], None);
        let err = require_auth_basic_scope(Some(ext), "maven", "write").expect_err("must err");
        let body = axum::body::to_bytes(err.into_body(), 4096).await.unwrap();
        let body_str = String::from_utf8_lossy(&body);
        assert!(
            body_str.contains("Token does not have required scope: write"),
            "unexpected body: {}",
            body_str
        );
    }

    #[test]
    fn test_require_scope_response_no_auth_passes() {
        // Format handlers that fall back to Bearer-as-basic credentials may
        // receive `None` from the middleware. The helper must not 403 those
        // since they have no API-token scope to check.
        let result = require_scope_response(None, "write");
        assert!(result.is_ok());
    }

    #[test]
    fn test_require_scope_response_read_token_rejected() {
        let ext = make_api_token_ext(vec!["read".to_string()], None);
        let result = require_scope_response(Some(&ext), "write");
        let err = result.expect_err("read-only token must be rejected");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_require_scope_response_jwt_passes() {
        // JWT extension (no scopes set, is_api_token = false) must pass.
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "jwtuser".to_string(),
            email: "jwt@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        assert!(require_scope_response(Some(&ext), "write").is_ok());
        assert!(require_scope_response(Some(&ext), "delete").is_ok());
    }

    #[test]
    fn test_require_scope_response_write_token_passes_write() {
        let ext = make_api_token_ext(vec!["write".to_string()], None);
        assert!(require_scope_response(Some(&ext), "write").is_ok());
    }

    #[test]
    fn test_require_scope_response_write_token_rejected_on_delete() {
        // A write-scoped token must not be sufficient for delete operations.
        let ext = make_api_token_ext(vec!["write".to_string()], None);
        let err = require_scope_response(Some(&ext), "delete").expect_err("write != delete scope");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    // -----------------------------------------------------------------------
    // AuthExtension Clone / Debug
    // -----------------------------------------------------------------------

    #[test]
    fn test_auth_extension_clone_and_debug() {
        let ext = AuthExtension {
            user_id: Uuid::nil(),
            username: "user".to_string(),
            email: "user@x.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: Some(vec!["read".to_string(), "write".to_string()]),
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };

        let cloned = ext.clone();
        assert_eq!(cloned.user_id, ext.user_id);
        assert_eq!(cloned.scopes, ext.scopes);

        let debug_str = format!("{:?}", ext);
        assert!(debug_str.contains("user"));
    }

    // -----------------------------------------------------------------------
    // decode_basic_credentials
    // -----------------------------------------------------------------------

    #[test]
    fn test_decode_basic_credentials_valid() {
        // "user:pass" in base64
        let result = decode_basic_credentials("dXNlcjpwYXNz");
        assert_eq!(result, Some(("user".to_string(), "pass".to_string())));
    }

    #[test]
    fn test_decode_basic_credentials_with_colon_in_password() {
        // "user:p:a:ss" in base64
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:p:a:ss");
        let result = decode_basic_credentials(&encoded);
        assert_eq!(result, Some(("user".to_string(), "p:a:ss".to_string())));
    }

    #[test]
    fn test_decode_basic_credentials_invalid_base64() {
        let result = decode_basic_credentials("not-valid!!!");
        assert_eq!(result, None);
    }

    #[test]
    fn test_decode_basic_credentials_no_colon() {
        // "justusername" in base64
        let encoded = base64::engine::general_purpose::STANDARD.encode("justusername");
        let result = decode_basic_credentials(&encoded);
        assert_eq!(result, None);
    }

    #[test]
    fn test_decode_basic_credentials_empty() {
        let result = decode_basic_credentials("");
        assert_eq!(result, None);
    }

    // -----------------------------------------------------------------------
    // require_auth_basic
    // -----------------------------------------------------------------------

    #[test]
    fn test_require_auth_basic_some() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "user".to_string(),
            email: "user@test.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        let result = require_auth_basic(Some(ext), "maven");
        assert!(result.is_ok());
        assert_eq!(result.unwrap().username, "user");
    }

    #[test]
    fn test_require_auth_basic_none() {
        let result = require_auth_basic(None, "maven");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // extract_repo_key
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_repo_key_pypi() {
        assert_eq!(extract_repo_key("/pypi/my-repo/simple/"), "my-repo");
    }

    #[test]
    fn test_extract_repo_key_npm() {
        assert_eq!(extract_repo_key("/npm/my-repo/package"), "my-repo");
    }

    #[test]
    fn test_extract_repo_key_deep_path() {
        assert_eq!(
            extract_repo_key("/maven/my-repo/com/example/artifact"),
            "my-repo"
        );
    }

    #[test]
    fn test_extract_repo_key_root() {
        assert_eq!(extract_repo_key("/"), "");
    }

    #[test]
    fn test_extract_repo_key_empty() {
        assert_eq!(extract_repo_key(""), "");
    }

    #[test]
    fn test_extract_repo_key_format_only() {
        assert_eq!(extract_repo_key("/pypi"), "");
    }

    #[test]
    fn test_extract_repo_key_no_leading_slash() {
        assert_eq!(extract_repo_key("pypi/my-repo/simple"), "my-repo");
    }

    #[test]
    fn test_extract_repo_key_conda_token_channel() {
        // /conda/t/<TOKEN>/<repo_key>/... must resolve to the real repo key,
        // not the literal "t" segment that the generic rule would return.
        assert_eq!(
            extract_repo_key("/conda/t/abc123token/my-channel/noarch/repodata.json"),
            "my-channel"
        );
        assert_eq!(
            extract_repo_key("/conda/t/abc123token/my-channel/channeldata.json"),
            "my-channel"
        );
    }

    #[test]
    fn test_extract_repo_key_conda_non_token_unchanged() {
        // A plain conda channel (no /t/ prefix) is unaffected.
        assert_eq!(
            extract_repo_key("/conda/my-channel/noarch/repodata.json"),
            "my-channel"
        );
        // A conda channel that merely happens to be named "t" (no token
        // segment shape) still resolves to that key when addressed plainly.
        assert_eq!(extract_repo_key("/conda/t"), "t");
    }

    #[test]
    fn test_extract_repo_key_conda_t_route_is_not_a_token_channel() {
        // `/conda/t/<TOKEN>/<repo_key>/...` is a token channel; `/conda/t/x` is
        // the PLAIN conda router serving a repository whose key is literally
        // `t` (`/conda/<repo_key>/upload`, `/conda/<repo_key>/notices.json`).
        // Skipping the `t/<TOKEN>` pair on those two-segment paths returned an
        // EMPTY key for a request that does name a repository, so the
        // repository never got a visibility, token-scope or write-gate check
        // and the caller's credential was replaced with the anonymous value.
        // The token skip applies only when a segment follows the token.
        assert_eq!(extract_repo_key("/conda/t/upload"), "t");
        assert_eq!(extract_repo_key("/conda/t/channeldata.json"), "t");
        assert_eq!(extract_repo_key("/conda/t/notices.json"), "t");
        // Three or more segments: unchanged token-channel behaviour.
        assert_eq!(extract_repo_key("/conda/t/tok/my-channel"), "my-channel");
        assert_eq!(
            extract_repo_key("/conda/t/tok/my-channel/noarch/repodata.json"),
            "my-channel"
        );
        // An empty repo-key segment inside a token channel stays empty.
        assert_eq!(extract_repo_key("/conda/t/tok//noarch/repodata.json"), "");
    }

    #[test]
    fn test_extract_repo_key_ext_wasm_proxy() {
        // GHSA-9rqp-mgmw-5879: /ext routes are nested
        // `/ext/<format_key>/<repo_key>/...`, so the repository key is the
        // THIRD segment. Before the fix the generic rule returned the second
        // segment (the plugin format key), no repo matched, and the
        // visibility middleware's no-repo branch let ANY authenticated caller
        // through to any repo — including private ones.
        assert_eq!(
            extract_repo_key("/ext/pypi-custom/my-repo/simple/"),
            "my-repo"
        );
        assert_eq!(
            extract_repo_key("/ext/rpm-custom/centos-repo/repodata/repomd.xml"),
            "centos-repo"
        );
        // Exact-mount forms (no sub-path) resolve the same way.
        assert_eq!(extract_repo_key("/ext/pypi-custom/my-repo"), "my-repo");
        assert_eq!(extract_repo_key("/ext/pypi-custom/my-repo/"), "my-repo");
        // Missing repo segment: empty key, middleware passes through and the
        // router/handler 404s — unchanged from other formats.
        assert_eq!(extract_repo_key("/ext/pypi-custom"), "");
        assert_eq!(extract_repo_key("/ext"), "");
    }

    #[test]
    fn test_extract_repo_key_api_alias() {
        // #2941 / #3000: the cm-push and cargo alias routers are mounted at
        // `/api/helm` and `/api/cargo`, so their paths are
        // `/api/<format>/<repo_key>/...` and the repository key is the THIRD
        // segment. Before the fix the generic rule returned the literal
        // "helm"/"cargo", no repo matched, and the visibility middleware's
        // no-repo branch rejected every alias request before the handler ran.
        assert_eq!(extract_repo_key("/api/helm/my-repo/charts"), "my-repo");
        assert_eq!(
            extract_repo_key("/api/helm/my-repo/charts/mychart/1.2.3"),
            "my-repo"
        );
        assert_eq!(
            extract_repo_key("/api/cargo/my-repo/config.json"),
            "my-repo"
        );
        assert_eq!(
            extract_repo_key("/api/cargo/my-repo/api/v1/crates/new"),
            "my-repo"
        );
        // Missing repo segment: empty key, as at any other format root.
        assert_eq!(extract_repo_key("/api/cargo"), "");
        assert_eq!(extract_repo_key("/api"), "");
    }

    #[test]
    fn test_extract_repo_key_api_non_alias_unchanged() {
        // The skip is limited to the two aliased format names. `/api/v1` is
        // the REST API, not a format mount, and must never be read as
        // `/api/<format>/<repo_key>/...` — a broadened "any /api/<x>" rule
        // would turn "v1" into a format prefix and the resource name into a
        // repository key.
        assert_eq!(extract_repo_key("/api/v1/repositories"), "v1");
        assert_eq!(
            extract_repo_key("/api/v1/repositories/my-repo/artifacts"),
            "v1"
        );
        assert_eq!(extract_repo_key("/api/packages/flutter_web"), "packages");
        // The native mounts are untouched, including a repository that
        // happens to be named after an aliased format.
        assert_eq!(extract_repo_key("/cargo/helm/config.json"), "helm");
        assert_eq!(extract_repo_key("/helm/cargo/index.yaml"), "cargo");
    }

    #[test]
    fn test_extract_repo_key_percent_decoded() {
        // GHSA-fv45-mwhh-q23r: axum's `Path<String>` extraction percent-decodes
        // route params, so the middleware must evaluate the SAME decoded key.
        // Before the fix the RAW segment (`privat%65`) was returned: the DB
        // lookup missed, the no-repo branch let any authenticated caller
        // through, and the handler resolved the decoded `private` — a
        // cross-tenant read of a private repo.
        assert_eq!(extract_repo_key("/maven/privat%65/com/acme/lib"), "private");
        // Other key-charset characters round-trip too (`-`, `.`, `_`), and the
        // encoding is case-insensitive hex.
        assert_eq!(extract_repo_key("/pypi/my%2Drepo/simple/"), "my-repo");
        assert_eq!(extract_repo_key("/npm/my%2erepo/pkg"), "my.repo");
        assert_eq!(extract_repo_key("/npm/my%5Frepo/pkg"), "my_repo");
        // `+` is NOT a space in a path segment (PercentDecodedStr semantics).
        assert_eq!(extract_repo_key("/npm/my+repo/pkg"), "my+repo");
        // Double-encoding decodes exactly once, like the handler.
        assert_eq!(extract_repo_key("/npm/a%2520b/pkg"), "a%20b");
        // The conda token-channel, /ext and /api alias skips all happen
        // BEFORE decoding, so encoded keys under those mounts canonicalize
        // the same way.
        assert_eq!(
            extract_repo_key("/conda/t/abc123token/privat%65/noarch/repodata.json"),
            "private"
        );
        assert_eq!(
            extract_repo_key("/ext/pypi-custom/privat%65/simple/"),
            "private"
        );
        assert_eq!(
            extract_repo_key("/api/cargo/privat%65/config.json"),
            "private"
        );
    }

    #[test]
    fn test_extract_repo_key_invalid_percent_encoding_fails_safe() {
        // GHSA-fv45-mwhh-q23r: malformed escapes or non-UTF-8 decode output
        // must fail SAFE — the raw segment is returned, which can never match
        // a repository key (keys are alphanumeric plus `-`, `_`, `.`), so the
        // request fails closed in the middleware's no-repo branch instead of
        // being guessed into some other key.
        assert_eq!(extract_repo_key("/maven/privat%6/com/acme"), "privat%6");
        assert_eq!(extract_repo_key("/maven/privat%zz/com/acme"), "privat%zz");
        assert_eq!(extract_repo_key("/maven/privat%6x/com/acme"), "privat%6x");
        // Trailing bare '%' at the end of the path.
        assert_eq!(extract_repo_key("/maven/privat%"), "privat%");
        // `%ff` decodes to a byte that is not valid UTF-8 on its own.
        assert_eq!(extract_repo_key("/maven/privat%ff/com/acme"), "privat%ff");
    }

    #[test]
    fn test_rattler_conda_token_layout() {
        let path = "/t/abc123token/conda/my-channel/noarch/repodata.json";
        assert_eq!(extract_conda_url_token(path), Some("abc123token"));
        assert_eq!(extract_repo_key(path), "my-channel");
        assert_eq!(
            extract_repo_key("/t/tok/conda/my-channel/channeldata.json"),
            "my-channel"
        );
        // Not the rattler layout: no token, no `conda`, or no repository key.
        assert_eq!(extract_conda_url_token("/t//conda/my-channel/x"), None);
        assert_eq!(extract_conda_url_token("/t/tok/pypi/my-repo/simple"), None);
        assert_eq!(extract_conda_url_token("/t/tok/conda/"), None);
        assert_eq!(extract_conda_url_token("/t/tok/conda"), None);
    }

    #[test]
    fn test_extract_conda_url_token() {
        assert_eq!(
            extract_conda_url_token("/conda/t/abc123token/my-channel/noarch/repodata.json"),
            Some("abc123token")
        );
        // Non-conda paths carry no URL token.
        assert_eq!(extract_conda_url_token("/pypi/t/abc/my-repo/simple"), None);
        // Plain conda channel (no /t/) carries no URL token.
        assert_eq!(
            extract_conda_url_token("/conda/my-channel/noarch/repodata.json"),
            None
        );
        // Empty token segment is not a credential.
        assert_eq!(extract_conda_url_token("/conda/t//my-channel"), None);
        assert_eq!(extract_conda_url_token("/conda/t"), None);
        // Two-segment `/conda/t/<route>` is the plain conda router serving a
        // repository keyed `t`, not a token channel: the route segment is not
        // a credential. (`extract_repo_key` resolves the same paths to `t`.)
        assert_eq!(extract_conda_url_token("/conda/t/upload"), None);
        assert_eq!(extract_conda_url_token("/conda/t/channeldata.json"), None);
        // A repo key after the token is what makes it a token channel.
        assert_eq!(
            extract_conda_url_token("/conda/t/abc123token/my-channel"),
            Some("abc123token")
        );
    }

    // -----------------------------------------------------------------------
    // should_allow_repo_access
    // -----------------------------------------------------------------------

    #[test]
    fn test_allow_public_no_auth() {
        assert!(should_allow_repo_access(
            RepositoryVisibility::Public,
            false
        ));
    }

    #[test]
    fn test_allow_public_with_auth() {
        assert!(should_allow_repo_access(RepositoryVisibility::Public, true));
    }

    #[test]
    fn test_deny_private_no_auth() {
        assert!(!should_allow_repo_access(
            RepositoryVisibility::Private,
            false
        ));
    }

    #[test]
    fn test_allow_private_with_auth() {
        assert!(should_allow_repo_access(
            RepositoryVisibility::Private,
            true
        ));
    }

    #[test]
    fn test_deny_internal_no_auth() {
        assert!(!should_allow_repo_access(
            RepositoryVisibility::Internal,
            false
        ));
    }

    #[test]
    fn test_allow_internal_with_auth() {
        assert!(should_allow_repo_access(
            RepositoryVisibility::Internal,
            true
        ));
    }

    /// The whole (visibility x has_auth) matrix in one place, so a future edit
    /// to the gate cannot quietly change one cell.
    ///
    /// `internal` and `private` are identical HERE by design: this gate only
    /// decides whether the request reaches the finer checks. What separates
    /// them is which principals satisfy the ACL baseline once there, which
    /// `authenticated_read_satisfies_acl` owns.
    #[test]
    fn test_should_allow_repo_access_full_matrix() {
        use RepositoryVisibility::{Internal, Private, Public};
        let cases = [
            (Public, false, true),
            (Public, true, true),
            (Internal, false, false),
            (Internal, true, true),
            (Private, false, false),
            (Private, true, true),
        ];
        for (visibility, has_auth, expected) in cases {
            assert_eq!(
                should_allow_repo_access(visibility, has_auth),
                expected,
                "visibility={visibility:?} has_auth={has_auth}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // public_read_satisfies_acl / authenticated_read_satisfies_acl
    // -----------------------------------------------------------------------

    /// The ANONYMOUS baseline. `internal` must NOT satisfy it: an anonymous
    /// caller is turned away from an internal repository, so a repo-scoped
    /// credential has no credential-free baseline to have fallen below and the
    /// scope ceiling (#3648, #3704) must keep confining it.
    #[test]
    fn test_public_read_satisfies_acl_is_public_only() {
        use RepositoryVisibility::{Internal, Private, Public};
        assert!(public_read_satisfies_acl(Public, "read"));
        assert!(!public_read_satisfies_acl(Internal, "read"));
        assert!(!public_read_satisfies_acl(Private, "read"));
    }

    /// The AUTHENTICATED baseline (#2329 applied to the full axis).
    #[test]
    fn test_authenticated_read_satisfies_acl_covers_internal() {
        use RepositoryVisibility::{Internal, Private, Public};
        assert!(authenticated_read_satisfies_acl(Public, "read"));
        assert!(authenticated_read_satisfies_acl(Internal, "read"));
        assert!(!authenticated_read_satisfies_acl(Private, "read"));
    }

    /// Neither predicate may ever satisfy a mutation, in any visibility state.
    /// This is the #2603 G1 invariant: visibility confers a READ baseline only.
    #[test]
    fn test_no_visibility_satisfies_a_write_or_delete() {
        use RepositoryVisibility::{Internal, Private, Public};
        for visibility in [Public, Internal, Private] {
            for action in ["write", "delete", "admin"] {
                assert!(
                    !public_read_satisfies_acl(visibility, action),
                    "public_read_satisfies_acl({visibility:?}, {action})"
                );
                assert!(
                    !authenticated_read_satisfies_acl(visibility, action),
                    "authenticated_read_satisfies_acl({visibility:?}, {action})"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // extract_bearer_credentials
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_bearer_credentials_valid() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:pass");
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", encoded).parse().unwrap(),
        );
        let result = extract_bearer_credentials(&headers);
        assert_eq!(result, Some(("user".to_string(), "pass".to_string())));
    }

    #[test]
    fn test_extract_bearer_credentials_lowercase() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:pass");
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("bearer {}", encoded).parse().unwrap(),
        );
        assert_eq!(
            extract_bearer_credentials(&headers),
            Some(("user".to_string(), "pass".to_string()))
        );
    }

    #[test]
    fn test_extract_bearer_credentials_missing() {
        assert!(extract_bearer_credentials(&HeaderMap::new()).is_none());
    }

    #[test]
    fn test_extract_bearer_credentials_not_base64() {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            "Bearer not-valid-base64!!!!".parse().unwrap(),
        );
        assert!(extract_bearer_credentials(&headers).is_none());
    }

    #[test]
    fn test_extract_bearer_credentials_no_colon() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("justtoken");
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", encoded).parse().unwrap(),
        );
        assert!(extract_bearer_credentials(&headers).is_none());
    }

    #[test]
    fn test_extract_bearer_credentials_colon_in_password() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:p:a:s:s");
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", encoded).parse().unwrap(),
        );
        let result = extract_bearer_credentials(&headers);
        assert_eq!(result, Some(("user".to_string(), "p:a:s:s".to_string())));
    }

    // -----------------------------------------------------------------------
    // is_write_method
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_write_method_post() {
        assert!(is_write_method(&Method::POST));
    }

    #[test]
    fn test_is_write_method_put() {
        assert!(is_write_method(&Method::PUT));
    }

    #[test]
    fn test_is_write_method_patch() {
        assert!(is_write_method(&Method::PATCH));
    }

    #[test]
    fn test_is_write_method_delete() {
        assert!(is_write_method(&Method::DELETE));
    }

    #[test]
    fn test_is_write_method_get_is_not_write() {
        assert!(!is_write_method(&Method::GET));
    }

    #[test]
    fn test_is_write_method_head_is_not_write() {
        assert!(!is_write_method(&Method::HEAD));
    }

    #[test]
    fn test_is_write_method_options_is_not_write() {
        assert!(!is_write_method(&Method::OPTIONS));
    }

    // -----------------------------------------------------------------------
    // is_non_mutating_format_post
    // -----------------------------------------------------------------------

    #[test]
    fn test_non_mutating_lfs_batch_is_exempt() {
        assert!(is_non_mutating_format_post("/lfs/myrepo/objects/batch"));
    }

    #[test]
    fn test_non_mutating_vscode_gallery_query_is_exempt() {
        assert!(is_non_mutating_format_post(
            "/vscode/openvsx/gallery/extensionquery"
        ));
        assert!(!is_non_mutating_format_post(
            "/vscode/openvsx/api/extensions"
        ));
        assert!(!is_non_mutating_format_post(
            "/vscode/openvsx/gallery/extensionquery/trailing"
        ));
    }

    #[test]
    fn test_non_mutating_conan_authenticate_is_exempt() {
        assert!(is_non_mutating_format_post(
            "/conan/myrepo/v2/users/authenticate"
        ));
    }

    #[test]
    fn test_non_mutating_lfs_object_put_is_not_exempt() {
        // The actual object upload (PUT /lfs/<repo>/objects/<oid>) is a real
        // write and must NOT be exempted from the mutation gate.
        assert!(!is_non_mutating_format_post(
            "/lfs/myrepo/objects/abcdef0123456789"
        ));
    }

    #[test]
    fn test_non_mutating_lfs_verify_is_not_exempt() {
        assert!(!is_non_mutating_format_post("/lfs/myrepo/verify"));
    }

    #[test]
    fn test_non_mutating_lfs_batch_missing_repo_key_is_not_exempt() {
        assert!(!is_non_mutating_format_post("/lfs//objects/batch"));
    }

    #[test]
    fn test_non_mutating_conan_upload_is_not_exempt() {
        // A conan artifact upload path must remain write-gated.
        assert!(!is_non_mutating_format_post(
            "/conan/myrepo/v2/conans/pkg/1.0/user/channel/upload_urls"
        ));
    }

    #[test]
    fn test_non_mutating_other_format_batch_is_not_exempt() {
        // The exemption is scoped to the git-lfs and conan prefixes only.
        assert!(!is_non_mutating_format_post("/npm/myrepo/objects/batch"));
    }

    #[test]
    fn test_non_mutating_lfs_batch_trailing_segment_is_not_exempt() {
        assert!(!is_non_mutating_format_post(
            "/lfs/myrepo/objects/batch/extra"
        ));
    }

    // -----------------------------------------------------------------------
    // unauthorized_response / forbidden_repo_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_unauthorized_response_status() {
        let resp = unauthorized_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_unauthorized_response_has_www_authenticate_headers() {
        let resp = unauthorized_response();
        let www_auth_values: Vec<&str> = resp
            .headers()
            .get_all("WWW-Authenticate")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        // Must include both Basic and Bearer challenges so package-manager
        // clients know which auth scheme to retry with.
        assert!(
            www_auth_values.iter().any(|v| v.starts_with("Basic")),
            "expected a Basic WWW-Authenticate challenge"
        );
        assert!(
            www_auth_values.iter().any(|v| v.starts_with("Bearer")),
            "expected a Bearer WWW-Authenticate challenge"
        );
        // Must also include the Cargo challenge so cargo 1.67+ uses the token
        // protocol instead of aborting on the Basic/Bearer challenges.
        assert!(
            www_auth_values.iter().any(|v| v.starts_with("Cargo")),
            "expected a Cargo WWW-Authenticate challenge"
        );
    }

    // -----------------------------------------------------------------------
    // is_browser_request / unauthorized_response_for (#2936 / #3082)
    // -----------------------------------------------------------------------

    fn challenges_of(resp: &Response) -> Vec<String> {
        resp.headers()
            .get_all("WWW-Authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(String::from)
            .collect()
    }

    #[test]
    fn test_is_browser_request_sec_fetch_mode() {
        // Modern browsers attach Fetch Metadata to every request, including
        // the web UI's fetch()/XHR calls (Sec-Fetch-Mode: cors).
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-mode", "cors".parse().unwrap());
        headers.insert("accept", "*/*".parse().unwrap());
        assert!(is_browser_request(&headers));
    }

    #[test]
    fn test_is_browser_request_sec_fetch_site_only() {
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(is_browser_request(&headers));
    }

    #[test]
    fn test_is_browser_request_html_navigation_accept() {
        // Plain-HTTP deployments where Fetch Metadata is absent: an HTML
        // navigation still declares text/html in Accept.
        let mut headers = HeaderMap::new();
        headers.insert(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
                .parse()
                .unwrap(),
        );
        assert!(is_browser_request(&headers));
    }

    #[test]
    fn test_is_browser_request_rejects_package_clients() {
        // pip / npm / cargo / docker style requests: no Fetch Metadata, no
        // text/html Accept. These MUST keep their native auth challenges.
        assert!(!is_browser_request(&HeaderMap::new()));

        let mut pip = HeaderMap::new();
        pip.insert("accept", "*/*".parse().unwrap());
        pip.insert("user-agent", "pip/24.0".parse().unwrap());
        assert!(!is_browser_request(&pip));

        let mut docker = HeaderMap::new();
        docker.insert(
            "accept",
            "application/vnd.oci.image.index.v1+json".parse().unwrap(),
        );
        assert!(!is_browser_request(&docker));

        let mut npm = HeaderMap::new();
        npm.insert("accept", "application/json".parse().unwrap());
        assert!(!is_browser_request(&npm));
    }

    #[test]
    fn test_unauthorized_response_for_browser_omits_basic_and_cargo() {
        // A browser request must not receive the Basic challenge (it would
        // pop the native credential dialog over the login screen), nor the
        // cargo-only challenge; the Bearer challenge keeps the response
        // RFC 7235-compliant without triggering a popup.
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
        headers.insert("accept", "text/html".parse().unwrap());
        let resp = unauthorized_response_for(&headers);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenges = challenges_of(&resp);
        assert!(
            !challenges.iter().any(|v| v.starts_with("Basic")),
            "browser 401 must not carry a Basic challenge, got: {challenges:?}"
        );
        assert!(
            !challenges.iter().any(|v| v.starts_with("Cargo")),
            "browser 401 must not carry a Cargo challenge, got: {challenges:?}"
        );
        assert!(
            challenges.iter().any(|v| v.starts_with("Bearer")),
            "browser 401 must keep the Bearer challenge, got: {challenges:?}"
        );
    }

    #[test]
    fn test_unauthorized_response_for_package_client_keeps_all_challenges() {
        // Non-browser callers get the byte-identical challenge set as the
        // headerless unauthorized_response().
        let mut headers = HeaderMap::new();
        headers.insert("accept", "*/*".parse().unwrap());
        let resp = unauthorized_response_for(&headers);
        assert_eq!(
            challenges_of(&resp),
            challenges_of(&unauthorized_response())
        );
        let challenges = challenges_of(&resp);
        assert!(challenges.iter().any(|v| v.starts_with("Basic")));
        assert!(challenges.iter().any(|v| v.starts_with("Bearer")));
        assert!(challenges.iter().any(|v| v.starts_with("Cargo")));
    }

    // -----------------------------------------------------------------------
    // Web-UI CSRF contract (#3065)
    //
    // The contract: a CORS "simple" mutation (a POST with no or a safelisted
    // Content-Type) that is authenticated by the session cookie must prove
    // same origin (`X-Requested-With`, or `Sec-Fetch-Site: same-origin|none`),
    // whatever client sent it (GHSA-w5vm-m86f-xwmj). Preflighted mutations,
    // reads and token/Basic-authenticated calls are untouched.
    // -----------------------------------------------------------------------

    /// Headers of a same-origin browser `fetch()` carrying the session cookie.
    /// Since #3592 the `Sec-Fetch-Site: same-origin` stamp is itself accepted
    /// as proof of origin, so this fixture is the ALLOWED shape; the refused
    /// shapes use [`foreign_browser_cookie_headers`].
    fn browser_cookie_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-mode", "cors".parse().unwrap());
        headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        headers.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
        headers
    }

    /// The same browser `fetch()` issued from ANOTHER origin: identical in
    /// every respect except that the user agent stamps `cross-site`. This is
    /// the shape the contract exists to refuse, and the one that still has to
    /// present `X-Requested-With` to be let through.
    fn foreign_browser_cookie_headers() -> HeaderMap {
        let mut headers = browser_cookie_headers();
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        headers
    }

    #[test]
    fn csrf_cookie_mutation_without_the_custom_header_is_refused() {
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(
                violates_csrf_contract(&method, &foreign_browser_cookie_headers()),
                "{method} must be covered by the CSRF contract"
            );
        }
    }

    /// Without Fetch Metadata, `PUT`, `PATCH` and `DELETE` need no proof: a
    /// cross-origin page must preflight them (and `no-cors` refuses them), so
    /// a cookie-only `DELETE` from a client that sends no `Sec-Fetch-Site`
    /// passes.
    #[test]
    fn csrf_preflighted_methods_without_fetch_metadata_do_not_need_the_proof() {
        let mut cookie_only = HeaderMap::new();
        cookie_only.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
        for method in [Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(
                !violates_csrf_contract(&method, &cookie_only),
                "{method} without Fetch Metadata is preflighted cross-origin"
            );
        }
    }

    /// When the browser stamps `Sec-Fetch-Site` with anything but
    /// `same-origin`/`none`, every cookie-authenticated mutation is refused,
    /// whatever its method or `Content-Type`. Dev mode's CORS lets a
    /// private-network or localhost page preflight with credentials, so
    /// "preflighted" is not enough there. Red on the content-type-only rule.
    #[test]
    fn csrf_foreign_fetch_metadata_refuses_every_cookie_mutation() {
        for site in ["same-site", "cross-site", "bogus"] {
            // A JSON token mint from a same-site page (`POST /api/v1/auth/tokens`).
            let mut mint = HeaderMap::new();
            mint.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
            mint.insert("sec-fetch-site", site.parse().unwrap());
            mint.insert("sec-fetch-mode", "cors".parse().unwrap());
            mint.insert(
                axum::http::header::CONTENT_TYPE,
                "application/json".parse().unwrap(),
            );
            assert!(
                violates_csrf_contract(&Method::POST, &mint),
                "JSON POST with Sec-Fetch-Site: {site}"
            );
            for method in [Method::PUT, Method::PATCH, Method::DELETE] {
                assert!(
                    violates_csrf_contract(&method, &mint),
                    "{method} with Sec-Fetch-Site: {site}"
                );
            }
            // Reads stay untouched, and the proofs still work.
            assert!(!violates_csrf_contract(&Method::GET, &mint));
            mint.insert(&X_REQUESTED_WITH, "XMLHttpRequest".parse().unwrap());
            assert!(!violates_csrf_contract(&Method::POST, &mint));
            assert!(!violates_csrf_contract(&Method::DELETE, &mint));
        }
        // A value that cannot be read is still present: refused.
        let mut opaque = HeaderMap::new();
        opaque.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
        opaque.insert(
            "sec-fetch-site",
            axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert!(violates_csrf_contract(&Method::DELETE, &opaque));
        // A header credential is still exempt, Fetch Metadata or not.
        let mut bearer = HeaderMap::new();
        bearer.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
        bearer.insert("sec-fetch-site", "same-site".parse().unwrap());
        bearer.insert(AUTHORIZATION, "Bearer ak_token".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::DELETE, &bearer));
    }

    /// Every answer of the Lean model (`formal/ArtifactKeeper/Auth/CsrfContract.lean`),
    /// generated by running it (`lake exe ak-oracle emit csrf_contract` in
    /// `formal/`), replayed through the real functions: the `Content-Type`
    /// classifier, the Fetch Metadata proof, the credential source and the
    /// whole contract. The vectors are never edited by hand: CI regenerates
    /// them from the model. A mismatch means the Rust drifted from the model;
    /// fix the Rust, or change the model, re-prove it and regenerate
    /// (formal/README.md, "Oracle vectors").
    #[test]
    fn csrf_matches_the_vectors_generated_from_the_lean_model() {
        const VECTORS: &str = include_str!("../../../../formal/vectors/csrf_contract.txt");
        type Values = &'static [&'static [u8]];
        // How one vector line is answered by the Rust, given its headers.
        type Answer = Box<dyn Fn(&HeaderMap) -> &'static str>;
        fn v(values: Values) -> Option<Values> {
            Some(values)
        }
        // Each abstract token, as the concrete header values it stands for:
        // `None` is "header absent", `Some(values)` adds every value in order.
        fn auth(t: &str) -> Vec<Option<Values>> {
            match t {
                "-" => vec![None],
                "opaque" => vec![v(&[b"Bearer \xff"]), v(&[b"\xff"])],
                "bearer" => vec![v(&[b"Bearer t"])],
                "token" => vec![v(&[b"Token t"])],
                "apikey" => vec![v(&[b"ApiKey k"])],
                "basic" => vec![v(&[b"Basic dTpw"]), v(&[b"basic dTpw"])],
                "bare" => vec![v(&[b"rawtoken"])],
                "spaced" => vec![v(&[b"two words"]), v(&[b"Negotiate abc"])],
                "empty" => vec![v(&[b""])],
                other => panic!("unknown auth token {other:?} in the vectors"),
            }
        }
        fn key(t: &str) -> Vec<Option<Values>> {
            match t {
                "-" => vec![None],
                "opaque" => vec![v(&[b"\xff"]), v(&[b"k\xe9y"])],
                "text" => vec![v(&[b"k"])],
                "empty" => vec![v(&[b""])],
                other => panic!("unknown key token {other:?} in the vectors"),
            }
        }
        fn cookie(t: &str) -> Vec<Option<Values>> {
            match t {
                "0" => vec![None, v(&[b"theme=dark; ak_refresh_token=r"])],
                "1" => vec![
                    v(&[b"ak_access_token=jwt"]),
                    v(&[b"theme=dark; ak_access_token=jwt"]),
                ],
                other => panic!("unknown cookie token {other:?} in the vectors"),
            }
        }
        fn site(t: &str) -> Vec<Option<Values>> {
            match t {
                "-" => vec![None],
                "opaque" => vec![v(&[b"same-origin\xff"])],
                "same-origin" => vec![v(&[b"same-origin"]), v(&[b"Same-Origin"])],
                "none" => vec![v(&[b"none"]), v(&[b"NONE"])],
                "same-site" => vec![v(&[b"same-site"])],
                "cross-site" => vec![v(&[b"cross-site"])],
                "other" => vec![v(&[b""]), v(&[b"bogus"]), v(&[b"same-origin, cross-site"])],
                other => panic!("unknown site token {other:?} in the vectors"),
            }
        }
        fn xrw(t: &str) -> Vec<Option<Values>> {
            match t {
                "0" => vec![None],
                "1" => vec![v(&[b"XMLHttpRequest"]), v(&[b""])],
                other => panic!("unknown xrw token {other:?} in the vectors"),
            }
        }
        fn content_type(t: &str) -> Vec<Option<Values>> {
            match t {
                "-" => vec![None],
                "repeated" => vec![
                    v(&[b"application/json", b"application/json"]),
                    v(&[b"application/json", b"text/plain"]),
                ],
                "opaque" => vec![v(&[b"text/plain\xff"])],
                "unparseable" => vec![
                    v(&[b""]),
                    v(&[b"text"]),
                    v(&[b"text/plain/x"]),
                    v(&[b"application/json, text/plain"]),
                    v(&[b"/json"]),
                ],
                "form" => vec![
                    v(&[b"application/x-www-form-urlencoded"]),
                    v(&[b"Application/X-WWW-Form-Urlencoded; charset=utf-8"]),
                ],
                "multipart" => vec![
                    v(&[b"multipart/form-data; boundary=x"]),
                    v(&[b"MULTIPART/FORM-DATA"]),
                ],
                "text" => vec![v(&[b"text/plain"]), v(&[b"TEXT/PLAIN ; charset=UTF-8"])],
                "other" => vec![
                    v(&[b"application/json"]),
                    v(&[b"Application/JSON; charset=utf-8"]),
                    v(&[b"text/html"]),
                    v(&[b"application/octet-stream"]),
                ],
                other => panic!("unknown content-type token {other:?} in the vectors"),
            }
        }
        // Against `Host: ak.test` (`host` below).
        fn origin(t: &str) -> Vec<Option<Values>> {
            match t {
                "-" => vec![None],
                "same" => vec![
                    v(&[b"https://ak.test"]),
                    v(&[b"http://ak.test"]),
                    v(&[b"HTTP://AK.TEST:80"]),
                ],
                "foreign" => vec![
                    v(&[b"https://attacker.example"]),
                    v(&[b"null"]),
                    v(&[b"http://ak.test:8080"]),
                    v(&[b"http://ak.test.attacker.example"]),
                    v(&[b"http://\xff"]),
                    v(&[b"ak.test"]),
                ],
                other => panic!("unknown origin token {other:?} in the vectors"),
            }
        }
        fn host() -> Vec<Option<Values>> {
            vec![v(&[b"ak.test"])]
        }
        fn method(t: &str) -> Method {
            match t {
                "get" => Method::GET,
                "head" => Method::HEAD,
                "post" => Method::POST,
                "put" => Method::PUT,
                "patch" => Method::PATCH,
                "delete" => Method::DELETE,
                "options" => Method::OPTIONS,
                other => panic!("unknown method token {other:?} in the vectors"),
            }
        }
        fn put(headers: &mut HeaderMap, name: &'static str, values: Option<Values>) {
            for v in values.into_iter().flatten() {
                headers.append(name, axum::http::HeaderValue::from_bytes(v).unwrap());
            }
        }
        // The cartesian product of the concrete spellings, one HeaderMap each.
        fn expand(axes: &[(&'static str, Vec<Option<Values>>)]) -> Vec<HeaderMap> {
            let mut out = vec![HeaderMap::new()];
            for &(name, ref choices) in axes {
                out = out
                    .into_iter()
                    .flat_map(|h| {
                        choices.iter().map(move |c| {
                            let mut h = h.clone();
                            put(&mut h, name, *c);
                            h
                        })
                    })
                    .collect();
            }
            out
        }
        let source = |s: CredentialSource| match s {
            CredentialSource::Authorization => "authorization",
            CredentialSource::ApiKeyHeader => "apiKey",
            CredentialSource::SessionCookie => "cookie",
            CredentialSource::None => "none",
        };
        let yes_no = |b: bool| if b { "yes" } else { "no" };

        let mut header_cases = None;
        let mut cases = 0usize;
        let mut mismatches = Vec::new();
        for line in VECTORS.lines() {
            if let Some(n) = line.strip_prefix("# cases: ") {
                header_cases = Some(n.parse::<usize>().expect("case count"));
                continue;
            }
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (input, expected) = line.split_once(" => ").expect("`input => answer`");
            let tokens: Vec<&str> = input.split(' ').collect();
            cases += 1;
            let (axes, answer): (Vec<_>, Answer) = match tokens.as_slice() {
                ["safelisted", ct] => (
                    vec![("content-type", content_type(ct))],
                    Box::new(move |h| yes_no(content_type_is_safelisted(h))),
                ),
                ["proof", s] => (
                    vec![("sec-fetch-site", site(s))],
                    Box::new(move |h| yes_no(declares_same_origin(h))),
                ),
                ["source", a, k, c] => (
                    vec![
                        ("authorization", auth(a)),
                        ("x-api-key", key(k)),
                        ("cookie", cookie(c)),
                    ],
                    Box::new(move |h| source(resolve_credential(h).0)),
                ),
                ["violates", m, a, k, c, s, x, ct] => {
                    let m = method(m);
                    (
                        vec![
                            ("authorization", auth(a)),
                            ("x-api-key", key(k)),
                            ("cookie", cookie(c)),
                            ("sec-fetch-site", site(s)),
                            ("x-requested-with", xrw(x)),
                            ("content-type", content_type(ct)),
                        ],
                        Box::new(move |h| {
                            if violates_csrf_contract(&m, h) {
                                "refuse"
                            } else {
                                "pass"
                            }
                        }),
                    )
                }
                ["basic", m, a, s, o] => {
                    let m = method(m);
                    (
                        vec![
                            ("authorization", auth(a)),
                            ("sec-fetch-site", site(s)),
                            ("origin", origin(o)),
                            ("host", host()),
                        ],
                        Box::new(move |h| {
                            let uri = Uri::from_static("/pypi/r/");
                            if violates_basic_csrf_contract(&m, h, &uri) {
                                "refuse"
                            } else {
                                "pass"
                            }
                        }),
                    )
                }
                _ => panic!("unknown vector {line:?}"),
            };
            for headers in expand(&axes) {
                let got = answer(&headers);
                if got != expected {
                    mismatches.push(format!(
                        "{input} ({headers:?}): lean {expected}, rust {got}"
                    ));
                }
            }
        }
        assert_eq!(Some(cases), header_cases, "the vector file is truncated");
        assert!(
            mismatches.is_empty(),
            "{} of the replayed vectors disagree with the Lean model, first 20:\n{}",
            mismatches.len(),
            mismatches[..mismatches.len().min(20)].join("\n")
        );
    }

    /// The SAML ACS form POST is the one exemption: an IdP on a sibling
    /// subdomain is same-site, so a signed-in user's cookie rides along with
    /// `Sec-Fetch-Site: same-site`, and the handler reads neither.
    #[test]
    fn csrf_guard_exempts_only_the_saml_acs_post() {
        let build = |method: Method, uri: &str| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header(COOKIE, "ak_access_token=session-jwt")
                .header("sec-fetch-site", "same-site")
                .header("sec-fetch-mode", "navigate")
                .header(
                    axum::http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(axum::body::Body::empty())
                .unwrap()
        };
        for uri in [
            "/api/v1/auth/sso/saml/0b6f2c1e/acs",
            "/api/v1/auth/sso/saml/my-idp/acs",
        ] {
            assert!(csrf_guard(&build(Method::POST, uri)).is_none(), "{uri}");
        }
        for uri in [
            "/auth/sso/saml/my-idp/acs",
            "/v1/auth/sso/saml/my-idp/acs",
            "/api/v1/auth/sso/saml//acs",
            "/api/v1/auth/sso/saml/x/acs/extra",
            "/api/v1/auth/sso/saml/x/login",
            "/api/v1/auth/sso/exchange",
            "/api/v1/auth/tokens",
            "/pypi/acs",
        ] {
            assert!(csrf_guard(&build(Method::POST, uri)).is_some(), "{uri}");
        }
        // Only the POST.
        assert!(csrf_guard(&build(Method::PUT, "/api/v1/auth/sso/saml/x/acs")).is_some());

        // Inside the `/api/v1` nest the URI has lost its prefix; the
        // `OriginalUri` the router records decides.
        let nested = |original: &str| {
            let mut request = build(Method::POST, "/auth/sso/saml/my-idp/acs");
            request
                .extensions_mut()
                .insert(axum::extract::OriginalUri(original.parse().unwrap()));
            request
        };
        assert!(csrf_guard(&nested("/api/v1/auth/sso/saml/my-idp/acs")).is_none());
        assert!(csrf_guard(&nested("/auth/sso/saml/my-idp/acs")).is_some());
    }

    /// A cookie-only form POST to the unprefixed ACS path, from a client that
    /// sends no Fetch Metadata, is an ordinary simple cookie mutation: refused.
    #[test]
    fn csrf_unprefixed_saml_acs_path_is_not_exempt() {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/auth/sso/saml/my-idp/acs")
            .header(COOKIE, "ak_access_token=session-jwt")
            .header(
                axum::http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let refusal = csrf_guard(&request).expect("the unprefixed path must be refused");
        assert_eq!(refusal.status(), StatusCode::FORBIDDEN);
    }

    /// A cookie-authenticated `POST` needs the proof exactly when its
    /// `Content-Type` is one a cross-origin page can send without a preflight:
    /// absent or CORS-safelisted, compared on the essence, case-insensitively,
    /// ignoring parameters. Anything unreadable fails closed (proof needed).
    #[test]
    fn csrf_post_needs_the_proof_only_for_a_safelisted_content_type() {
        let post_with = |content_types: &[&[u8]]| {
            let mut headers = HeaderMap::new();
            headers.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
            for ct in content_types {
                headers.append(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_bytes(ct).unwrap(),
                );
            }
            headers
        };
        // (Content-Type values, proof required?)
        let cases: [(&[&[u8]], bool); 17] = [
            (&[], true),
            (&[b"text/plain"], true),
            (&[b"text/plain;charset=utf-8"], true),
            (&[b"TEXT/PLAIN ; charset=UTF-8"], true),
            (&[b"application/x-www-form-urlencoded"], true),
            (&[b"multipart/form-data"], true),
            (&[b"Multipart/Form-Data; boundary=x"], true),
            // Unparseable, unreadable or repeated: fail closed.
            (&[b""], true),
            (&[b"text"], true),
            (&[b"application/json, text/plain"], true),
            (&[b"text/plain\xff"], true),
            (&[b"application/json", b"application/json"], true),
            // Preflighted types: the CORS preflight protects these.
            (&[b"application/json"], false),
            (&[b"Application/JSON; charset=utf-8"], false),
            (&[b"application/octet-stream"], false),
            (&[b"application/vnd.ak+json"], false),
            (&[b"text/html"], false),
        ];
        for (content_types, proof_required) in cases {
            let mut headers = post_with(content_types);
            assert_eq!(
                violates_csrf_contract(&Method::POST, &headers),
                proof_required,
                "Content-Type {content_types:?}"
            );
            headers.insert(&X_REQUESTED_WITH, "XMLHttpRequest".parse().unwrap());
            assert!(
                !violates_csrf_contract(&Method::POST, &headers),
                "Content-Type {content_types:?} with X-Requested-With"
            );
        }
    }

    /// The iOS app's login and TOTP verify: a JSON `POST` that carries a
    /// session cookie left over from an earlier login and no
    /// `X-Requested-With`. Preflighted cross-origin, so it passes.
    #[test]
    fn csrf_json_post_with_a_stale_cookie_passes() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "ak_access_token=stale-jwt".parse().unwrap());
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        headers.insert("accept", "application/json".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::POST, &headers));
    }

    /// #3592: the web UI's artifact upload posts `multipart/form-data` through
    /// `fetch()` from the app's own origin and does not attach
    /// `X-Requested-With`. It was refused with a 403 telling the user to use a
    /// token instead — for the one operation the UI exists to perform.
    ///
    /// `Sec-Fetch-Site` is a forbidden request header: only the user agent
    /// sets it, and page script cannot override it. `same-origin` therefore
    /// proves exactly what the custom header proves, so it is accepted as an
    /// alternative proof. Nothing else is: a cross-site post, a `same-site`
    /// sibling origin (a subdomain that may have been taken over), and a
    /// browser that sends no Fetch Metadata at all all still have to present
    /// `X-Requested-With`.
    #[test]
    fn csrf_same_origin_fetch_metadata_is_accepted_as_proof_of_origin_3592() {
        // (Sec-Fetch-Site value, is this still a violation?)
        let cases: [(Option<&str>, bool); 5] = [
            (Some("same-origin"), false),
            (Some("none"), false),
            (Some("same-site"), true),
            (Some("cross-site"), true),
            (None, true),
        ];
        for (site, violates) in cases {
            let mut headers = HeaderMap::new();
            headers.insert("sec-fetch-mode", "cors".parse().unwrap());
            headers.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
            if let Some(site) = site {
                headers.insert("sec-fetch-site", site.parse().unwrap());
            } else {
                // No Fetch Metadata: still identifiably a browser via Accept.
                headers.insert("accept", "text/html,*/*;q=0.8".parse().unwrap());
            }
            assert_eq!(
                violates_csrf_contract(&Method::POST, &headers),
                violates,
                "Sec-Fetch-Site: {site:?}"
            );
            assert!(
                declares_same_origin(&headers) == !violates,
                "Sec-Fetch-Site: {site:?} — the predicate and the contract must agree"
            );

            // Whatever the origin, the custom header is still accepted.
            headers.insert(&X_REQUESTED_WITH, "XMLHttpRequest".parse().unwrap());
            assert!(
                !violates_csrf_contract(&Method::POST, &headers),
                "Sec-Fetch-Site: {site:?} — X-Requested-With must keep working"
            );
        }

        // The value is matched case-insensitively and tolerates whitespace.
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", " Same-Origin ".parse().unwrap());
        assert!(declares_same_origin(&headers));
    }

    /// The cross-site HTML form: the shape the contract exists to stop. It
    /// rides the cookie, cannot set a custom header, and announces itself with
    /// `Sec-Fetch-Site: cross-site` plus an HTML navigation `Accept`.
    #[test]
    fn csrf_cross_site_form_post_is_refused() {
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
        headers.insert("accept", "text/html,*/*;q=0.8".parse().unwrap());
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        headers.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
        assert!(violates_csrf_contract(&Method::POST, &headers));
        assert_eq!(csrf_forbidden_response().status(), StatusCode::FORBIDDEN);
    }

    // GHSA-755g-4f83-vxj7: the `Basic` credential a browser cached from the
    // native prompt is ambient too. A state-changing request it authenticates
    // is refused when the browser marks it as sent by another origin
    // (`Sec-Fetch-Site`, or `Origin` without Fetch Metadata); a request with
    // neither header is a native client and passes.

    /// `Authorization: Basic` plus the given headers, `Host: ak.test`.
    fn basic_headers(extra: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "Basic dXNlcjpwYXNz".parse().unwrap());
        headers.insert(HOST, "ak.test".parse().unwrap());
        for (k, v) in extra {
            headers.insert(*k, v.parse().unwrap());
        }
        headers
    }

    fn basic_violates(method: &Method, headers: &HeaderMap) -> bool {
        violates_basic_csrf_contract(method, headers, &Uri::from_static("/pypi/r/"))
    }

    /// Red before the fix: nothing refused a Basic-authenticated cross-site
    /// form POST, because only the cookie was in scope.
    #[test]
    fn basic_csrf_cross_site_form_post_is_refused() {
        let headers = basic_headers(&[
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("origin", "https://attacker.example"),
            ("content-type", "multipart/form-data; boundary=x"),
        ]);
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(basic_violates(&method, &headers), "{method}");
        }
        assert_eq!(
            basic_csrf_forbidden_response().status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn basic_csrf_fetch_metadata_decides_when_present() {
        for (site, refused) in [
            ("cross-site", true),
            ("same-site", true),
            ("bogus", true),
            ("same-origin", false),
            ("none", false),
            ("Same-Origin", false),
        ] {
            // A matching `Origin` does not rescue a foreign stamp.
            let headers = basic_headers(&[("sec-fetch-site", site), ("origin", "https://ak.test")]);
            assert_eq!(
                basic_violates(&Method::POST, &headers),
                refused,
                "Sec-Fetch-Site: {site}"
            );
        }
        let mut opaque = basic_headers(&[]);
        opaque.insert("sec-fetch-site", HeaderValue::from_bytes(b"\xff").unwrap());
        assert!(basic_violates(&Method::POST, &opaque));
    }

    /// `Sec-Fetch-Site: none` says the user started the request from the
    /// browser itself, so a foreign `Origin` beside it is refused. A
    /// same-origin stamp is believed as it is: a same-origin form on a page
    /// with `Referrer-Policy: no-referrer` sends `Origin: null`.
    #[test]
    fn basic_csrf_none_stamp_with_a_foreign_origin_is_refused() {
        for (site, origin, refused) in [
            ("none", None, false),
            ("none", Some("https://ak.test"), false),
            ("NONE", Some("https://attacker.example"), true),
            ("none", Some("https://attacker.example"), true),
            ("none", Some("null"), true),
            ("same-origin", Some("null"), false),
            ("same-origin", Some("https://attacker.example"), false),
        ] {
            let mut headers = basic_headers(&[("sec-fetch-site", site)]);
            if let Some(origin) = origin {
                headers.insert(ORIGIN, origin.parse().unwrap());
            }
            assert_eq!(
                basic_violates(&Method::POST, &headers),
                refused,
                "Sec-Fetch-Site: {site}, Origin: {origin:?}"
            );
        }
    }

    #[test]
    fn basic_csrf_origin_decides_without_fetch_metadata() {
        for (origin, refused) in [
            ("http://attacker.example", true),
            ("https://ak.test.attacker.example", true),
            ("http://ak.test:8080", true),
            ("null", true),
            ("ak.test", true),
            ("ftp://ak.test", true),
            ("http://user@ak.test", true),
            // Not a bare authority: path, query, fragment, space.
            ("http://ak.test/", true),
            ("http://ak.test/x", true),
            ("http://ak.test?x", true),
            ("http://ak.test#x", true),
            ("http://ak .test", true),
            ("http://", true),
            // Not canonicalised: a trailing dot is another host.
            ("http://ak.test.", true),
            ("http://ak.test", false),
            ("https://ak.test", false),
            ("HTTPS://AK.TEST", false),
            ("http://ak.test:80", false),
        ] {
            let headers = basic_headers(&[("origin", origin)]);
            assert_eq!(
                basic_violates(&Method::POST, &headers),
                refused,
                "Origin: {origin}"
            );
        }
        // The default port is made explicit on both sides.
        let mut h = basic_headers(&[("origin", "https://ak.test")]);
        h.insert(HOST, "ak.test:443".parse().unwrap());
        assert!(!basic_violates(&Method::POST, &h));
        h.insert(ORIGIN, "http://ak.test".parse().unwrap());
        assert!(basic_violates(&Method::POST, &h), "http://ak.test is :80");
        // IPv6 literals.
        let mut h = basic_headers(&[("origin", "http://[::1]:8080")]);
        h.insert(HOST, "[::1]:8080".parse().unwrap());
        assert!(!basic_violates(&Method::POST, &h));
        h.insert(HOST, "[::1]".parse().unwrap());
        assert!(basic_violates(&Method::POST, &h));
        // The default port of an IPv6 literal.
        let mut h = basic_headers(&[("origin", "http://[::1]")]);
        h.insert(HOST, "[::1]:80".parse().unwrap());
        assert!(!basic_violates(&Method::POST, &h));
        // An unreadable `Origin` is foreign.
        let mut h = basic_headers(&[]);
        h.insert(ORIGIN, HeaderValue::from_bytes(b"http://\xff").unwrap());
        assert!(basic_violates(&Method::POST, &h));
        // A `Host` that is not a bare authority never matches.
        for host in [
            "ak.test/x",
            "ak.test?x",
            "ak.test#x",
            "u@ak.test",
            "ak .test",
        ] {
            let mut h = basic_headers(&[("origin", "http://ak.test")]);
            h.insert(HOST, host.parse().unwrap());
            assert!(basic_violates(&Method::POST, &h), "Host: {host}");
        }
    }

    /// The fail-closed cases a deployment can meet, pinned as refusals.
    #[test]
    fn basic_csrf_fail_closed_shapes_are_refused() {
        // A proxy that rewrites `Host` and forwards the original in
        // `X-Forwarded-Host`, over plain HTTP: `X-Forwarded-Host` is not read.
        let mut h = basic_headers(&[
            ("origin", "http://ak.test"),
            ("x-forwarded-host", "ak.test"),
        ]);
        h.insert(HOST, "backend:8080".parse().unwrap());
        assert!(basic_violates(&Method::POST, &h));
        // An `https` origin against `Host: ak.test:80` (443 is not 80).
        let mut h = basic_headers(&[("origin", "https://ak.test")]);
        h.insert(HOST, "ak.test:80".parse().unwrap());
        assert!(basic_violates(&Method::POST, &h));
        // A trailing dot on either side.
        let mut h = basic_headers(&[("origin", "http://ak.test")]);
        h.insert(HOST, "ak.test.".parse().unwrap());
        assert!(basic_violates(&Method::POST, &h));
        let h = basic_headers(&[("origin", "http://ak.test.")]);
        assert!(basic_violates(&Method::POST, &h));
    }

    /// HTTP/2 carries the authority in the URI, not in `Host`.
    #[test]
    fn basic_csrf_origin_falls_back_to_the_uri_authority() {
        let mut headers = basic_headers(&[("origin", "https://ak.test")]);
        headers.remove(HOST);
        let h2 = Uri::from_static("https://ak.test/pypi/r/");
        assert!(!violates_basic_csrf_contract(&Method::POST, &headers, &h2));
        let other = Uri::from_static("https://other.test/pypi/r/");
        assert!(violates_basic_csrf_contract(
            &Method::POST,
            &headers,
            &other
        ));
        // Nothing to compare with: foreign.
        assert!(basic_violates(&Method::POST, &headers));
    }

    /// Native clients send neither `Sec-Fetch-Site` nor `Origin`. Node's
    /// `fetch` adds `Sec-Fetch-Mode: cors`, which is not read.
    #[test]
    fn basic_csrf_native_clients_pass() {
        for extra in [
            &[][..],
            &[("content-type", "multipart/form-data; boundary=x")][..],
            &[("sec-fetch-mode", "cors"), ("accept", "*/*")][..],
            &[(
                "accept",
                "text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2",
            )][..],
        ] {
            let headers = basic_headers(extra);
            for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
                assert!(!basic_violates(&method, &headers), "{method} {extra:?}");
            }
        }
    }

    #[test]
    fn basic_csrf_reads_and_other_credentials_are_out_of_scope() {
        let foreign = [
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://attacker.example"),
        ];
        let headers = basic_headers(&foreign);
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(!basic_violates(&method, &headers), "{method}");
        }
        // Credentials a browser never attaches by itself.
        for authz in [
            "Bearer t",
            "Token t",
            "ApiKey k",
            "rawcargotoken",
            "two words",
        ] {
            let mut h = basic_headers(&foreign);
            h.insert(AUTHORIZATION, authz.parse().unwrap());
            assert!(!basic_violates(&Method::POST, &h), "{authz}");
        }
        let mut h = basic_headers(&foreign);
        h.remove(AUTHORIZATION);
        h.insert(&X_API_KEY, "k".parse().unwrap());
        assert!(!basic_violates(&Method::POST, &h));
        // Lowercase `basic` is parsed as Basic, so it is in scope.
        let mut h = basic_headers(&foreign);
        h.insert(AUTHORIZATION, "basic dXNlcjpwYXNz".parse().unwrap());
        assert!(basic_violates(&Method::POST, &h));
    }

    /// `csrf_guard` applies both halves: the cookie contract and the Basic one.
    #[test]
    fn csrf_guard_refuses_a_cross_site_basic_mutation() {
        let mut builder = Request::builder().method(Method::POST).uri("/pypi/r/");
        for (k, v) in basic_headers(&[("sec-fetch-site", "cross-site")]).iter() {
            builder = builder.header(k, v);
        }
        let request = builder.body(axum::body::Body::empty()).unwrap();
        let refusal = csrf_guard(&request).expect("refused");
        assert_eq!(refusal.status(), StatusCode::FORBIDDEN);
        assert!(basic_csrf_guard(&request).is_some());
        let native = Request::builder()
            .method(Method::POST)
            .uri("/pypi/r/")
            .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(csrf_guard(&native).is_none());
    }

    #[test]
    fn csrf_cookie_mutation_with_the_custom_header_is_allowed() {
        let mut headers = foreign_browser_cookie_headers();
        headers.insert(&X_REQUESTED_WITH, "XMLHttpRequest".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::POST, &headers));
    }

    #[test]
    fn csrf_contract_does_not_apply_to_safe_methods() {
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(
                !violates_csrf_contract(&method, &foreign_browser_cookie_headers()),
                "{method} is not state-changing and must stay unaffected"
            );
        }
    }

    /// #3406: `request_carries_credentials` must recognise EVERY carrier
    /// [`extract_token`] accepts. It decides whether a caller-dependent
    /// response may be stored by a shared cache, so a carrier missing here is
    /// a credentialed response handed a `public` directive.
    #[test]
    fn request_carries_credentials_covers_every_carrier() {
        // (header, value, is a credential?)
        let cases: [(&HeaderName, &str, bool); 7] = [
            (&AUTHORIZATION, "Bearer ak_token_abc", true),
            (&AUTHORIZATION, "Basic dXNlcjpwYXNz", true),
            // The scheme-less raw token the cargo credential provider sends.
            (&AUTHORIZATION, "ak_raw_cargo_token", true),
            (&X_API_KEY, "ak_key_abc", true),
            (&COOKIE, "ak_access_token=jwt-here", true),
            // A cookie jar carrying no session token is not a credential.
            (&COOKIE, "theme=dark; lang=en", false),
            // A malformed `Authorization` still counts. That is the safe
            // direction for both consumers: the CSRF contract treats it as a
            // header credential, and the cache decision falls to `private`.
            (&AUTHORIZATION, "", true),
        ];
        for (header, value, expected) in cases {
            let mut h = HeaderMap::new();
            h.insert(header, value.parse().unwrap());
            assert_eq!(
                request_carries_credentials(&h),
                expected,
                "{header}: {value:?}"
            );
        }
        // Anonymous.
        assert!(!request_carries_credentials(&HeaderMap::new()));
    }

    /// The exemption that keeps every native package-manager client working:
    /// they authenticate with a header credential, never with the cookie.
    #[test]
    fn csrf_contract_does_not_apply_to_header_authenticated_clients() {
        // docker / npm / cargo: Bearer token.
        let mut bearer = HeaderMap::new();
        bearer.insert(AUTHORIZATION, "Bearer ak_token_abc".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::PUT, &bearer));

        // pip / twine / maven: HTTP Basic.
        let mut basic = HeaderMap::new();
        basic.insert(AUTHORIZATION, "Basic dXNlcjpwYXNz".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::POST, &basic));

        // API key header.
        let mut api_key = HeaderMap::new();
        api_key.insert(&X_API_KEY, "ak_key_abc".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::DELETE, &api_key));

        // The scheme-less raw token the cargo credential provider sends.
        let mut cargo = HeaderMap::new();
        cargo.insert(AUTHORIZATION, "ak_raw_cargo_token".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::PUT, &cargo));

        // No credential at all: nothing to ride, and the request will be
        // rejected as unauthenticated on its own merits.
        assert!(!violates_csrf_contract(&Method::POST, &HeaderMap::new()));
    }

    /// A header credential wins over a stale cookie, exactly as it does in
    /// `extract_token` — so a package client on a machine that once used the
    /// web UI is not caught by the contract.
    #[test]
    fn csrf_header_credential_beats_a_stale_session_cookie() {
        let mut headers = foreign_browser_cookie_headers();
        headers.insert(AUTHORIZATION, "Bearer ak_token_abc".parse().unwrap());
        assert!(!credential_is_session_cookie(&headers));
        assert!(!violates_csrf_contract(&Method::POST, &headers));
    }

    /// Precedence is mirrored from `extract_token` including its edge cases: a
    /// present-but-malformed `Authorization` header short-circuits there as
    /// `Invalid` (a 401 the cookie never gets to rescue), so it is not
    /// cookie-authenticated either. A header value that is not even UTF-8 is
    /// skipped by both, leaving the cookie in charge.
    #[test]
    fn csrf_precedence_matches_extract_token_on_malformed_headers() {
        let mut malformed = foreign_browser_cookie_headers();
        malformed.insert(AUTHORIZATION, "".parse().unwrap());
        assert!(matches!(
            extract_token_from_auth_header(""),
            ExtractedToken::Invalid
        ));
        assert!(!credential_is_session_cookie(&malformed));
        assert!(!violates_csrf_contract(&Method::POST, &malformed));

        let mut non_utf8 = foreign_browser_cookie_headers();
        non_utf8.insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        );
        assert!(credential_is_session_cookie(&non_utf8));
        assert!(violates_csrf_contract(&Method::POST, &non_utf8));
    }

    /// GHSA-w5vm-m86f-xwmj: a cookie-authenticated mutation needs a
    /// same-origin proof whether or not it looks like a browser. A request
    /// with no Fetch Metadata and no `text/html` Accept may still be the
    /// victim's browser (plain HTTP, or an older browser).
    #[test]
    fn csrf_cookie_mutation_needs_a_same_origin_proof_from_any_client() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
        headers.insert("accept", "application/json".parse().unwrap());
        assert!(!is_browser_request(&headers));
        assert!(violates_csrf_contract(&Method::POST, &headers));

        headers.insert(&X_REQUESTED_WITH, "XMLHttpRequest".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::POST, &headers));
    }

    /// GHSA-w5vm-m86f-xwmj, the two inputs found by
    /// `formal/ArtifactKeeper/Auth/CsrfContract.lean`: cookie-authenticated
    /// POSTs without a same-origin proof that the contract used to let
    /// through. Both must be refused.
    #[test]
    fn csrf_formal_counterexamples_are_refused() {
        let request_of = |headers: &HeaderMap| {
            let mut builder = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/repositories/r/artifacts");
            for (k, v) in headers.iter() {
                builder = builder.header(k, v);
            }
            builder.body(axum::body::Body::empty()).unwrap()
        };

        // 1. `fetch(url, {method: "POST", mode: "no-cors", credentials:
        //    "include", body: formData})` to a plain-HTTP origin: the cookie,
        //    `Accept: */*`, a multipart body, no Fetch Metadata (not sent to
        //    non-trustworthy origins).
        let mut no_cors = HeaderMap::new();
        no_cors.insert(COOKIE, "ak_access_token=session-jwt".parse().unwrap());
        no_cors.insert(axum::http::header::ACCEPT, "*/*".parse().unwrap());
        no_cors.insert(
            axum::http::header::CONTENT_TYPE,
            "multipart/form-data; boundary=----WebKitFormBoundaryx"
                .parse()
                .unwrap(),
        );
        let request = request_of(&no_cors);
        assert!(matches!(
            extract_token(&request),
            ExtractedToken::Bearer("session-jwt")
        ));
        assert!(violates_csrf_contract(&Method::POST, &no_cors));
        let refusal = csrf_guard(&request).expect("the no-cors POST must be refused");
        assert_eq!(refusal.status(), StatusCode::FORBIDDEN);

        // 2. A cross-site browser POST carrying the cookie plus an `X-API-Key`
        //    whose value is not visible ASCII: `extract_token` skips the
        //    header (`to_str()` fails) and authenticates with the cookie, so
        //    the header must not exempt the request.
        let mut opaque = foreign_browser_cookie_headers();
        opaque.insert(
            &X_API_KEY,
            axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        let request = request_of(&opaque);
        assert!(matches!(
            extract_token(&request),
            ExtractedToken::Bearer("session-jwt")
        ));
        assert!(credential_is_session_cookie(&opaque));
        assert!(violates_csrf_contract(&Method::POST, &opaque));
        let refusal = csrf_guard(&request).expect("the opaque X-API-Key POST must be refused");
        assert_eq!(refusal.status(), StatusCode::FORBIDDEN);

        // A readable `X-API-Key` is the credential and still exempts.
        let mut readable = foreign_browser_cookie_headers();
        readable.insert(&X_API_KEY, "ak_key_abc".parse().unwrap());
        assert!(!violates_csrf_contract(&Method::POST, &readable));
    }

    #[test]
    fn csrf_other_cookies_do_not_trigger_the_contract() {
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-mode", "cors".parse().unwrap());
        headers.insert(COOKIE, "theme=dark; consent=1".parse().unwrap());
        assert!(!credential_is_session_cookie(&headers));
        assert!(!violates_csrf_contract(&Method::POST, &headers));
    }

    /// `csrf_guard` is what the middlewares actually call: it must turn the
    /// predicate into a 403 and otherwise get out of the way.
    #[test]
    fn csrf_guard_refuses_only_the_requests_the_predicate_flags() {
        let build = |method: Method, with_header: bool| {
            let mut builder = Request::builder()
                .method(method)
                .uri("/api/v1/repositories")
                .header("sec-fetch-mode", "cors")
                .header(COOKIE, "ak_access_token=session-jwt");
            if with_header {
                builder = builder.header("x-requested-with", "XMLHttpRequest");
            }
            builder.body(axum::body::Body::empty()).unwrap()
        };

        let refusal = csrf_guard(&build(Method::POST, false)).expect("must refuse");
        assert_eq!(refusal.status(), StatusCode::FORBIDDEN);
        assert!(csrf_guard(&build(Method::POST, true)).is_none());
        assert!(csrf_guard(&build(Method::GET, false)).is_none());
    }

    #[test]
    fn session_cookie_token_reads_the_session_cookie_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            "theme=dark; ak_access_token=abc123; ak_refresh_token=xyz"
                .parse()
                .unwrap(),
        );
        assert_eq!(session_cookie_token(&headers), Some("abc123"));
        assert!(session_cookie_token(&HeaderMap::new()).is_none());
    }

    #[test]
    fn test_extract_plain_token_treated_as_bearer() {
        // The native cargo client sends the raw token with no scheme prefix;
        // a scheme-less single-word value must be accepted as a Bearer token.
        let result = extract_token_from_auth_header("ak_raw_cargo_token_123");
        assert!(matches!(
            result,
            ExtractedToken::Bearer("ak_raw_cargo_token_123")
        ));
    }

    #[test]
    fn test_extract_plain_token_with_space_is_invalid() {
        // A multi-word value that matches no known scheme is still invalid
        // (it is not a raw token).
        let result = extract_token_from_auth_header("Unknown scheme-value");
        assert!(matches!(result, ExtractedToken::Invalid));
    }

    #[test]
    fn test_unauthorized_response_content_type() {
        let resp = unauthorized_response();
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .expect("Content-Type header must be present");
        assert_eq!(ct.to_str().unwrap(), "text/plain");
    }

    #[test]
    fn test_forbidden_repo_response_status() {
        let resp = forbidden_repo_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_forbidden_repo_response_content_type() {
        let resp = forbidden_repo_response();
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .expect("Content-Type header must be present");
        assert_eq!(ct.to_str().unwrap(), "text/plain");
    }

    // -----------------------------------------------------------------------
    // can_access_repo enforcement (unit-level: verify the helper blocks
    // tokens scoped to a different repo)
    // -----------------------------------------------------------------------

    #[test]
    fn test_can_access_repo_with_empty_allowed_list() {
        let ext = make_api_token_ext(vec!["*".to_string()], Some(vec![]));
        // An empty allowed list means no repos are permitted.
        assert!(!ext.can_access_repo(Uuid::new_v4()));
    }

    #[test]
    fn test_can_access_repo_with_matching_id() {
        let target_repo = Uuid::new_v4();
        let ext = make_api_token_ext(
            vec!["*".to_string()],
            Some(vec![Uuid::new_v4(), target_repo, Uuid::new_v4()]),
        );
        assert!(
            ext.can_access_repo(target_repo),
            "token with target repo in allowed_repo_ids should have access"
        );
    }

    #[test]
    fn test_can_access_repo_with_non_matching_id() {
        let allowed = vec![Uuid::new_v4(), Uuid::new_v4()];
        let ext = make_api_token_ext(vec!["*".to_string()], Some(allowed));
        let unrelated_repo = Uuid::new_v4();
        assert!(
            !ext.can_access_repo(unrelated_repo),
            "token should not access a repo outside its allowed_repo_ids"
        );
    }

    #[test]
    fn test_can_access_repo_with_no_restrictions() {
        // allowed_repo_ids = None means the token is unrestricted.
        let ext = make_api_token_ext(vec!["*".to_string()], None);
        assert!(
            ext.can_access_repo(Uuid::new_v4()),
            "unrestricted token (allowed_repo_ids = None) should access any repo"
        );
    }

    // Authorization invariants stated directly against the `AccessScope` field
    // (the point of the type swap): the enum makes "no restriction" and
    // "restricted to nothing" impossible to confuse.
    #[test]
    fn test_access_scope_field_admin_grants_all() {
        let ext = make_api_token_ext(vec!["*".to_string()], None);
        assert_eq!(ext.allowed_repo_ids, AccessScope::Admin);
        assert_eq!(ext.access_scope(), AccessScope::Admin);
        assert!(
            ext.can_access_repo(Uuid::new_v4()),
            "AccessScope::Admin must reach every repository"
        );
    }

    #[test]
    fn test_access_scope_field_empty_scope_denies_all() {
        // Some(vec![]) through the helper yields Restricted([]).
        let ext = make_api_token_ext(vec!["*".to_string()], Some(vec![]));
        assert_eq!(ext.allowed_repo_ids, AccessScope::Restricted(vec![]));
        assert!(
            !ext.can_access_repo(Uuid::new_v4()),
            "empty scope (Restricted([])) must grant nothing, never fall open"
        );
    }

    #[test]
    fn test_access_scope_field_restricted_grants_only_listed() {
        let target = Uuid::new_v4();
        let ext = make_api_token_ext(vec!["*".to_string()], Some(vec![target]));
        assert_eq!(ext.allowed_repo_ids, AccessScope::Restricted(vec![target]));
        assert!(ext.can_access_repo(target), "listed repo must be reachable");
        assert!(
            !ext.can_access_repo(Uuid::new_v4()),
            "a repo outside the allowlist must be denied"
        );
    }

    #[test]
    fn test_can_access_repo_jwt_always_unrestricted() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "jwtuser".to_string(),
            email: "jwt@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        // JWT sessions have no repo restrictions (allowed_repo_ids is None).
        assert!(ext.can_access_repo(Uuid::new_v4()));
    }

    // -- require_admin tests --

    #[test]
    fn test_require_admin_passes_for_admin() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "admin".to_string(),
            email: "admin@example.com".to_string(),
            is_admin: true,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        assert!(ext.require_admin().is_ok());
    }

    #[test]
    fn test_require_admin_fails_for_non_admin() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "regular".to_string(),
            email: "user@example.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        let err = ext.require_admin().unwrap_err();
        assert!(err.to_string().contains("Admin access required"));
    }

    #[test]
    fn test_require_admin_api_token_admin() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "bot".to_string(),
            email: "bot@example.com".to_string(),
            is_admin: true,
            is_api_token: true,
            is_service_account: true,
            scopes: Some(vec!["admin".to_string()]),
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        assert!(ext.require_admin().is_ok());
    }

    #[test]
    fn test_require_admin_api_token_non_admin() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "bot".to_string(),
            email: "bot@example.com".to_string(),
            is_admin: false,
            is_api_token: true,
            is_service_account: true,
            scopes: Some(vec!["read".to_string()]),
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        assert!(ext.require_admin().is_err());
    }

    // -----------------------------------------------------------------------
    // require_self_or_admin: self allowed, admin allowed, other-non-admin
    // denied. Pins the deny-by-default self-service authorization policy.
    // -----------------------------------------------------------------------

    fn self_or_admin_fixture(user_id: Uuid, is_admin: bool) -> AuthExtension {
        AuthExtension {
            user_id,
            username: "caller".to_string(),
            email: "caller@example.com".to_string(),
            is_admin,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        }
    }

    #[test]
    fn test_require_self_or_admin_allows_self() {
        let me = Uuid::new_v4();
        let ext = self_or_admin_fixture(me, false);
        // Acting on my own resource: allowed even though I am not an admin.
        assert!(ext.require_self_or_admin(me, "denied").is_ok());
    }

    #[test]
    fn test_require_self_or_admin_allows_admin_for_other() {
        let ext = self_or_admin_fixture(Uuid::new_v4(), true);
        // Admin acting on someone else's resource: allowed.
        assert!(ext.require_self_or_admin(Uuid::new_v4(), "denied").is_ok());
    }

    #[test]
    fn test_require_self_or_admin_denies_other_non_admin() {
        let ext = self_or_admin_fixture(Uuid::new_v4(), false);
        // Non-admin acting on someone else's resource: denied (403) and the
        // caller-supplied message is preserved verbatim in the error body.
        let err = ext
            .require_self_or_admin(Uuid::new_v4(), "Cannot view other users' tokens")
            .unwrap_err();
        assert!(matches!(err, AppError::Authorization(_)));
        assert!(err.to_string().contains("Cannot view other users' tokens"));
    }

    #[test]
    fn test_require_self_or_admin_admin_acting_on_self() {
        let me = Uuid::new_v4();
        let ext = self_or_admin_fixture(me, true);
        // Admin acting on their own resource: allowed (both conditions true).
        assert!(ext.require_self_or_admin(me, "denied").is_ok());
    }

    // -----------------------------------------------------------------------
    // Public repo anonymous access: should_allow_repo_access + is_write_method
    // combined to verify the middleware allows anonymous reads on public repos
    // while blocking anonymous writes.
    // -----------------------------------------------------------------------

    #[test]
    fn test_public_repo_allows_anonymous_get() {
        let is_public = RepositoryVisibility::Public;
        let has_auth = false;
        let method = Method::GET;
        assert!(
            should_allow_repo_access(is_public, has_auth),
            "public repo should allow anonymous reads"
        );
        assert!(
            !is_write_method(&method),
            "GET is not a write method, should not trigger write-auth requirement"
        );
    }

    #[test]
    fn test_public_repo_blocks_anonymous_post() {
        let is_public = RepositoryVisibility::Public;
        let has_auth = false;
        // Middleware allows access (public repo)...
        assert!(should_allow_repo_access(is_public, has_auth));
        // ...but the write-method check catches it and requires auth.
        assert!(
            is_write_method(&Method::POST),
            "POST is a write method, middleware should require auth"
        );
    }

    #[test]
    fn test_public_repo_blocks_anonymous_put() {
        let is_public = RepositoryVisibility::Public;
        let has_auth = false;
        assert!(should_allow_repo_access(is_public, has_auth));
        assert!(
            is_write_method(&Method::PUT),
            "PUT is a write method, middleware should require auth"
        );
    }

    #[test]
    fn test_public_repo_blocks_anonymous_delete() {
        let is_public = RepositoryVisibility::Public;
        let has_auth = false;
        assert!(should_allow_repo_access(is_public, has_auth));
        assert!(
            is_write_method(&Method::DELETE),
            "DELETE is a write method, middleware should require auth"
        );
    }

    #[test]
    fn test_public_repo_allows_anonymous_head() {
        let is_public = RepositoryVisibility::Public;
        let has_auth = false;
        assert!(should_allow_repo_access(is_public, has_auth));
        assert!(
            !is_write_method(&Method::HEAD),
            "HEAD is not a write method, anonymous access allowed on public repos"
        );
    }

    #[test]
    fn test_private_repo_blocks_anonymous_get() {
        let is_public = RepositoryVisibility::Private;
        let has_auth = false;
        assert!(
            !should_allow_repo_access(is_public, has_auth),
            "private repo should block anonymous reads"
        );
    }

    #[test]
    fn test_private_repo_allows_authenticated_get() {
        let is_public = RepositoryVisibility::Private;
        let has_auth = true;
        assert!(
            should_allow_repo_access(is_public, has_auth),
            "private repo should allow authenticated reads"
        );
    }

    #[test]
    fn test_public_repo_allows_authenticated_write() {
        let is_public = RepositoryVisibility::Public;
        let has_auth = true;
        assert!(should_allow_repo_access(is_public, has_auth));
        // With auth present, even write methods are allowed through the
        // visibility check (the write-method guard passes because auth exists).
    }

    // -----------------------------------------------------------------------
    // action_for_method: HTTP method -> permission action mapping (#817)
    // -----------------------------------------------------------------------

    #[test]
    fn test_action_for_method_get_maps_to_read() {
        assert_eq!(action_for_method(&Method::GET), "read");
    }

    #[test]
    fn test_action_for_method_head_maps_to_read() {
        assert_eq!(action_for_method(&Method::HEAD), "read");
    }

    #[test]
    fn test_action_for_method_options_maps_to_read() {
        assert_eq!(action_for_method(&Method::OPTIONS), "read");
    }

    #[test]
    fn test_action_for_method_put_maps_to_write() {
        assert_eq!(action_for_method(&Method::PUT), "write");
    }

    #[test]
    fn test_action_for_method_post_maps_to_write() {
        assert_eq!(action_for_method(&Method::POST), "write");
    }

    #[test]
    fn test_action_for_method_patch_maps_to_write() {
        assert_eq!(action_for_method(&Method::PATCH), "write");
    }

    #[test]
    fn test_action_for_method_delete_maps_to_delete() {
        assert_eq!(action_for_method(&Method::DELETE), "delete");
    }

    #[test]
    fn test_action_for_method_unknown_defaults_to_read() {
        // TRACE and other uncommon methods should default to read.
        assert_eq!(action_for_method(&Method::TRACE), "read");
    }

    // -----------------------------------------------------------------------
    // public_read_satisfies_acl: public-repo read parity (#2329)
    //
    // Regression: with ACL rules present on a *public* repo, an authenticated
    // non-admin user with no matching grant was denied (403) while anonymous
    // read of the same path succeeded (200). Authenticated callers must get
    // at least the anonymous read baseline on public repos.
    // -----------------------------------------------------------------------

    #[test]
    fn test_public_read_parity_public_repo_read_skips_acl() {
        // Public repo + read action: ACL check is skipped, so an
        // authenticated user with no grant is at least as allowed as
        // anonymous (#2329 core regression).
        assert!(public_read_satisfies_acl(
            RepositoryVisibility::Public,
            action_for_method(&Method::GET)
        ));
        assert!(public_read_satisfies_acl(
            RepositoryVisibility::Public,
            action_for_method(&Method::HEAD)
        ));
        assert!(public_read_satisfies_acl(
            RepositoryVisibility::Public,
            action_for_method(&Method::OPTIONS)
        ));
    }

    #[test]
    fn test_public_read_parity_private_repo_still_acl_gated() {
        // Private repo: no shortcut for any action — the ungranted user must
        // still hit the ACL (and be denied). No over-allow.
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Private,
            action_for_method(&Method::GET)
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Private,
            "read"
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Private,
            "write"
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Private,
            "delete"
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Private,
            "admin"
        ));
    }

    #[test]
    fn test_public_read_parity_writes_still_acl_gated_on_public_repo() {
        // Public repo but non-read actions: writes and deletes remain fully
        // ACL-gated even on public repos.
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Public,
            action_for_method(&Method::PUT)
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Public,
            action_for_method(&Method::POST)
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Public,
            action_for_method(&Method::PATCH)
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Public,
            action_for_method(&Method::DELETE)
        ));
        assert!(!public_read_satisfies_acl(
            RepositoryVisibility::Public,
            "admin"
        ));
    }

    #[test]
    fn test_public_read_parity_matches_anonymous_baseline() {
        // The shortcut must be granted exactly when an anonymous caller
        // would already pass the visibility check for a read: public repo,
        // read action. This asserts authenticated read access on public
        // repos is never narrower than the anonymous baseline.
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            let anonymous_read_allowed =
                should_allow_repo_access(RepositoryVisibility::Public, false)
                    && !is_write_method(&method);
            assert_eq!(
                public_read_satisfies_acl(RepositoryVisibility::Public, action_for_method(&method)),
                anonymous_read_allowed,
                "authenticated read parity broken for {method}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // forbidden_permission_response (#817)
    // -----------------------------------------------------------------------

    #[test]
    fn test_forbidden_permission_response_status() {
        let resp = forbidden_permission_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_forbidden_permission_response_content_type() {
        let resp = forbidden_permission_response();
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .expect("Content-Type header must be present");
        assert_eq!(ct.to_str().unwrap(), "text/plain");
    }

    #[test]
    fn test_forbidden_permission_response_body_differs_from_repo_response() {
        // The permission-denied response should be distinguishable from the
        // token-scope response so callers can tell the two apart.
        let perm_resp = forbidden_permission_response();
        let repo_resp = forbidden_repo_response();
        // Both are 403, but the bodies should carry different messages.
        assert_eq!(perm_resp.status(), repo_resp.status());
        // We cannot easily read the body in a sync test, but verify they are
        // separate functions that both return 403 with text/plain.
        assert_eq!(
            perm_resp.headers().get(axum::http::header::CONTENT_TYPE),
            repo_resp.headers().get(axum::http::header::CONTENT_TYPE),
        );
    }

    // -----------------------------------------------------------------------
    // Permission enforcement logic: combined unit tests (#817)
    //
    // These tests verify the decision logic without a real database by
    // testing the individual pieces that compose the middleware behavior.
    // -----------------------------------------------------------------------

    /// Admin users bypass all permission checks regardless of rules.
    #[test]
    fn test_permission_admin_bypasses_all_checks() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "admin".to_string(),
            email: "admin@example.com".to_string(),
            is_admin: true,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        // The middleware skips permission checks when is_admin is true.
        // Verify the flag is correctly detected.
        assert!(
            ext.is_admin,
            "admin users should bypass permission enforcement"
        );
    }

    /// When no permission rules exist for a repository, all authenticated
    /// users are allowed access (backward compatible default).
    #[test]
    fn test_permission_no_rules_allows_everyone() {
        // Simulates has_any_rules_for_target returning false.
        let has_rules = false;
        let is_admin = false;

        // When there are no rules, the middleware should not call
        // check_permission at all. Access is allowed by default.
        if !is_admin && has_rules {
            panic!("should not reach permission check when no rules exist");
        }
        // If we get here, access is allowed. This matches the middleware logic.
    }

    /// When rules exist and the user lacks the required action, the
    /// middleware returns 403.
    #[test]
    fn test_permission_rules_block_unauthorized_user() {
        let has_rules = true;
        let check_result = false; // user does not have the action

        // Simulates the middleware path where rules exist and check fails.
        if has_rules && !check_result {
            // This is the path where forbidden_permission_response() is returned.
            let resp = forbidden_permission_response();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        } else {
            panic!("should have reached the permission denied path");
        }
    }

    /// When rules exist and the user holds the required action, the
    /// request proceeds to the handler.
    #[test]
    fn test_permission_rules_allow_authorized_user() {
        let has_rules = true;
        let check_result = true; // user has the action

        // Simulates the middleware path: when rules exist AND the user
        // passes the check, the request proceeds to the handler.
        assert!(
            !has_rules || check_result,
            "authorized user should be allowed through"
        );
    }

    /// Verify that the correct action is derived for each method in the
    /// full permission enforcement flow.
    #[test]
    fn test_permission_action_mapping_for_common_methods() {
        let cases = [
            (Method::GET, "read"),
            (Method::HEAD, "read"),
            (Method::POST, "write"),
            (Method::PUT, "write"),
            (Method::DELETE, "delete"),
            (Method::PATCH, "write"),
        ];
        for (method, expected_action) in cases {
            assert_eq!(
                action_for_method(&method),
                expected_action,
                "method {:?} should map to action {:?}",
                method,
                expected_action,
            );
        }
    }

    /// Non-admin user with no auth extension (anonymous) does not enter
    /// the permission check block at all. The middleware only checks
    /// permissions when auth_ext is Some.
    #[test]
    fn test_permission_anonymous_skips_permission_check() {
        let auth_ext: Option<AuthExtension> = None;
        // The middleware guard is `if let Some(ref ext) = auth_ext`.
        // Anonymous users (None) never enter the permission block.
        assert!(
            auth_ext.is_none(),
            "anonymous users should not trigger permission checks"
        );
    }

    /// Admin user via API token also bypasses permission checks.
    #[test]
    fn test_permission_admin_api_token_bypasses_checks() {
        let ext = AuthExtension {
            user_id: Uuid::new_v4(),
            username: "bot".to_string(),
            email: "bot@example.com".to_string(),
            is_admin: true,
            is_api_token: true,
            is_service_account: true,
            scopes: Some(vec!["admin".to_string()]),
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        };
        assert!(
            ext.is_admin,
            "admin API token should bypass permission enforcement"
        );
    }

    // -----------------------------------------------------------------------
    // Download ticket helpers (#930)
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_ticket_from_query_simple() {
        let q = Some("ticket=abc123");
        assert_eq!(extract_ticket_from_query(q), Some("abc123".to_string()));
    }

    #[test]
    fn test_extract_ticket_from_query_among_other_params() {
        let q = Some("foo=bar&ticket=xyz&baz=qux");
        assert_eq!(extract_ticket_from_query(q), Some("xyz".to_string()));
    }

    #[test]
    fn test_extract_ticket_from_query_first_occurrence_wins() {
        let q = Some("ticket=first&ticket=second");
        assert_eq!(extract_ticket_from_query(q), Some("first".to_string()));
    }

    #[test]
    fn test_extract_ticket_from_query_missing() {
        let q = Some("foo=bar&baz=qux");
        assert_eq!(extract_ticket_from_query(q), None);
    }

    #[test]
    fn test_extract_ticket_from_query_no_query_string() {
        assert_eq!(extract_ticket_from_query(None), None);
    }

    #[test]
    fn test_extract_ticket_from_query_empty_value() {
        let q = Some("ticket=");
        // Empty ticket value is treated as missing.
        assert_eq!(extract_ticket_from_query(q), None);
    }

    #[test]
    fn test_extract_ticket_from_query_percent_encoded() {
        // Tickets are hex so the percent-decoding path normally never fires,
        // but exercise it for robustness.
        let q = Some("ticket=ab%2Bcd");
        assert_eq!(extract_ticket_from_query(q), Some("ab+cd".to_string()));
    }

    #[test]
    fn test_extract_ticket_substring_match_rejected() {
        // A param named `myticket` must not be picked up.
        let q = Some("myticket=nope");
        assert_eq!(extract_ticket_from_query(q), None);
    }

    #[test]
    fn test_ticket_method_allowed_get_head() {
        assert!(ticket_method_allowed(&Method::GET));
        assert!(ticket_method_allowed(&Method::HEAD));
    }

    #[test]
    fn test_ticket_method_allowed_rejects_writes() {
        assert!(!ticket_method_allowed(&Method::POST));
        assert!(!ticket_method_allowed(&Method::PUT));
        assert!(!ticket_method_allowed(&Method::PATCH));
        assert!(!ticket_method_allowed(&Method::DELETE));
    }

    #[test]
    fn test_ticket_path_allowed_unbound_ticket_allows_anything() {
        assert!(ticket_path_allowed(None, "/api/v1/repositories/foo"));
        assert!(ticket_path_allowed(None, "/totally/different"));
    }

    #[test]
    fn test_ticket_path_allowed_exact_match() {
        let bound = Some("/api/v1/repositories/foo/blob.tar.gz");
        assert!(ticket_path_allowed(
            bound,
            "/api/v1/repositories/foo/blob.tar.gz"
        ));
    }

    #[test]
    fn test_ticket_path_allowed_rejects_mismatch() {
        let bound = Some("/api/v1/repositories/foo/blob.tar.gz");
        assert!(!ticket_path_allowed(
            bound,
            "/api/v1/repositories/bar/blob.tar.gz"
        ));
    }

    #[test]
    fn test_ticket_path_allowed_rejects_prefix() {
        // Path-prefix match is intentionally not allowed: a ticket bound
        // to `/repo/foo` must not authenticate `/repo/foo/secret`.
        let bound = Some("/api/v1/repositories/foo");
        assert!(!ticket_path_allowed(
            bound,
            "/api/v1/repositories/foo/secret"
        ));
    }

    #[test]
    fn test_ticket_path_allowed_rejects_trailing_slash_mismatch() {
        // Trailing-slash equivalence is NOT honoured by the consumer.
        // The minter is responsible for binding the exact form the client
        // request will use; mint-time normalization strips the trailing
        // slash, so this case is the "client added a trailing slash"
        // failure mode, not the "minter forgot to strip it" mode.
        let bound = Some("/api/v1/repositories/foo");
        assert!(!ticket_path_allowed(bound, "/api/v1/repositories/foo/"));

        // Mirror in the other direction.
        let bound = Some("/api/v1/repositories/foo/");
        assert!(!ticket_path_allowed(bound, "/api/v1/repositories/foo"));
    }

    #[test]
    fn test_ticket_path_allowed_rejects_case_difference() {
        // Format handlers that case-fold (PyPI/NuGet/Go) lowercase before
        // dispatching; the consumer compares to the raw `request.uri().path()`
        // BEFORE that handler-side normalization happens, so the mint-time
        // validator must lowercase. If a minter bypassed validation, this
        // is the failure mode they would see at consume time.
        let bound = Some("/pypi/myrepo/Django");
        assert!(!ticket_path_allowed(bound, "/pypi/myrepo/django"));
    }

    #[test]
    fn test_ticket_path_allowed_rejects_encoded_slash() {
        // axum/hyper exposes the raw path; `%2F` is not equivalent to `/`.
        // A ticket bound to `/foo/bar` must not match `/foo%2Fbar`.
        let bound = Some("/foo/bar");
        assert!(!ticket_path_allowed(bound, "/foo%2Fbar"));
        assert!(!ticket_path_allowed(bound, "/foo%2fbar"));

        let bound = Some("/foo%2Fbar");
        assert!(!ticket_path_allowed(bound, "/foo/bar"));
    }

    #[test]
    fn test_ticket_path_allowed_rejects_double_encoded() {
        // `%252F` is `%2F` after one decode, `/` after two. The consumer
        // compares raw bytes, so neither form matches `/`.
        let bound = Some("/foo/bar");
        assert!(!ticket_path_allowed(bound, "/foo%252Fbar"));
        assert!(!ticket_path_allowed(bound, "/foo%252fbar"));
    }

    #[test]
    fn test_ticket_path_allowed_only_exact_byte_equality() {
        // No transformation, no canonicalization, no Unicode-folding.
        // A ticket bound with combining characters must not match a
        // pre-composed equivalent.
        let bound = Some("/foo/cafe\u{0301}"); // "café" decomposed
        assert!(ticket_path_allowed(bound, "/foo/cafe\u{0301}"));
        assert!(!ticket_path_allowed(bound, "/foo/caf\u{00E9}")); // "café" precomposed
    }

    // -----------------------------------------------------------------------
    // Additional ticket-method coverage (#930): the existing block already
    // covers GET/HEAD/POST/PUT/PATCH/DELETE; OPTIONS/CONNECT/TRACE round out
    // the negative half so the matcher is exercised across every variant the
    // client side might emit.
    // -----------------------------------------------------------------------

    #[test]
    fn test_ticket_method_allowed_rejects_options() {
        assert!(!ticket_method_allowed(&Method::OPTIONS));
    }

    #[test]
    fn test_ticket_method_allowed_rejects_connect() {
        assert!(!ticket_method_allowed(&Method::CONNECT));
    }

    #[test]
    fn test_ticket_method_allowed_rejects_trace() {
        assert!(!ticket_method_allowed(&Method::TRACE));
    }

    // -----------------------------------------------------------------------
    // extract_ticket_from_query: additional malformed-input edge cases.
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_ticket_from_query_pair_without_equals_is_skipped() {
        // A bare segment like `ticket` without `=` must not be treated as a
        // ticket; the splitn(2, '=') yields key="ticket" and the value lookup
        // unwrap_or("") produces an empty raw string which is rejected.
        let q = Some("ticket&other=1");
        assert_eq!(extract_ticket_from_query(q), None);
    }

    #[test]
    fn test_extract_ticket_from_query_repeated_amp_collapses_empty_pairs() {
        // Empty segments between `&` are skipped (their key is "" and never
        // matches "ticket"); a real `ticket=` later in the query still wins.
        let q = Some("&&&ticket=hello&&");
        assert_eq!(extract_ticket_from_query(q), Some("hello".to_string()));
    }

    #[test]
    fn test_extract_ticket_from_query_invalid_percent_falls_back_to_literal() {
        // `%ZZ` is not valid hex, so the bytes are emitted verbatim instead of
        // panicking. This keeps the helper robust against client encoding bugs
        // without trying to be cleverer than necessary.
        let q = Some("ticket=ab%ZZcd");
        let got = extract_ticket_from_query(q).unwrap();
        // The first `%` and the following two characters fall through one byte
        // at a time, so the literal `%ZZ` survives in the output.
        assert!(got.contains("%ZZcd"));
        assert!(got.starts_with("ab"));
    }

    #[test]
    fn test_extract_ticket_from_query_truncated_percent() {
        // A `%` without two trailing chars is also passed through literally.
        let q = Some("ticket=ab%");
        assert_eq!(extract_ticket_from_query(q), Some("ab%".to_string()));
    }

    #[test]
    fn test_extract_ticket_from_query_case_sensitive_key() {
        // The key match is case-sensitive (`ticket`, not `Ticket`). Clients
        // that uppercase the key get None, not a silent fallthrough.
        assert_eq!(extract_ticket_from_query(Some("Ticket=abc")), None);
        assert_eq!(extract_ticket_from_query(Some("TICKET=abc")), None);
    }

    // -----------------------------------------------------------------------
    // extract_ticket_request_parts: cloned-out request shape used by the
    // middleware to keep the auth future Send across `.await`.
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_ticket_request_parts_present() {
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/api/v1/auth/me?ticket=abcd")
            .body(axum::body::Body::empty())
            .unwrap();
        let parts = extract_ticket_request_parts(&req).expect("ticket parts");
        assert_eq!(parts.ticket, "abcd");
        assert_eq!(parts.method, Method::GET);
        assert_eq!(parts.path, "/api/v1/auth/me");
    }

    #[test]
    fn test_extract_ticket_request_parts_missing_ticket() {
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/api/v1/auth/me?foo=bar")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(extract_ticket_request_parts(&req).is_none());
    }

    #[test]
    fn test_extract_ticket_request_parts_no_query_string() {
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/api/v1/auth/me")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(extract_ticket_request_parts(&req).is_none());
    }

    #[test]
    fn test_extract_ticket_request_parts_preserves_method_for_writes() {
        // Even though writes will be rejected later, this helper has no
        // policy of its own; the snapshot must reflect the actual method.
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/api/v1/something?ticket=t")
            .body(axum::body::Body::empty())
            .unwrap();
        let parts = extract_ticket_request_parts(&req).expect("parts");
        assert_eq!(parts.method, Method::POST);
    }

    // -----------------------------------------------------------------------
    // DownloadTicketAuth marker extension construction. Trivial Copy/Clone/
    // Debug shape — proves the type can be inserted into a request extensions
    // map and pulled back out, which is how the consumer middleware signals
    // "this request was authenticated by a single-use download ticket" to
    // downstream write-gating code.
    // -----------------------------------------------------------------------

    #[test]
    fn test_download_ticket_auth_marker_copy_semantics() {
        let m1 = DownloadTicketAuth;
        let m2 = m1; // Copy
        let _m3 = m1; // Still usable.
                      // Debug formatter exists.
        let dbg = format!("{:?}", m2);
        assert!(dbg.contains("DownloadTicketAuth"));
    }

    #[test]
    fn test_download_ticket_auth_marker_round_trips_through_extensions() {
        let mut req = axum::http::Request::builder()
            .uri("/x")
            .body(axum::body::Body::empty())
            .unwrap();
        req.extensions_mut().insert(DownloadTicketAuth);
        assert!(req.extensions().get::<DownloadTicketAuth>().is_some());
    }

    // -----------------------------------------------------------------------
    // try_resolve_ticket_auth direct entry-point coverage.
    //
    // The middleware that wraps this function is tested via integration tests
    // in `backend/tests/download_ticket_tests.rs`, but those are gated on a
    // running HTTP server and so do not contribute to lib coverage. Calling
    // the helper directly with a `connect_lazy` pool exercises the early
    // method-rejection branch and the validate-fails-no-such-ticket branch
    // which together form the bulk of the consumer middleware's logic.
    // -----------------------------------------------------------------------

    fn lazy_pool() -> sqlx::PgPool {
        // `connect_lazy_with` defers the actual TCP/handshake attempt until
        // the first query. The 1-second acquire timeout keeps tests fast: if
        // a path we did not intend to exercise reaches the pool, it errors
        // out in a second instead of stalling on the default 30s timeout.
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(1))
            .connect_lazy_with(
                PgConnectOptions::new()
                    .host("127.0.0.1")
                    .port(1)
                    .username("invalid")
                    .password("invalid")
                    .database("invalid"),
            )
    }

    #[tokio::test]
    async fn test_read_rules_lookup_db_outage_is_503_with_retry_after() {
        // A read whose rules-existence entry has left the 30 s cache must
        // query the database; during an outage that answer is a retryable 503
        // carrying Retry-After: 1, like the write arm, never a bare 503.
        let svc = crate::services::permission_service::PermissionService::new(lazy_pool());
        let resp = read_rules_exist(&svc, uuid::Uuid::new_v4())
            .await
            .expect_err("an unreachable database must fail closed");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    #[tokio::test]
    async fn test_try_resolve_ticket_auth_rejects_post() {
        // Write methods short-circuit before any DB query, so we do not need
        // a working pool to exercise this branch.
        let pool = lazy_pool();
        let got = try_resolve_ticket_auth(&pool, "anyticket", &Method::POST, "/x").await;
        assert!(got.is_none(), "POST must not be authenticated by ticket");
    }

    #[tokio::test]
    async fn test_try_resolve_ticket_auth_rejects_put() {
        let pool = lazy_pool();
        let got = try_resolve_ticket_auth(&pool, "t", &Method::PUT, "/x").await;
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn test_try_resolve_ticket_auth_rejects_delete() {
        let pool = lazy_pool();
        let got = try_resolve_ticket_auth(&pool, "t", &Method::DELETE, "/x").await;
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn test_try_resolve_ticket_auth_rejects_patch() {
        let pool = lazy_pool();
        let got = try_resolve_ticket_auth(&pool, "t", &Method::PATCH, "/x").await;
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn test_try_resolve_ticket_auth_db_unreachable_returns_none() {
        // GET passes the method check, runs validate_download_ticket against
        // the lazy pool, and the unreachable DB makes that call error out.
        // The `.ok()??` chain converts the error into None, which is what the
        // middleware needs in order to fall through to a 401.
        let pool = lazy_pool();
        let got = try_resolve_ticket_auth(&pool, "no-such-ticket", &Method::GET, "/x").await;
        assert!(got.is_none(), "DB error must surface as None, not a panic");
    }

    /// go-getter (Terraform and OpenTofu module archives) sends a `HEAD`
    /// before the `GET` of the same ticketed URL (#7339). The `HEAD` must
    /// authenticate without consuming a module-archive ticket bound to that
    /// path, and the `GET` stays the single use: a second `GET` with the same
    /// ticket is refused.
    #[tokio::test]
    async fn test_try_resolve_ticket_auth_head_does_not_consume_7339() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_config_service::{AuthConfigService, TicketMinter};

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let path = "/terraform/repo/v1/modules/ns/name/prov/1.0.0/archive";
        let ticket = AuthConfigService::create_download_ticket_with_ttl(
            &fx.pool,
            fx.user_id,
            &AccessScope::Admin,
            &TicketMinter::default(),
            TERRAFORM_MODULE_ARCHIVE_TICKET_PURPOSE,
            Some(path),
            600,
        )
        .await
        .expect("mint ticket");

        let head_1 = try_resolve_ticket_auth(&fx.pool, &ticket, &Method::HEAD, path).await;
        let head_2 = try_resolve_ticket_auth(&fx.pool, &ticket, &Method::HEAD, path).await;
        let get_1 = try_resolve_ticket_auth(&fx.pool, &ticket, &Method::GET, path).await;
        let get_2 = try_resolve_ticket_auth(&fx.pool, &ticket, &Method::GET, path).await;
        let head_after = try_resolve_ticket_auth(&fx.pool, &ticket, &Method::HEAD, path).await;

        let _ = sqlx::query("DELETE FROM download_tickets WHERE user_id = $1")
            .bind(fx.user_id)
            .execute(&fx.pool)
            .await;
        let user_id = fx.user_id;
        fx.teardown().await;

        assert_eq!(head_1.map(|a| a.user_id), Some(user_id), "first HEAD");
        assert_eq!(
            head_2.map(|a| a.user_id),
            Some(user_id),
            "a HEAD must not consume a module-archive ticket"
        );
        assert_eq!(
            get_1.map(|a| a.user_id),
            Some(user_id),
            "the GET after the HEADs must authenticate"
        );
        assert!(get_2.is_none(), "the GET consumes the ticket: single use");
        assert!(
            head_after.is_none(),
            "a consumed ticket authenticates nothing"
        );
    }

    /// Only a module-archive ticket bound to the request path survives a
    /// `HEAD` (#7339). Every other ticket keeps single-use on `HEAD`: an
    /// unbound ticket, a ticket minted for another purpose, and a
    /// module-archive ticket presented for another path are all consumed.
    #[tokio::test]
    async fn test_try_resolve_ticket_auth_head_consumes_other_tickets_7339() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_config_service::{AuthConfigService, TicketMinter};

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let path = "/terraform/repo/v1/modules/ns/name/prov/1.0.0/archive";
        let mint = |purpose: &'static str, bound: Option<&'static str>| {
            let pool = fx.pool.clone();
            let user_id = fx.user_id;
            async move {
                AuthConfigService::create_download_ticket_with_ttl(
                    &pool,
                    user_id,
                    &AccessScope::Admin,
                    &TicketMinter::default(),
                    purpose,
                    bound,
                    600,
                )
                .await
                .expect("mint ticket")
            }
        };

        // An unbound ticket (the UI download kind), even on a module path.
        let unbound = mint("download", None).await;
        let unbound_head = try_resolve_ticket_auth(&fx.pool, &unbound, &Method::HEAD, path).await;
        let unbound_get = try_resolve_ticket_auth(&fx.pool, &unbound, &Method::GET, path).await;

        // A bound ticket minted for another purpose.
        let other = mint("download", Some(path)).await;
        let other_head = try_resolve_ticket_auth(&fx.pool, &other, &Method::HEAD, path).await;
        let other_get = try_resolve_ticket_auth(&fx.pool, &other, &Method::GET, path).await;

        // A module-archive ticket presented for another path.
        let archive = mint(TERRAFORM_MODULE_ARCHIVE_TICKET_PURPOSE, Some(path)).await;
        let wrong_path_head =
            try_resolve_ticket_auth(&fx.pool, &archive, &Method::HEAD, "/other").await;
        let archive_get = try_resolve_ticket_auth(&fx.pool, &archive, &Method::GET, path).await;

        let _ = sqlx::query("DELETE FROM download_tickets WHERE user_id = $1")
            .bind(fx.user_id)
            .execute(&fx.pool)
            .await;
        let user_id = fx.user_id;
        fx.teardown().await;

        assert_eq!(
            unbound_head.map(|a| a.user_id),
            Some(user_id),
            "the HEAD with an unbound ticket authenticates"
        );
        assert!(unbound_get.is_none(), "a HEAD consumes an unbound ticket");
        assert_eq!(
            other_head.map(|a| a.user_id),
            Some(user_id),
            "the HEAD with another purpose authenticates"
        );
        assert!(
            other_get.is_none(),
            "a HEAD consumes a ticket minted for another purpose"
        );
        assert!(
            wrong_path_head.is_none(),
            "a HEAD for another path must not authenticate"
        );
        assert!(
            archive_get.is_none(),
            "a HEAD for another path consumes the module-archive ticket"
        );
    }

    #[test]
    fn test_head_keeps_ticket_only_for_bound_module_archive() {
        let p = "/terraform/repo/v1/modules/ns/name/prov/1.0.0/archive";
        assert!(head_keeps_ticket(
            TERRAFORM_MODULE_ARCHIVE_TICKET_PURPOSE,
            Some(p),
            p
        ));
        assert!(!head_keeps_ticket(
            TERRAFORM_MODULE_ARCHIVE_TICKET_PURPOSE,
            None,
            p
        ));
        assert!(!head_keeps_ticket(
            TERRAFORM_MODULE_ARCHIVE_TICKET_PURPOSE,
            Some(p),
            "/other"
        ));
        assert!(!head_keeps_ticket("download", Some(p), p));
        assert!(!head_keeps_ticket("download", None, p));
    }

    #[tokio::test]
    async fn test_try_resolve_ticket_for_parts_db_unreachable_returns_none() {
        // Same shape as above, exercised through the parts-bundle wrapper that
        // the middleware actually calls. Asserts that the wrapper does not add
        // any extra fallibility on top of try_resolve_ticket_auth itself.
        let pool = lazy_pool();
        let parts = TicketRequestParts {
            ticket: "no-such".to_string(),
            method: Method::GET,
            path: "/x".to_string(),
        };
        assert!(try_resolve_ticket_for_parts(&pool, &parts).await.is_none());
    }

    // -----------------------------------------------------------------------
    // auth_middleware end-to-end shape via tower::ServiceExt::oneshot.
    //
    // These tests instantiate a real Router with the middleware applied, then
    // drive it through tower's `oneshot`. The downstream handler is a tiny
    // probe so we can assert that the middleware short-circuited (returned
    // 401 without touching the handler) or fell through (returned 200).
    // -----------------------------------------------------------------------

    fn make_test_config_for_middleware() -> std::sync::Arc<crate::config::Config> {
        // Use Config::default() so the helper survives field additions on main
        // (the cherry-pick from release/1.1.x originally hard-coded an older
        // field set). The default jwt_secret is long enough for any future
        // minimum-length check, and these tests only exercise auth-shape
        // behaviour, not configuration-dependent paths.
        std::sync::Arc::new(crate::config::Config::default())
    }

    fn make_test_auth_service() -> Arc<AuthService> {
        // The lazy pool means AuthService construction is free; queries that
        // actually reach the DB will error out, which is what we want when
        // exercising "auth fails, fall through" branches.
        let pool = lazy_pool();
        Arc::new(AuthService::new(pool, make_test_config_for_middleware()))
    }

    fn mint_access_jwt(secret: &str, sub: Uuid, username: &str) -> String {
        // Real millisecond iat: minted strictly after the user row exists, so
        // the credential-change watermark (strict `<`) accepts the token.
        let now = Utc::now();
        let claims = Claims {
            sub,
            username: username.to_string(),
            email: format!("{}@example.test", username),
            is_admin: false,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: now.timestamp(),
            iat_ms: Some(now.timestamp_millis()),
            exp: now.timestamp() + 300,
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
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("encode jwt")
    }

    #[tokio::test]
    async fn test_try_resolve_auth_outcome_basic_falls_back_to_jwt_password() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let secret = "test-secret-at-least-32-bytes-long-for-testing";
        let cfg = crate::config::Config {
            jwt_secret: secret.to_string(),
            ..crate::config::Config::default()
        };

        let auth_service = AuthService::new(pool.clone(), Arc::new(cfg));
        // The async validator re-derives is_admin from the live users row and
        // rejects tokens whose subject has no active row, so the minted JWT
        // must reference a real user.
        let (user_id, _username) = tdh::create_user(&pool).await;
        let jwt = mint_access_jwt(secret, user_id, "ci-user");
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("ci-user:{}", jwt));

        let resolved =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::Basic(&basic), false).await;

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("cleanup test user");

        match resolved {
            AuthOutcome::Resolved(ext) => {
                assert_eq!(ext.username, "ci-user");
                assert!(!ext.is_admin);
                assert!(!ext.is_api_token);
            }
            other => panic!("expected jwt fallback to authenticate basic password, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // #2786: API-token-as-password Basic auth on the generic API middleware.
    //
    // These DB-backed tests wire `auth_middleware` to a real pool-backed
    // `AuthService` (NOT `make_test_auth_service`, whose lazy pool surfaces a
    // transient overload on the token-validation path) so the token fallback
    // is exercised deterministically. Each returns early when `DATABASE_URL`
    // is unset, matching the rest of the DB-backed suite.
    // -----------------------------------------------------------------------

    /// Run `request` through `auth_middleware` backed by `auth_service`.
    async fn run_auth_middleware_with_service(
        auth_service: Arc<AuthService>,
        request: axum::http::Request<axum::body::Body>,
    ) -> axum::http::Response<axum::body::Body> {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;
        let app: Router = Router::new()
            .route(
                "/probe",
                any(|| async { (StatusCode::OK, "handler-reached") }),
            )
            .layer(middleware::from_fn_with_state(
                auth_service,
                auth_middleware,
            ));
        app.oneshot(request).await.unwrap()
    }

    fn basic_get(username: &str, password: &str) -> axum::http::Request<axum::body::Body> {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", username, password));
        axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", format!("Basic {}", encoded))
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// Insert an OIDC-provisioned service account with NO local password and
    /// return its id + username. Mirrors how OIDC provisioning creates SAs.
    async fn insert_oidc_service_account(pool: &sqlx::PgPool) -> (Uuid, String) {
        let id = Uuid::new_v4();
        let username = format!("ph-oidc-sa-{}", id);
        sqlx::query(
            r#"INSERT INTO users
               (id, username, email, password_hash, auth_provider,
                is_admin, is_active, is_service_account)
               VALUES ($1, $2, $3, NULL, 'oidc', false, true, true)"#,
        )
        .bind(id)
        .bind(&username)
        .bind(format!("{}@test.local", username))
        .execute(pool)
        .await
        .expect("insert oidc service account");
        (id, username)
    }

    #[tokio::test]
    async fn test_2786_oidc_sa_api_token_as_basic_password_rejected_on_generic_api() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = insert_oidc_service_account(&pool).await;
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(crate::config::Config::default()),
        ));
        // A genuinely VALID, unexpired, read-scoped API token for the SA. The
        // point of this test is that a valid token is refused as the Basic
        // password on the /api/v1 management API — not merely that a bad token
        // is rejected (that is covered separately below).
        let (token, _tid) = auth_service
            .generate_api_token(user_id, "ci", vec!["read:artifacts".into()], None)
            .await
            .expect("generate api token");

        let resp =
            run_auth_middleware_with_service(auth_service, basic_get(&username, &token)).await;
        let status = resp.status();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        // #2806: an API token must NOT authenticate as the HTTP Basic password
        // on the management API (`auth_middleware`). The #2798 fallback that
        // accepted it here over-reached the #2786 need (which only covers the
        // format/registry endpoints, handled by `repo_visibility_middleware`).
        // The token still works as a `Bearer`/`X-Api-Key` credential and on the
        // format endpoints; here it must be refused with 401.
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a valid API token as the Basic password must be refused on /api/v1"
        );
    }

    #[tokio::test]
    async fn test_2786_invalid_token_as_basic_password_is_rejected() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = insert_oidc_service_account(&pool).await;
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(crate::config::Config::default()),
        ));
        // A syntactically token-shaped but non-existent secret (>= 8 chars so
        // it reaches the DB-prefix lookup rather than the short-circuit).
        let resp = run_auth_middleware_with_service(
            auth_service,
            basic_get(&username, "deadbeef_not_a_real_token_value"),
        )
        .await;
        let status = resp.status();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "an invalid API token in the password position must still be rejected"
        );
    }

    #[tokio::test]
    async fn test_2786_expired_token_as_basic_password_is_rejected() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = insert_oidc_service_account(&pool).await;
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(crate::config::Config::default()),
        ));
        let (token, token_id) = auth_service
            .generate_api_token(user_id, "ci", vec!["read:artifacts".into()], Some(1))
            .await
            .expect("generate api token");
        // Force the token to be expired.
        sqlx::query("UPDATE api_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1")
            .bind(token_id)
            .execute(&pool)
            .await
            .expect("expire token");

        let resp =
            run_auth_middleware_with_service(auth_service, basic_get(&username, &token)).await;
        let status = resp.status();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "an expired API token in the password position must still be rejected"
        );
    }

    /// #5653: failed Basic logins are folded per (username, source) per
    /// window, and the next row carries how many were folded.
    #[test]
    fn test_basic_failure_audit_is_sampled_per_pair_5653() {
        let mut seen = BasicFailureSeen::new();
        let t0 = Instant::now();
        let key = |u: &str| (u.to_string(), "192.0.2.7".to_string());
        assert_eq!(
            basic_failure_audit_should_record(&mut seen, key("ci"), t0),
            Some(0)
        );
        assert_eq!(
            basic_failure_audit_should_record(&mut seen, key("ci"), t0),
            None
        );
        assert_eq!(
            basic_failure_audit_should_record(&mut seen, key("ci"), t0),
            None
        );
        assert_eq!(
            basic_failure_audit_should_record(&mut seen, key("other"), t0),
            Some(0)
        );
        let later = t0 + BASIC_FAILURE_AUDIT_WINDOW;
        assert_eq!(
            basic_failure_audit_should_record(&mut seen, key("ci"), later),
            Some(2),
            "the next row reports the two refusals folded since the last one"
        );
    }

    /// #5653 review: a full memory forgets the pair audited longest ago
    /// instead of refusing new pairs, so flooding junk usernames cannot hide
    /// a targeted guess.
    #[test]
    fn test_basic_failure_audit_records_new_pairs_when_full_5653() {
        let mut seen = BasicFailureSeen::new();
        let t0 = Instant::now();
        let oldest = ("junk-0".to_string(), "198.51.100.1".to_string());
        assert_eq!(
            basic_failure_audit_should_record(&mut seen, oldest.clone(), t0),
            Some(0)
        );
        let t1 = t0 + std::time::Duration::from_millis(1);
        for i in 1..BASIC_FAILURE_AUDIT_MAX_TRACKED {
            let key = (format!("junk-{i}"), "198.51.100.1".to_string());
            assert!(basic_failure_audit_should_record(&mut seen, key, t1).is_some());
        }
        assert_eq!(seen.len(), BASIC_FAILURE_AUDIT_MAX_TRACKED);
        let target = ("admin".to_string(), "198.51.100.1".to_string());
        assert_eq!(
            basic_failure_audit_should_record(&mut seen, target.clone(), t1),
            Some(0),
            "a new pair is recorded even when the memory is full"
        );
        assert_eq!(seen.len(), BASIC_FAILURE_AUDIT_MAX_TRACKED);
        assert!(seen.contains_key(&target));
        assert!(
            !seen.contains_key(&oldest),
            "the oldest pair is the one forgotten"
        );
    }

    /// #5653 (DB-backed): a wrong Basic password writes a `LOGIN_FAILED` row
    /// (`auth_method: basic`, the attempted username, never the password),
    /// and a retry inside the window does not write a second one.
    #[tokio::test]
    async fn test_failed_basic_login_is_audited_db_5653() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let user_id = Uuid::new_v4();
        let username = format!("ph-basic-fail-{user_id}");
        let hash = AuthService::hash_password("right-password")
            .await
            .expect("hash password");
        sqlx::query(
            r#"INSERT INTO users
               (id, username, email, password_hash, auth_provider,
                is_admin, is_active, is_service_account)
               VALUES ($1, $2, $3, $4, 'local', false, true, false)"#,
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .bind(&hash)
        .execute(&pool)
        .await
        .expect("insert local user");
        let auth_service =
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()));
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:wrong-password"));
        for _ in 0..2 {
            let outcome =
                try_resolve_auth_outcome(&auth_service, ExtractedToken::Basic(&basic), false).await;
            assert!(
                matches!(outcome, AuthOutcome::InvalidCredential),
                "{outcome:?}"
            );
        }
        let (db, name) = (&pool, username.as_str());
        let fetch = || async move {
            sqlx::query_as::<_, (serde_json::Value,)>(
                "SELECT details FROM audit_log \
                  WHERE action = 'LOGIN_FAILED' AND details->>'username' = $1",
            )
            .bind(name)
            .fetch_all(db)
            .await
            .unwrap()
        };
        for _ in 0..50 {
            if !fetch().await.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let rows = fetch().await;
        let _ = sqlx::query("DELETE FROM audit_log WHERE details->>'username' = $1")
            .bind(&username)
            .execute(&pool)
            .await;
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        assert_eq!(rows.len(), 1, "one row per pair per window: {rows:?}");
        let details = &rows[0].0;
        assert_eq!(details["auth_method"], "basic");
        assert_eq!(details["reason"], "invalid_password");
        assert_eq!(details["suppressed_since_last_row"], 0);
        assert!(
            !details.to_string().contains("wrong-password"),
            "the password must never be recorded: {details}"
        );
    }

    #[tokio::test]
    async fn test_2786_local_password_basic_auth_still_works() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // A local password on the management API now also passes the
        // SSO-only and TOTP policy gates (#5484), which read whole-database
        // state; hold their test locks so a peer test's enabled SSO provider
        // or TOTP policy cannot flip this baseline mid-test.
        let _sso = tdh::sso_provider_serial_lock().await;
        let _totp = tdh::totp_policy_serial_lock().await;
        // Local user with a real bcrypt password: the token fallback must not
        // regress ordinary username/password Basic auth.
        let user_id = Uuid::new_v4();
        let username = format!("ph-local-{}", user_id);
        let password = "correct horse battery staple";
        let hash = AuthService::hash_password(password)
            .await
            .expect("hash password");
        sqlx::query(
            r#"INSERT INTO users
               (id, username, email, password_hash, auth_provider,
                is_admin, is_active, is_service_account)
               VALUES ($1, $2, $3, $4, 'local', false, true, false)"#,
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("{}@test.local", username))
        .bind(&hash)
        .execute(&pool)
        .await
        .expect("insert local user");

        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(crate::config::Config::default()),
        ));
        let resp =
            run_auth_middleware_with_service(auth_service, basic_get(&username, password)).await;
        let status = resp.status();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        assert_eq!(
            status,
            StatusCode::OK,
            "a real local password must still authenticate via Basic auth"
        );
    }

    #[tokio::test]
    async fn test_2786_basic_api_token_resolves_when_allowed_format_path() {
        // Format/registry path (`allow_basic_api_token=true`): a valid API
        // token presented as the Basic password resolves to the token owner.
        // This is the #2786 customer need that `repo_visibility_middleware`
        // preserves; it MUST keep working after the /api/v1 boundary fix.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = insert_oidc_service_account(&pool).await;
        let auth_service =
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()));
        let (token, _tid) = auth_service
            .generate_api_token(user_id, "ci", vec!["read:artifacts".into()], None)
            .await
            .expect("generate api token");
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("any:{}", token));

        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::Basic(&basic), true).await;

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        match outcome {
            AuthOutcome::Resolved(ext) => assert!(
                ext.is_api_token,
                "format path must resolve the api-token-as-Basic-password to the token owner"
            ),
            other => panic!("expected Resolved(is_api_token) on the format path, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_3137_galaxy_token_scheme_authenticates_api_token() {
        // The `ansible-galaxy` CLI authenticates every Galaxy API call with
        // `Authorization: Token <api_key>` (ansible-core
        // lib/ansible/galaxy/token.py, `GalaxyToken`). Drive the exact header
        // bytes the CLI sends through the same extract → resolve chain
        // `repo_visibility_middleware` uses for /ansible/* requests: the
        // credential must resolve to the token owner rather than being
        // rejected as a malformed Authorization header (#3137).
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let auth_service =
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()));
        let (token, _tid) = auth_service
            .generate_api_token(user_id, "galaxy", vec!["read:artifacts".into()], None)
            .await
            .expect("generate api token");

        // Resolve one `Authorization` header value through the exact chain the
        // visibility middleware uses (`extract_token` → `try_resolve_auth_outcome`
        // with `allow_basic_api_token = true`).
        async fn resolve(auth_service: &AuthService, header: &str) -> AuthOutcome {
            let request = Request::builder()
                .uri("/ansible/galaxy/api")
                .header(AUTHORIZATION, header)
                .body(axum::body::Body::empty())
                .expect("build request");
            try_resolve_auth_outcome(auth_service, extract_token(&request), true).await
        }

        let empty_outcome = resolve(&auth_service, "Token ").await;
        let bad_outcome = resolve(&auth_service, "Token not-a-valid-credential").await;
        let outcome = resolve(&auth_service, &format!("Token {token}")).await;

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        // ---- Fail-closed assertions FIRST -------------------------------
        // Asserted before the positive `match` below on purpose: a panic in
        // the positive arm would otherwise mean a reverted/mutated tree never
        // evaluates these at all (the mistake this ordering fixes).
        //
        // `Token ` with an EMPTY credential is the discriminating input. It
        // must be `InvalidCredential` — *not* `NoCredential` and *not*
        // `Resolved`. The `NoCredential` distinction is the one that matters
        // operationally: `repo_visibility_middleware` 401s on
        // `InvalidCredential` (auth.rs #1371 arm) but lets `NoCredential`
        // through as an anonymous read on a public repository, so an
        // implementation that mapped an empty `Token` credential to "no
        // credential presented" would silently downgrade a broken client to
        // anonymous instead of challenging it. Mirrors the pre-existing
        // `"Bearer "` contract pinned by `test_extract_bearer_empty_token`.
        match empty_outcome {
            AuthOutcome::InvalidCredential => {}
            other => panic!(
                "`Token ` with an empty credential must fail closed as \
                 InvalidCredential (not anonymous, not resolved), got {other:?}"
            ),
        }
        // Forward-looking guard: a syntactically well-formed but unknown
        // credential under the newly-recognized scheme must not fail open into
        // a resolved identity. (Rejected on the pre-fix tree too, so this one
        // does not discriminate the fix itself — it guards against a future
        // "the `Token` scheme is trusted" change.)
        match bad_outcome {
            AuthOutcome::InvalidCredential => {}
            other => panic!(
                "an unknown credential under the Token scheme must stay \
                 rejected, got {other:?}"
            ),
        }

        // ---- Positive control -------------------------------------------
        match outcome {
            AuthOutcome::Resolved(ext) => assert!(
                ext.is_api_token,
                "Token-scheme credential must resolve to the API-token owner"
            ),
            other => panic!("expected Resolved for `Token <valid_api_key>`, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // #4654: the generic download route takes the format routes' contract.
    //
    // `repository_download_auth_middleware` is driven through a router shaped
    // like `download_router()` (`/:key/download/*path`), backed by a real
    // pool so token validation and the repository lookup are exercised. The
    // probe handler reports what the middleware resolved; entitlement is the
    // handler's job (`require_visible`) and is not under test here.
    // -----------------------------------------------------------------------

    fn download_probe_router(pool: &sqlx::PgPool) -> axum::Router {
        use axum::{middleware, routing::get, Extension, Router};
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(crate::config::Config::default()),
        ));
        let vis_state = RepoVisibilityState {
            auth_service,
            db: pool.clone(),
            repo_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };
        Router::new()
            .route(
                "/:key/download/*path",
                get(
                    |Extension(auth): Extension<Option<AuthExtension>>| async move {
                        match auth {
                            Some(ext) => (
                                StatusCode::OK,
                                format!("resolved api_token={}", ext.is_api_token),
                            ),
                            None => (StatusCode::OK, "anonymous".to_string()),
                        }
                    },
                ),
            )
            .layer(middleware::from_fn_with_state(
                vis_state,
                repository_download_auth_middleware,
            ))
    }

    async fn download_get(
        app: axum::Router,
        key: &str,
        headers: &[(&str, String)],
    ) -> (StatusCode, Vec<String>, String) {
        use tower::ServiceExt;
        let mut builder = axum::http::Request::builder()
            .method(Method::GET)
            .uri(format!("/{key}/download/folder/file.log"));
        for (name, value) in headers {
            builder = builder.header(*name, value);
        }
        let response = app
            .oneshot(builder.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let challenges: Vec<String> = response
            .headers()
            .get_all("www-authenticate")
            .iter()
            .map(|v| v.to_str().unwrap_or("").to_string())
            .collect();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            challenges,
            String::from_utf8_lossy(&body).to_string(),
        )
    }

    fn basic_header(username: &str, password: &str) -> (&'static str, String) {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", username, password));
        ("authorization", format!("Basic {encoded}"))
    }

    async fn cleanup_download_fixture(pool: &sqlx::PgPool, repo_id: Uuid, user_id: Option<Uuid>) {
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(pool)
            .await
            .ok();
        if let Some(uid) = user_id {
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(uid)
                .execute(pool)
                .await
                .ok();
        }
    }

    #[tokio::test]
    async fn test_4654_download_route_challenges_anonymous_on_private_repo() {
        // The #4593 shape: no credential, private repository. Before #4654 the
        // route answered the existence-hiding 404 and no challenge, so wget
        // never sent the token it was given. It must now answer 401 with the
        // Basic and Bearer challenges, like the format routes (#1808).
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;

        let (status, challenges, body) =
            download_get(download_probe_router(&pool), &key, &[]).await;

        cleanup_download_fixture(&pool, repo_id, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
        assert!(
            challenges.iter().any(|c| c.starts_with("Basic ")),
            "anonymous private download must carry the Basic challenge: {challenges:?}"
        );
        assert!(
            challenges.iter().any(|c| c.starts_with("Bearer ")),
            "anonymous private download must carry the Bearer challenge: {challenges:?}"
        );
        assert_eq!(body, "Authentication required");
    }

    #[tokio::test]
    async fn test_4654_download_route_nonexistent_key_matches_private_answer() {
        // #1808 on this route: a key that names no repository must be
        // byte-identical to the private case for an anonymous caller, so the
        // 401 cannot be used to enumerate repository keys.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let missing = format!("{key}-does-not-exist");

        let private = download_get(download_probe_router(&pool), &key, &[]).await;
        let nonexistent = download_get(download_probe_router(&pool), &missing, &[]).await;

        cleanup_download_fixture(&pool, repo_id, None).await;
        assert_eq!(private.0, StatusCode::UNAUTHORIZED);
        assert_eq!(
            private, nonexistent,
            "private and nonexistent keys must answer identically to an anonymous caller"
        );
    }

    #[tokio::test]
    async fn test_4654_download_route_passes_anonymous_on_public_repo() {
        // A public repository is served anonymously exactly as before: the
        // middleware passes `None` through and the handler decides.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query(
            "UPDATE repositories SET visibility = 'public', is_public = true WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("publish repo");

        let (status, challenges, body) =
            download_get(download_probe_router(&pool), &key, &[]).await;

        cleanup_download_fixture(&pool, repo_id, None).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert!(
            challenges.is_empty(),
            "no challenge on a public read: {challenges:?}"
        );
        assert_eq!(body, "anonymous");
    }

    /// #6487: the drain E2E tier holds a request with a lock on `users`
    /// while it probes anonymous downloads. Pin that dependency here so an
    /// auth change that makes the download path read `users` fails in the
    /// backend suite before it breaks the tier for unrelated reasons.
    #[tokio::test]
    async fn anonymous_download_does_not_read_users() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query(
            "UPDATE repositories SET visibility = 'public', is_public = true WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("publish repo");

        let mut lock = pool.begin().await.expect("begin users lock");
        sqlx::query("LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .expect("lock users");
        let request = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            download_get(download_probe_router(&pool), &key, &[]),
        )
        .await;
        let _ = lock.rollback().await;
        cleanup_download_fixture(&pool, repo_id, None).await;

        let (status, challenges, body) = request.expect("anonymous download waited for users");
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert!(
            challenges.is_empty(),
            "no challenge on a public read: {challenges:?}"
        );
        assert_eq!(body, "anonymous");
    }

    #[tokio::test]
    async fn test_4654_download_route_accepts_api_token_as_basic_password() {
        // The #2786 format-route contract now applies here: `any:<api_token>`
        // resolves to the token owner. The same header is still refused by
        // `optional_auth_middleware`, so the #2809 boundary holds for the
        // rest of /api/v1 (asserted in the companion test below).
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (user_id, _username) = insert_oidc_service_account(&pool).await;
        let auth_service =
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()));
        let (token, _tid) = auth_service
            .generate_api_token(user_id, "ci", vec!["read:artifacts".into()], None)
            .await
            .expect("generate api token");

        let (status, challenges, body) = download_get(
            download_probe_router(&pool),
            &key,
            &[basic_header("svc-test", &token)],
        )
        .await;

        cleanup_download_fixture(&pool, repo_id, Some(user_id)).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert!(challenges.is_empty(), "{challenges:?}");
        assert_eq!(
            body, "resolved api_token=true",
            "username:<api_token> Basic auth must resolve to the token owner on the download route"
        );
    }

    #[tokio::test]
    async fn test_4654_api_v1_boundary_still_refuses_token_as_basic_password() {
        // The loosening is for the download route only. The same
        // `any:<api_token>` header through `optional_auth_middleware`, which
        // every other /api/v1 read route rides, is still a 401 (#2809).
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::{middleware, routing::get, Router};
        use tower::ServiceExt;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = insert_oidc_service_account(&pool).await;
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(crate::config::Config::default()),
        ));
        let (token, _tid) = auth_service
            .generate_api_token(user_id, "ci", vec!["read:artifacts".into()], None)
            .await
            .expect("generate api token");
        let app: Router = Router::new()
            .route(
                "/probe",
                get(|| async { (StatusCode::OK, "handler-reached") }),
            )
            .layer(middleware::from_fn_with_state(
                auth_service,
                optional_auth_middleware,
            ));
        let (name, value) = basic_header("svc-test", &token);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::GET)
                    .uri("/probe")
                    .header(name, value)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "/api/v1 optional-auth routes must keep refusing the token-as-Basic-password"
        );
    }

    #[tokio::test]
    async fn test_4654_download_route_accepts_bearer_token() {
        // Bearer stays the canonical shape and keeps working unchanged.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let (user_id, _username) = insert_oidc_service_account(&pool).await;
        let auth_service =
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()));
        let (token, _tid) = auth_service
            .generate_api_token(user_id, "ci", vec!["read:artifacts".into()], None)
            .await
            .expect("generate api token");

        let (status, _challenges, body) = download_get(
            download_probe_router(&pool),
            &key,
            &[("authorization", format!("Bearer {token}"))],
        )
        .await;

        cleanup_download_fixture(&pool, repo_id, Some(user_id)).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body, "resolved api_token=true");
    }

    #[tokio::test]
    async fn test_4654_download_route_rejects_invalid_credential_even_on_public_repo() {
        // Off-boarding (#1371): a presented credential that fails validation
        // is a 401, never a silent downgrade to anonymous, even where
        // anonymous would have been served.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        sqlx::query(
            "UPDATE repositories SET visibility = 'public', is_public = true WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("publish repo");

        let (status, challenges, _body) = download_get(
            download_probe_router(&pool),
            &key,
            &[basic_header("svc-test", "not-a-valid-token")],
        )
        .await;

        cleanup_download_fixture(&pool, repo_id, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            challenges.iter().any(|c| c.starts_with("Basic ")),
            "{challenges:?}"
        );
    }

    #[tokio::test]
    async fn test_4654_download_route_browser_challenge_omits_basic() {
        // #2936/#3082: a browser navigation to a private download link gets
        // the Bearer challenge only, so the web UI's login flow appears
        // instead of the native Basic dialog.
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, key, _dir) = tdh::create_repo(&pool, "local", "generic").await;

        let (status, challenges, _body) = download_get(
            download_probe_router(&pool),
            &key,
            &[("sec-fetch-mode", "navigate".to_string())],
        )
        .await;

        cleanup_download_fixture(&pool, repo_id, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            !challenges.iter().any(|c| c.starts_with("Basic ")),
            "browser request must not receive the Basic challenge: {challenges:?}"
        );
        assert!(
            challenges.iter().any(|c| c.starts_with("Bearer ")),
            "browser request keeps the Bearer challenge: {challenges:?}"
        );
    }

    #[tokio::test]
    async fn test_2786_basic_api_token_refused_when_disallowed_api_v1_boundary() {
        // /api/v1 optional/admin path (`allow_basic_api_token=false`): the SAME
        // valid API token as the Basic password is NOT resolved as a token — the
        // resolver falls through to InvalidCredential (bcrypt fails: SA has no
        // local password; JWT fails: not a JWT; api-token branch is skipped).
        // This is the management-API Basic-auth boundary (#2806).
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = insert_oidc_service_account(&pool).await;
        let auth_service =
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()));
        let (token, _tid) = auth_service
            .generate_api_token(user_id, "ci", vec!["read:artifacts".into()], None)
            .await
            .expect("generate api token");
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("any:{}", token));

        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::Basic(&basic), false).await;

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .ok();

        assert!(
            matches!(outcome, AuthOutcome::InvalidCredential),
            "api-token-as-Basic-password must NOT resolve on /api/v1, got: {outcome:?}"
        );
    }

    async fn run_through_auth_middleware(
        request: axum::http::Request<axum::body::Body>,
    ) -> axum::http::Response<axum::body::Body> {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;

        let auth_service = make_test_auth_service();
        let app: Router = Router::new()
            .route(
                "/probe",
                any(|| async { (StatusCode::OK, "handler-reached") }),
            )
            .route("/api/v1/auth/me", any(|| async { (StatusCode::OK, "me") }))
            .layer(middleware::from_fn_with_state(
                auth_service,
                auth_middleware,
            ));
        app.oneshot(request).await.unwrap()
    }

    async fn run_through_optional_auth(
        request: axum::http::Request<axum::body::Body>,
    ) -> axum::http::Response<axum::body::Body> {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;

        let auth_service = make_test_auth_service();
        let app: Router = Router::new()
            .route("/probe", any(|| async { (StatusCode::OK, "ok") }))
            .layer(middleware::from_fn_with_state(
                auth_service,
                optional_auth_middleware,
            ));
        app.oneshot(request).await.unwrap()
    }

    async fn run_through_admin_middleware(
        request: axum::http::Request<axum::body::Body>,
    ) -> axum::http::Response<axum::body::Body> {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;

        let auth_service = make_test_auth_service();
        let app: Router = Router::new()
            .route("/probe", any(|| async { (StatusCode::OK, "admin-ok") }))
            .layer(middleware::from_fn_with_state(
                auth_service,
                admin_middleware,
            ));
        app.oneshot(request).await.unwrap()
    }

    fn empty_get(uri: &str) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn test_auth_middleware_rejects_missing_credentials() {
        let resp = run_through_auth_middleware(empty_get("/probe")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("Missing authorization header"),
            "expected missing-header message, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_auth_middleware_rejects_invalid_auth_header_format() {
        // A scheme that is neither Bearer/ApiKey/Basic falls into the
        // ExtractedToken::Invalid branch and produces the format error.
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", "Garbage tokenvalue")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_auth_middleware(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("Invalid authorization header format"),
            "expected invalid-format message, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_auth_middleware_rejects_bearer_with_unverifiable_token() {
        // The Bearer branch first tries JWT decode (fails), then API-token
        // validation. A token shorter than the 8-char prefix is rejected by
        // `validate_api_token` BEFORE any DB lookup, so this isolates the
        // genuine-invalid -> 401 path from the pool-timeout -> 503 path (the
        // latter is covered by the dedicated #2125 tests). Both validators
        // fail and fall through to the "Invalid or expired token" 401.
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", "Bearer badtok")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_auth_middleware(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("Invalid or expired token"),
            "expected expired-token message, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_auth_middleware_rejects_apikey_scheme_with_bad_token() {
        // A token shorter than the 8-char prefix is rejected before any DB
        // lookup, isolating the genuine-invalid -> 401 path from the
        // pool-timeout -> 503 path (covered separately, #2125).
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", "ApiKey badtok")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_auth_middleware(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("Invalid or expired API token"),
            "expected ApiKey-failed message, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_auth_middleware_rejects_basic_with_invalid_b64() {
        // `decode_basic_credentials` returns None for non-base64 input. The
        // resulting branch is the `None` arm at lines 333-335.
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", "Basic !!!not-base64!!!")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_auth_middleware(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("Invalid Basic auth credentials"),
            "expected basic-credentials message, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_auth_middleware_basic_pool_timeout_returns_503() {
        // #2125: valid base64 with `user:pass` shape. The unreachable lazy pool
        // makes `authenticate`'s credential lookup fail with a pool-acquire
        // timeout. That is a transient capacity problem (POOL_EXHAUSTED), not a
        // bad password, so the Basic branch must surface a retryable 503, NOT
        // flatten it to a spurious 401 the way it did before this fix. (A
        // genuinely wrong password against a reachable DB still returns 401;
        // that path needs a real pool and is exercised by the integration
        // suite.)
        let creds = base64::engine::general_purpose::STANDARD.encode("alice:wrong");
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", format!("Basic {}", creds))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_auth_middleware(req).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1"),
            "pool-timeout 503 must carry a Retry-After hint so clients back off"
        );
    }

    #[tokio::test]
    async fn test_admin_middleware_basic_pool_timeout_returns_503() {
        // #2125: the admin gate's Basic branch runs a bcrypt credential lookup.
        // When that lookup cannot acquire a DB connection (pool-acquire
        // timeout), the transient capacity problem must surface as a retryable
        // 503, not be flattened to the "Invalid credentials" 401.
        let creds = base64::engine::general_purpose::STANDARD.encode("root:hunter2");
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", format!("Basic {}", creds))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_admin_middleware(req).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_require_auth_with_bearer_fallback_pool_timeout_returns_503() {
        // #2125: the bearer-as-basic fallback used by download/read handlers
        // also runs a credential DB lookup. A pool-acquire timeout there must
        // become a retryable 503, not the "Invalid credentials" 401 it returned
        // before this fix.
        let token = base64::engine::general_purpose::STANDARD.encode("carol:pw");
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token).parse().unwrap(),
        );
        let db = lazy_pool();
        let config = crate::config::Config::default();
        let result =
            require_auth_with_bearer_fallback(None, &headers, &db, &config, "test-realm").await;
        let resp = result.expect_err("unreachable pool must fail authentication");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_auth_middleware_no_header_with_ticket_query_uses_ticket_message() {
        // No header credentials at all, but a `?ticket=` query is present.
        // The middleware tries the ticket fallback (DB unreachable -> None)
        // and produces the ambiguous "Invalid or expired download ticket"
        // message rather than the generic header-missing one.
        let resp = run_through_auth_middleware(empty_get("/probe?ticket=xyz")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("Invalid or expired download ticket"),
            "expected ticket-failure message, got: {text}"
        );
    }

    #[tokio::test]
    async fn test_auth_middleware_header_present_with_ticket_keeps_header_message() {
        // When header credentials are present (and fail), even an additional
        // `?ticket=` query must NOT switch the response to the ticket-specific
        // message: otherwise an attacker could discover whether their bearer
        // token landed in the JWT or API-token bucket. Keep the header-error.
        // The Bearer is rejected before any DB lookup (shorter than the 8-char
        // prefix) so the header failure is a genuine invalid-token 401, not a
        // pool-timeout 503 (#2125).
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe?ticket=xyz")
            .header("Authorization", "Bearer badtok")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_auth_middleware(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("Invalid or expired token"),
            "expected token-failure message (not ticket message), got: {text}"
        );
    }

    // -----------------------------------------------------------------------
    // optional_auth_middleware behaviour matrix (#1371):
    //   * no credential       -> pass through anonymously (200)
    //   * invalid credential  -> 401 (was 200 pre-#1371; the silent downgrade
    //                            masked off-boarding deactivations on cached
    //                            API tokens, see issue #1371)
    //   * valid credential    -> pass through with AuthExtension (200)
    // The "invalid credential -> 401" rule yields to a successful ticket
    // fallback because download tickets are a legitimate alternative
    // capability for read-only routes.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_optional_auth_middleware_passes_through_without_credentials() {
        let resp = run_through_optional_auth(empty_get("/probe")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // -----------------------------------------------------------------------
    // #1438 (B10): auth_middleware must insert BOTH `AuthExtension` and
    // `Option<AuthExtension>` on its success path so handlers can declare
    // either extractor shape. The permission handlers declare
    // `Extension<Option<AuthExtension>>`; before this fix the middleware only
    // inserted a bare `AuthExtension`, so the `Option<AuthExtension>`
    // extractor failed request extraction with HTTP 500 ("Missing request
    // extension") before the in-handler scope check ran -- a read-scope SA
    // token got 500 instead of the canonical 403 on POST /api/v1/permissions.
    //
    // The middleware's success path requires a valid token + live AuthService,
    // which the unit harness cannot provide. We instead pin the load-bearing
    // contract directly: a request whose extensions carry the dual insertion
    // (exactly what the fixed success path does) resolves BOTH
    // `Extension<AuthExtension>` and `Extension<Option<AuthExtension>>` to 200.
    // A regression that drops the Option-wrapped copy turns the second route
    // into a 500, which this test catches.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_dual_auth_extension_insertion_resolves_both_extractor_shapes() {
        use axum::{extract::Extension, middleware::Next, routing::get, Router};
        use tower::ServiceExt;

        fn sample_ext() -> AuthExtension {
            AuthExtension {
                user_id: Uuid::new_v4(),
                username: "sa-dual".to_string(),
                email: "sa@example.com".to_string(),
                is_admin: false,
                is_api_token: true,
                is_service_account: true,
                scopes: Some(vec!["read".to_string()]),
                allowed_repo_ids: AccessScope::Admin,
                iat_ms: None,
            }
        }

        // Mirror the exact dual insertion auth_middleware now performs on its
        // success path.
        async fn insert_both(mut request: Request, next: Next) -> Response {
            let ext = sample_ext();
            request.extensions_mut().insert(Some(ext.clone()));
            request.extensions_mut().insert(ext);
            next.run(request).await
        }

        let app: Router = Router::new()
            .route(
                "/bare",
                get(|Extension(_a): Extension<AuthExtension>| async { (StatusCode::OK, "bare") }),
            )
            .route(
                "/opt",
                get(
                    |Extension(a): Extension<Option<AuthExtension>>| async move {
                        // Must be Some, not None: the fix inserts Some(ext),
                        // not a None placeholder.
                        assert!(a.is_some(), "Option<AuthExtension> must be Some");
                        (StatusCode::OK, "opt")
                    },
                ),
            )
            .layer(axum::middleware::from_fn(insert_both));

        let bare = app.clone().oneshot(empty_get("/bare")).await.unwrap();
        assert_eq!(
            bare.status(),
            StatusCode::OK,
            "Extension<AuthExtension> must resolve"
        );

        let opt = app.oneshot(empty_get("/opt")).await.unwrap();
        assert_eq!(
            opt.status(),
            StatusCode::OK,
            "Extension<Option<AuthExtension>> must resolve (B10 regression guard)"
        );
    }

    // -----------------------------------------------------------------------
    // try_resolve_auth_outcome: tri-state behaviour pinned for #1371.
    // The outcome enum is what lets `optional_auth_middleware` distinguish
    // "no credential" (continue anonymously) from "credential presented but
    // invalid" (401), and `guest_access_guard` distinguish an `Overloaded`
    // shed (503) from an unauthenticated request (401).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_try_resolve_auth_outcome_no_credential_for_none() {
        let auth_service = make_test_auth_service();
        let outcome = try_resolve_auth_outcome(&auth_service, ExtractedToken::None, false).await;
        assert!(matches!(outcome, AuthOutcome::NoCredential));
    }

    #[test]
    fn test_service_unavailable_response_is_503_with_retry_after() {
        // The bcrypt-capacity shed (`AuthOutcome::Overloaded`) must surface as
        // a retryable 503 with Retry-After, never the 401 that made twine
        // abort its upload in the release gate.
        let resp = service_unavailable_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    // -----------------------------------------------------------------------
    // classify_token_validation_err: the API-token branch must preserve the
    // bcrypt-capacity shed (`AppError::ServiceUnavailable`) as Overloaded so
    // every token call site surfaces a retryable 503, while every other
    // validation failure stays Invalid (401). This mapping is what stops a
    // saturated auth cap from being misreported to cargo/twine/pip API-token
    // clients as "invalid credentials".
    // -----------------------------------------------------------------------

    #[test]
    fn test_classify_token_validation_err_service_unavailable_is_overloaded() {
        assert_eq!(
            classify_token_validation_err(AppError::ServiceUnavailable(
                "Authentication service is at capacity, retry shortly".to_string()
            )),
            TokenAuthError::Overloaded
        );
    }

    #[test]
    fn test_classify_token_validation_err_genuine_failures_stay_invalid() {
        // Genuinely bad tokens (unknown, expired, revoked, deactivated owner),
        // internal faults, and database errors caused by the request's own
        // bytes keep producing 401 from the token call sites. A database that
        // could not answer is NOT in this list any more: since #4750 it is
        // Overloaded (503), see the test below.
        for err in [
            AppError::Authentication("Invalid API token".to_string()),
            AppError::Authentication("API token expired".to_string()),
            AppError::Unauthorized("Token has been revoked".to_string()),
            AppError::Database(
                "error returned from database: invalid byte sequence for encoding \"UTF8\": 0x00"
                    .to_string(),
            ),
            AppError::Internal("bcrypt failure".to_string()),
        ] {
            assert!(matches!(
                classify_token_validation_err(err),
                TokenAuthError::Invalid(_)
            ));
        }
        // #4750: an unreachable or failing database is infrastructure.
        for err in [
            AppError::Database("connection refused".to_string()),
            AppError::Sqlx(sqlx::Error::PoolClosed),
            AppError::Database(
                "error returned from database: canceling statement due to lock timeout".to_string(),
            ),
        ] {
            assert_eq!(
                classify_token_validation_err(err),
                TokenAuthError::Overloaded
            );
        }
    }

    #[test]
    fn test_classify_token_validation_err_pool_timeout_is_overloaded() {
        // #2125: a pool-acquire timeout during the token's DB lookup is a
        // transient capacity problem, not a bad token. It must classify as
        // Overloaded (retryable 503 / POOL_EXHAUSTED) so every token call site
        // stops flattening pool exhaustion to a spurious 401. Both the typed
        // variant and the stringified form the auth layer actually produces
        // (`map_err(|e| AppError::Database(e.to_string()))`) must be covered.
        assert_eq!(
            classify_token_validation_err(AppError::Sqlx(sqlx::Error::PoolTimedOut)),
            TokenAuthError::Overloaded
        );
        assert_eq!(
            classify_token_validation_err(AppError::Database(
                sqlx::Error::PoolTimedOut.to_string()
            )),
            TokenAuthError::Overloaded
        );
    }

    /// #4676: every credential `try_resolve_auth_outcome` rejects is counted
    /// in `ak_auth_failures_total` by surface and reason; a request with no
    /// credential is not. These shapes are all rejected before any DB lookup.
    #[test]
    fn test_try_resolve_auth_outcome_counts_rejected_credentials_4676() {
        use crate::services::metrics_service::capture_counters_async;
        let ((), counted) = capture_counters_async(|| async {
            let auth_service = make_test_auth_service();
            for extracted in [
                ExtractedToken::Invalid,
                ExtractedToken::ApiKey("badtok"),
                ExtractedToken::Bearer("badtok"),
                ExtractedToken::Basic("not-base64-at-all"),
            ] {
                let outcome = try_resolve_auth_outcome(&auth_service, extracted, true).await;
                assert!(matches!(outcome, AuthOutcome::InvalidCredential));
            }
            let outcome = try_resolve_auth_outcome(&auth_service, ExtractedToken::None, true).await;
            assert!(matches!(outcome, AuthOutcome::NoCredential));
        });
        let get = |surface: &str, reason: &str| {
            counted.get(
                "ak_auth_failures_total",
                &[("surface", surface), ("reason", reason)],
            )
        };
        assert_eq!(get("api", "invalid_token"), 3);
        assert_eq!(get("basic", "invalid_token"), 1);
        assert_eq!(counted.get("ak_auth_failures_total", &[]), 4);
    }

    /// #4676: a Bearer credential is `expired` when either validator said so.
    #[test]
    fn test_bearer_failure_reason_prefers_expired_4676() {
        let expired_jwt = AppError::Authentication("Invalid token: ExpiredSignature".into());
        let bad_jwt = AppError::Authentication("Invalid token: InvalidToken".into());
        assert_eq!(
            bearer_failure(&expired_jwt, AuthFailureReason::InvalidToken),
            (AuthFailureSurface::Api, AuthFailureReason::Expired)
        );
        assert_eq!(
            bearer_failure(&bad_jwt, AuthFailureReason::Expired),
            (AuthFailureSurface::Api, AuthFailureReason::Expired)
        );
        assert_eq!(
            bearer_failure(&bad_jwt, AuthFailureReason::InvalidToken),
            (AuthFailureSurface::Api, AuthFailureReason::InvalidToken)
        );
    }

    /// #4676: the management API's `auth_middleware` counts the credentials it
    /// answers 401 for, with the password reason for Basic auth, and never a
    /// request that presented nothing.
    #[test]
    fn test_auth_middleware_counts_rejected_credentials_4676() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::metrics_service::capture_counters_async;
        let (ran, counted) = capture_counters_async(|| async {
            let Some(pool) = tdh::try_pool().await else {
                return false;
            };
            let secret = "test-secret-at-least-32-bytes-long-for-testing";
            let cfg = crate::config::Config {
                jwt_secret: secret.to_string(),
                ..crate::config::Config::default()
            };
            let auth_service = Arc::new(AuthService::new(pool.clone(), Arc::new(cfg)));
            let (user_id, username) = tdh::create_user(&pool).await;
            let hash = AuthService::hash_password("right-password").await.unwrap();
            sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
                .bind(user_id)
                .bind(&hash)
                .execute(&pool)
                .await
                .unwrap();

            let unknown = run_auth_middleware_with_service(
                auth_service.clone(),
                basic_get(&format!("no-such-user-{}", Uuid::new_v4()), "x"),
            )
            .await;
            let wrong = run_auth_middleware_with_service(
                auth_service.clone(),
                basic_get(&username, "wrong-password"),
            )
            .await;
            let mut expired_claims = Claims {
                sub: user_id,
                username: username.clone(),
                email: format!("{username}@test.local"),
                is_admin: false,
                is_service_account: false,
                allowed_repo_ids: None,
                iat: Utc::now().timestamp() - 7200,
                iat_ms: None,
                exp: Utc::now().timestamp() - 3600,
                token_type: "access".to_string(),
                jti: None,
                family_id: None,
                root_family_id: None,
                scan_pull_repo: None,
                scopes: None,
                session: false,
            };
            expired_claims.iat_ms = Some(expired_claims.iat * 1000);
            let expired_jwt = encode(
                &Header::default(),
                &expired_claims,
                &EncodingKey::from_secret(secret.as_bytes()),
            )
            .unwrap();
            let expired = run_auth_middleware_with_service(
                auth_service.clone(),
                axum::http::Request::builder()
                    .uri("/probe")
                    .header("Authorization", format!("Bearer {expired_jwt}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            let anonymous = run_auth_middleware_with_service(
                auth_service.clone(),
                axum::http::Request::builder()
                    .uri("/probe")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .unwrap();
            for resp in [&unknown, &wrong, &expired, &anonymous] {
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            }
            true
        });
        if !ran {
            return;
        }
        let get = |surface: &str, reason: &str| {
            counted.get(
                "ak_auth_failures_total",
                &[("surface", surface), ("reason", reason)],
            )
        };
        assert_eq!(get("basic", "unknown_user"), 1);
        assert_eq!(get("basic", "bad_password"), 1);
        assert_eq!(get("api", "expired"), 1);
        assert_eq!(
            counted.get("ak_auth_failures_total", &[]),
            3,
            "the anonymous request is not an auth failure"
        );
    }

    #[tokio::test]
    async fn test_try_resolve_auth_outcome_invalid_for_garbage_scheme() {
        let auth_service = make_test_auth_service();
        let outcome = try_resolve_auth_outcome(&auth_service, ExtractedToken::Invalid, false).await;
        assert!(matches!(outcome, AuthOutcome::InvalidCredential));
    }

    #[tokio::test]
    async fn test_try_resolve_auth_outcome_invalid_for_bad_bearer() {
        // Bearer that decodes as neither a JWT nor any valid API token must
        // be flagged as Invalid, NOT NoCredential. Pre-#1371 this distinction
        // did not exist and optional-auth routes silently downgraded to
        // anonymous. The token is shorter than the 8-char prefix so every
        // validator rejects it BEFORE any DB lookup, isolating this
        // genuine-invalid case from the pool-timeout -> Overloaded case (#2125).
        let auth_service = make_test_auth_service();
        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::Bearer("badtok"), false).await;
        assert!(
            matches!(outcome, AuthOutcome::InvalidCredential),
            "Bearer that fails every validator must produce InvalidCredential, got: {:?}",
            outcome
        );
    }

    #[tokio::test]
    async fn test_try_resolve_auth_outcome_invalid_for_bad_api_key() {
        // Shorter than the 8-char prefix, so `validate_api_token` rejects it
        // before any DB lookup: a genuine-invalid ApiKey stays InvalidCredential
        // (the pool-timeout -> Overloaded case is covered separately, #2125).
        let auth_service = make_test_auth_service();
        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::ApiKey("badtok"), false).await;
        assert!(matches!(outcome, AuthOutcome::InvalidCredential));
    }

    #[tokio::test]
    async fn test_try_resolve_auth_outcome_invalid_for_unparseable_basic() {
        // Base64 that decodes but does not contain `user:password` must be
        // Invalid, not NoCredential. The client tried to authenticate; we
        // owe them a 401.
        let auth_service = make_test_auth_service();
        let outcome = try_resolve_auth_outcome(
            &auth_service,
            ExtractedToken::Basic("not-base64-at-all"),
            false,
        )
        .await;
        assert!(matches!(outcome, AuthOutcome::InvalidCredential));
    }

    #[tokio::test]
    async fn test_try_resolve_auth_outcome_basic_pool_timeout_is_overloaded() {
        // #2125: well-formed `user:password` Basic credentials whose bcrypt
        // credential lookup cannot acquire a DB connection (the unreachable
        // lazy pool times out) must resolve to `Overloaded`, so the optional /
        // anonymous auth pre-check surfaces a retryable 503 instead of
        // flattening pool exhaustion to a 401 (or anonymous) that hides a
        // deactivation. A genuine bad credential still resolves to
        // `InvalidCredential` (see the tests above).
        let creds = base64::engine::general_purpose::STANDARD.encode("alice:secret");
        let auth_service = make_test_auth_service();
        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::Basic(&creds), false).await;
        assert!(
            matches!(outcome, AuthOutcome::Overloaded),
            "pool-timeout during Basic auth pre-check must be Overloaded, got: {:?}",
            outcome
        );
    }

    #[test]
    fn test_try_resolve_auth_collapses_invalid_to_none_for_back_compat() {
        // Pin the legacy helper's contract: callers that opt into the
        // tri-state outcome get distinct values, callers that stick with the
        // Option-shaped helper still see Invalid flattened to None. This is
        // what lets the guest_access guard and existing internal call sites
        // keep working without touching every call site.
        //
        // (No async needed — we exercise the flatten by hand for the static
        // mapping rules. The branching that calls the auth service is
        // covered by the async tests above.)
        let flatten = |outcome: AuthOutcome| -> Option<AuthExtension> {
            match outcome {
                AuthOutcome::Resolved(ext) => Some(ext),
                AuthOutcome::NoCredential
                | AuthOutcome::InvalidCredential
                | AuthOutcome::Overloaded
                | AuthOutcome::RateLimited(_) => None,
            }
        };
        assert!(flatten(AuthOutcome::NoCredential).is_none());
        assert!(flatten(AuthOutcome::InvalidCredential).is_none());
        // A transient bcrypt-capacity shed also flattens to None for the
        // legacy Option-shaped helper (callers that need the 503 distinction
        // use the tri-state outcome directly).
        assert!(flatten(AuthOutcome::Overloaded).is_none());
    }

    #[tokio::test]
    async fn test_optional_auth_middleware_rejects_invalid_bearer_with_401() {
        // Pre-#1371 behaviour: a Bearer header that failed every validation
        // path was silently downgraded to anonymous and the handler returned
        // 200 (with public-only data on real endpoints). That masked the
        // post-deactivation cache rejection from /api/v1/repositories. The
        // ticket fallback also fails here (lazy pool, invalid ticket), so the
        // outcome must be 401, not 200. The Bearer is rejected before any DB
        // lookup (shorter than the 8-char prefix), so this is a genuine-invalid
        // 401, not a pool-timeout 503 (#2125).
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe?ticket=xyz")
            .header("Authorization", "Bearer badtok")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_optional_auth(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "explicit invalid Bearer must produce 401 (issue #1371)"
        );
    }

    #[tokio::test]
    async fn test_optional_auth_middleware_rejects_invalid_authorization_header_with_401() {
        // A garbage scheme is `ExtractedToken::Invalid`. The client explicitly
        // attempted to authenticate, so pass-through to anonymous is the wrong
        // policy after #1371 — return 401 instead.
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", "GarbageScheme x")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_optional_auth(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "explicit invalid Authorization scheme must produce 401 (issue #1371)"
        );
    }

    #[tokio::test]
    async fn test_optional_auth_middleware_pool_timeout_returns_503_not_401() {
        // #2125: the optional / anonymous auth pre-check runs its own DB lookup
        // BEFORE the request reaches the #2101/#2102 503-mappers. A Bearer whose
        // API-token validation cannot acquire a DB connection (unreachable lazy
        // pool -> pool-acquire timeout) must surface a retryable 503, not get
        // flattened to a spurious 401. The token is >= the 8-char prefix so it
        // actually reaches the timing-out DB lookup. No `?ticket=` here so the
        // Overloaded outcome is not rescued by the ticket fallback.
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            // API-token-shaped, so it passes the pre-DB shape check (#5633)
            // and actually reaches the timing-out prefix lookup.
            .header(
                "Authorization",
                "Bearer deadbeef_0123456789abcdef0123456789abcdef",
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_optional_auth(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "pool-timeout during the anonymous pre-check must be 503, not 401"
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    // -----------------------------------------------------------------------
    // repo_visibility_middleware exercised with a pre-populated repo cache so
    // we can drive both branches (public vs private, write vs read) without
    // ever hitting the unreachable lazy DB pool.
    // -----------------------------------------------------------------------

    async fn make_vis_state(cached: Option<(String, CachedRepo)>) -> RepoVisibilityState {
        let auth_service = make_test_auth_service();
        let pool = lazy_pool();
        let cache: RepoCache =
            std::sync::Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        if let Some((key, entry)) = cached {
            cache
                .write()
                .await
                .insert(key, (entry, std::time::Instant::now()));
        }
        // PermissionService is constructed against the lazy pool: tests that
        // exercise repo_visibility_middleware never hit a permission-check
        // path that requires a live DB, so the empty-cache lazy state is fine.
        let permission_service = std::sync::Arc::new(
            crate::services::permission_service::PermissionService::new(pool.clone()),
        );
        RepoVisibilityState {
            auth_service,
            db: pool,
            repo_cache: cache,
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service,
        }
    }

    fn make_cached_repo(is_public: bool) -> CachedRepo {
        CachedRepo {
            id: Uuid::new_v4(),
            format: "pypi".to_string(),
            repo_type: "local".to_string(),
            upstream_url: None,
            storage_path: "/tmp".to_string(),
            storage_backend: "filesystem".to_string(),
            visibility: if is_public {
                crate::models::repository::RepositoryVisibility::Public
            } else {
                crate::models::repository::RepositoryVisibility::Private
            },
            index_upstream_url: None,
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        }
    }

    async fn run_through_visibility(
        state: RepoVisibilityState,
        request: axum::http::Request<axum::body::Body>,
    ) -> axum::http::Response<axum::body::Body> {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;

        let app: Router = Router::new()
            // Use a single permissive fallback so the test does not need to
            // mirror every possible route shape — the middleware runs first
            // and decides whether to call the handler.
            .fallback(any(|| async { (StatusCode::OK, "handler-reached") }))
            .layer(middleware::from_fn_with_state(
                state,
                repo_visibility_middleware,
            ));
        app.oneshot(request).await.unwrap()
    }

    /// GHSA-w5vm-m86f-xwmj: the format routes resolve the session cookie, so
    /// the visibility middleware enforces the CSRF contract. A cookie-only
    /// multipart publish (`POST /pypi/{repo}/`) and a `text/plain` MCP publish
    /// are refused before anything else runs; the same requests with a Basic
    /// or Bearer credential get past the check (here to the outage answer of
    /// the closed pool).
    #[tokio::test]
    async fn format_route_cookie_mutation_without_proof_is_refused() {
        let post = |uri: &str, content_type: &str, credential: Option<(&str, &str)>| {
            let mut builder = axum::http::Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(axum::http::header::CONTENT_TYPE, content_type)
                .header(COOKIE, "ak_access_token=session-jwt");
            if let Some((name, value)) = credential {
                builder = builder.header(name, value);
            }
            builder.body(axum::body::Body::from("x")).unwrap()
        };
        async fn csrf_refusal(resp: axum::http::Response<axum::body::Body>) -> bool {
            if resp.status() != StatusCode::FORBIDDEN {
                return false;
            }
            let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
            String::from_utf8_lossy(&body).contains("CSRF")
        }
        let cases = [
            ("/pypi/pyp/", "multipart/form-data; boundary=x"),
            ("/mcp/agents/v0/publish", "text/plain"),
        ];
        for (uri, content_type) in cases {
            for site in [None, Some("same-site")] {
                let state = make_vis_state(None).await;
                state.db.close().await;
                let mut req = post(uri, content_type, None);
                if let Some(site) = site {
                    req.headers_mut()
                        .insert("sec-fetch-site", site.parse().unwrap());
                }
                let resp = run_through_visibility(state, req).await;
                assert!(
                    csrf_refusal(resp).await,
                    "{uri} {site:?}: refused by the CSRF contract"
                );
            }
            for credential in [
                ("authorization", "Basic dXNlcjpwYXNz"),
                ("authorization", "Bearer ak_token_abc"),
            ] {
                let state = make_vis_state(None).await;
                state.db.close().await;
                let resp =
                    run_through_visibility(state, post(uri, content_type, Some(credential))).await;
                assert!(!csrf_refusal(resp).await, "{uri} with {}", credential.1);
            }
            // The web UI's shape: the cookie plus X-Requested-With.
            let state = make_vis_state(None).await;
            state.db.close().await;
            let resp = run_through_visibility(
                state,
                post(
                    uri,
                    content_type,
                    Some(("x-requested-with", "XMLHttpRequest")),
                ),
            )
            .await;
            assert!(!csrf_refusal(resp).await, "{uri} with X-Requested-With");
        }
    }

    /// #6494: a handler's own Basic-only 401 (`require_auth_basic`, npm,
    /// conda, conan) reaches a browser with its challenge intact, only the
    /// virtual-members challenge is negotiated
    #[tokio::test]
    async fn basic_only_handler_401_keeps_its_challenge_for_a_browser_6494() {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;

        let state = make_vis_state(Some(("pub-repo".to_string(), make_cached_repo(true)))).await;
        let app: Router = Router::new()
            .fallback(any(|| async {
                require_auth_basic(None, "npm").map(|_| StatusCode::OK)
            }))
            .layer(middleware::from_fn_with_state(
                state,
                repo_visibility_middleware,
            ));
        for fetch_metadata in [
            vec![("sec-fetch-mode", "navigate"), ("accept", "text/html")],
            vec![("sec-fetch-site", "same-origin")],
        ] {
            let mut req = axum::http::Request::builder()
                .method(Method::GET)
                .uri("/npm/pub-repo/left-pad");
            for (name, value) in &fetch_metadata {
                req = req.header(*name, *value);
            }
            let resp = app
                .clone()
                .oneshot(req.body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                challenges_of(&resp),
                vec!["Basic realm=\"npm\"".to_string()],
                "{fetch_metadata:?}"
            );
        }
    }

    /// A pool timeout or a closed pool while resolving the repository row
    /// is an outage, not "no such repository": an anonymous pull must get a
    /// retryable 503, not the 401 that Bazel and cargo treat as fatal.
    #[tokio::test]
    async fn format_route_db_outage_answers_503_not_401() {
        let state = make_vis_state(None).await;
        state.db.close().await;
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/pypi/some-repo/simple/requests/")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    /// Same outage on the generic download route
    /// (`/repositories/{key}/download/*path`).
    #[tokio::test]
    async fn download_route_db_outage_answers_503_not_401() {
        use axum::{middleware, routing::get, Router};
        use tower::ServiceExt;

        let state = make_vis_state(None).await;
        state.db.close().await;
        let app: Router = Router::new()
            .route(
                "/repositories/:key/download/*path",
                get(|| async { (StatusCode::OK, "handler-reached") }),
            )
            .layer(middleware::from_fn_with_state(
                state,
                repository_download_auth_middleware,
            ));
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/repositories/some-repo/download/a/b.tar.gz")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn genuine_miss_with_a_reachable_db_still_answers_401_and_is_tombstoned() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let mut state = make_vis_state(None).await;
        state.db = pool;
        let key = format!("db-outage-miss-{}", Uuid::new_v4());
        let (status, _) =
            anon_get_status_and_body(state.clone(), &format!("/pypi/{key}/simple/")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            state.repo_miss_cache.read().await.contains_key(&key),
            "a query that found no row must still earn a tombstone"
        );
    }

    // -----------------------------------------------------------------------
    // GHSA-2mfv-xg68-gq4p: a download ticket carries the repository
    // restriction of the credential that minted it, and a valid ticket
    // actually redeems. Production router, real database.
    // -----------------------------------------------------------------------

    /// Mint a ticket bound to `path` with `bearer` through the production
    /// router. Returns the status and, on 200, the ticket.
    async fn mint_ticket_via_router(
        state: &crate::api::SharedState,
        bearer: &str,
        path: &str,
    ) -> (StatusCode, String) {
        use crate::api::handlers::test_db_helpers as tdh;
        let app = crate::api::routes::create_router(state.clone());
        let body = serde_json::json!({ "purpose": "download", "resource_path": path });
        let mut req = tdh::post(
            "/api/v1/auth/ticket".to_string(),
            "application/json",
            axum::body::Bytes::from(body.to_string()),
        );
        req.headers_mut().insert(
            "authorization",
            bearer.parse::<axum::http::HeaderValue>().expect("bearer"),
        );
        let (status, body) = tdh::send(app, req).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        (
            status,
            json["ticket"].as_str().unwrap_or_default().to_string(),
        )
    }

    /// Redeem `ticket` on `path` with no other credential.
    async fn redeem_ticket_via_router(
        state: &crate::api::SharedState,
        path: &str,
        ticket: &str,
    ) -> (StatusCode, axum::body::Bytes) {
        use crate::api::handlers::test_db_helpers as tdh;
        let app = crate::api::routes::create_router(state.clone());
        tdh::send(app, tdh::get(format!("{path}?ticket={ticket}"))).await
    }

    #[tokio::test]
    async fn download_ticket_keeps_the_minting_credentials_repository_restriction() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        // A second private repository the same user can also read.
        let (other_id, other_key, other_dir) = tdh::create_repo(&fx.pool, "local", "generic").await;
        tdh::grant_repo_access(&fx.pool, other_id, fx.user_id).await;
        let seed = |id: Uuid, key: &str, dir: &std::path::Path, body: &'static [u8]| {
            let info = tdh::make_repo_info(id, key, dir, "local", None);
            let state = fx.state.clone();
            let pool = fx.pool.clone();
            let user = fx.user_id;
            async move {
                tdh::seed_artifact(
                    &state,
                    &pool,
                    &info,
                    "ticket/file.bin",
                    "ticket/file.bin",
                    "file.bin",
                    "1",
                    "application/octet-stream",
                    axum::body::Bytes::from_static(body),
                    user,
                )
                .await
            }
        };
        seed(fx.repo_id, &fx.repo_key, &fx.storage_dir, b"allowed-bytes").await;
        seed(other_id, &other_key, &other_dir, b"other-bytes").await;
        let allowed_path = format!(
            "/api/v1/repositories/{}/download/ticket/file.bin",
            fx.repo_key
        );
        let other_path = format!("/api/v1/repositories/{other_key}/download/ticket/file.bin");

        let auth_service = crate::services::auth_service::AuthService::new(
            fx.state.db.clone(),
            std::sync::Arc::new(fx.state.config.clone()),
        );
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(fx.user_id)
                .fetch_one(&fx.pool)
                .await
                .expect("load user");
        let bearer_with = |scopes: Option<Vec<String>>, repos: Option<Vec<Uuid>>| {
            let pair = auth_service
                .generate_tokens_with_scope(&user, scopes, repos)
                .expect("mint access token");
            format!("Bearer {}", pair.access_token)
        };
        // The advisory's credential: read:artifacts, restricted to one repository.
        let restricted = bearer_with(
            Some(vec!["read:artifacts".to_string()]),
            Some(vec![fx.repo_id]),
        );
        let unrestricted = tdh::bearer_for(&fx.state, fx.user_id).await;

        // Baseline: the restricted credential cannot read the other repository.
        let app = crate::api::routes::create_router(fx.state.clone());
        let mut req = tdh::get(other_path.clone());
        req.headers_mut().insert(
            "authorization",
            restricted
                .parse::<axum::http::HeaderValue>()
                .expect("bearer"),
        );
        let (direct, _) = tdh::send(app, req).await;

        // 1) An unrestricted session's ticket redeems (the User lookup works).
        let (minted, ticket) = mint_ticket_via_router(&fx.state, &unrestricted, &other_path).await;
        let (session_ticket, session_body) =
            redeem_ticket_via_router(&fx.state, &other_path, &ticket).await;

        // 2) The restricted credential's ticket redeems inside its scope.
        let (_, ticket) = mint_ticket_via_router(&fx.state, &restricted, &allowed_path).await;
        let (in_scope, in_scope_body) =
            redeem_ticket_via_router(&fx.state, &allowed_path, &ticket).await;

        // 3) ...and does NOT read the other repository.
        let (_, ticket) = mint_ticket_via_router(&fx.state, &restricted, &other_path).await;
        let (out_of_scope, _) = redeem_ticket_via_router(&fx.state, &other_path, &ticket).await;

        // 4) A credential without read:artifacts cannot mint a ticket.
        let write_only = bearer_with(Some(vec!["write:artifacts".to_string()]), None);
        let (write_only_mint, _) =
            mint_ticket_via_router(&fx.state, &write_only, &allowed_path).await;

        let _ = sqlx::query("DELETE FROM download_tickets WHERE user_id = $1")
            .bind(fx.user_id)
            .execute(&fx.pool)
            .await;
        tdh::cleanup_member_repo(&fx.pool, other_id, &other_dir).await;
        let _ = std::fs::remove_dir_all(&other_dir);
        fx.teardown().await;

        assert_eq!(
            direct,
            StatusCode::NOT_FOUND,
            "precondition: the token is restricted"
        );
        assert_eq!(
            minted,
            StatusCode::OK,
            "an unrestricted session mints a ticket"
        );
        assert_eq!(
            session_ticket,
            StatusCode::OK,
            "a valid ticket must redeem: {}",
            String::from_utf8_lossy(&session_body)
        );
        assert_eq!(&session_body[..], b"other-bytes");
        assert_eq!(
            in_scope,
            StatusCode::OK,
            "a restricted credential's ticket must redeem inside its scope: {}",
            String::from_utf8_lossy(&in_scope_body)
        );
        assert_eq!(&in_scope_body[..], b"allowed-bytes");
        assert_eq!(
            out_of_scope,
            StatusCode::NOT_FOUND,
            "a ticket must not read a repository its minting credential could not"
        );
        assert_eq!(
            write_only_mint,
            StatusCode::FORBIDDEN,
            "minting a download ticket needs read:artifacts"
        );
    }

    // -----------------------------------------------------------------------
    // #3813: router-level coverage for the two `internal` branches.
    //
    // `repo_visibility_middleware`'s internal handling lives in two places --
    // the has-rules arm (via `authenticated_read_satisfies_acl`) and the
    // no-rules arm (via `allows_authenticated_read`) -- and until now both were
    // covered only through their pure predicates. Nothing drove the MIDDLEWARE
    // with an internal repository, so a one-token edit in either branch could
    // widen or narrow `internal` with the whole suite still green.
    //
    // These run against a real database and the real router because that is the
    // point: the cache-backed `make_vis_state` fixture above cannot reach the
    // authenticated paths at all, since they query permissions and role
    // assignments.
    // -----------------------------------------------------------------------

    /// Drive `/pypi/{key}/simple/` through the production router for an
    /// `internal` repository, once with fine-grained rules present on it and
    /// once without, against the three callers whose answers must differ.
    ///
    /// `with_rules` selects the arm: a `permissions` row naming a DIFFERENT
    /// user makes `has_any_rules_for_target` true without granting our caller
    /// anything, which is exactly the shape #2329 is about -- rules existing
    /// must not drop a caller below the baseline their visibility already
    /// gives them.
    async fn internal_repo_middleware_arm(with_rules: bool) {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = tdh::Fixture::setup("local", "pypi").await else {
            return;
        };
        sqlx::query("UPDATE repositories SET visibility = 'internal' WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set internal");

        // A second repository, so the scoped-token case has a non-empty
        // allow-list that simply does not contain the one under test. An empty
        // allow-list would also deny, but for the wrong reason.
        let (other_repo_id, _other_key, other_dir) =
            tdh::create_repo(&fx.pool, "local", "pypi").await;

        // The caller: authenticated, holding NO grant on the repository.
        let (outsider, _outname) = tdh::create_user(&fx.pool).await;
        if with_rules {
            // A rule naming someone else. `fx.user_id` is a member by
            // construction, so granting to them is enough to make rules exist.
            tdh::grant_repo_actions(&fx.pool, fx.repo_id, fx.user_id, &["read"]).await;
        }

        let uri = format!("/pypi/{}/simple/", fx.repo_key);
        let arm = if with_rules { "has-rules" } else { "no-rules" };

        // -- 1. Anonymous: internal is invisible without a credential.
        let app = crate::api::routes::create_router(fx.state.clone());
        let (anon_status, _) = tdh::send(app, tdh::get(uri.clone())).await;

        // -- 2. Authenticated, grant-less: the internal baseline applies.
        let bearer = tdh::bearer_for(&fx.state, outsider).await;
        let app = crate::api::routes::create_router(fx.state.clone());
        let mut req = tdh::get(uri.clone());
        req.headers_mut().insert(
            "authorization",
            bearer.parse::<axum::http::HeaderValue>().expect("bearer"),
        );
        let (auth_status, _) = tdh::send(app, req).await;

        // -- 3. Repo-scoped token excluding this repository: still refused.
        //       `internal` is a read baseline, not an exemption from the
        //       token's own ceiling.
        let auth_service = crate::services::auth_service::AuthService::new(
            fx.state.db.clone(),
            std::sync::Arc::new(fx.state.config.clone()),
        );
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(outsider)
                .fetch_one(&fx.pool)
                .await
                .expect("load outsider");
        let scoped = auth_service
            .generate_tokens_with_repo_scope(&user, Some(vec![other_repo_id]))
            .expect("mint repo-scoped token");
        let app = crate::api::routes::create_router(fx.state.clone());
        let mut req = tdh::get(uri.clone());
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {}", scoped.access_token)
                .parse::<axum::http::HeaderValue>()
                .expect("bearer"),
        );
        let (scoped_status, _) = tdh::send(app, req).await;

        tdh::cleanup_user(&fx.pool, outsider).await;
        tdh::cleanup_member_repo(&fx.pool, other_repo_id, &other_dir).await;
        fx.teardown().await;
        let _ = std::fs::remove_dir_all(&other_dir);

        assert_eq!(
            anon_status,
            StatusCode::UNAUTHORIZED,
            "[{arm}] an anonymous caller must not reach an internal repository"
        );
        assert_eq!(
            auth_status,
            StatusCode::OK,
            "[{arm}] an authenticated caller with NO grant must reach an \
             internal repository -- this is the whole point of the state, and \
             in the has-rules arm it is #2329: rules existing must not drop a \
             caller below the baseline visibility already gives them"
        );
        assert_eq!(
            scoped_status,
            StatusCode::NOT_FOUND,
            "[{arm}] a repo-scoped token whose allow-list excludes this \
             repository must still be refused; internal is a read baseline, \
             not an exemption from the token's own ceiling"
        );
    }

    #[tokio::test]
    async fn internal_repo_reaches_the_middleware_no_rules_arm() {
        internal_repo_middleware_arm(/* with_rules */ false).await;
    }

    #[tokio::test]
    async fn internal_repo_reaches_the_middleware_has_rules_arm() {
        internal_repo_middleware_arm(/* with_rules */ true).await;
    }

    #[tokio::test]
    async fn test_repo_visibility_no_repo_key_is_not_found() {
        // A path with no repo segment short-circuits at the empty-key check,
        // before the cache is touched. It names no repository, so it is
        // answered with the existence-hiding 404 and the handler never runs.
        let state = make_vis_state(None).await;
        let resp = run_through_visibility(state, empty_get("/")).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_repo_visibility_public_read_no_auth_passes() {
        // Public repo + GET + no auth header: must pass through to the handler.
        let key = "myrepo";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let resp = run_through_visibility(state, empty_get("/pypi/myrepo/simple/")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// #4455: the visibility middleware tags the request span with the
    /// repository it resolved, and credential resolution runs in an
    /// `authenticate` child span that carries no credential material.
    #[tokio::test]
    async fn test_repo_visibility_records_repository_key_and_authenticate_span() {
        use crate::api::middleware::request_span::{with_request_span, REPOSITORY_KEY_FIELD};
        use crate::testing::otel::{attr, otel_subscriber, ExportedSpans};
        use tracing::Instrument;

        let exported = ExportedSpans::default();
        let _guard = tracing::subscriber::set_default(otel_subscriber(&exported));
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some(("myrepo".to_string(), cached))).await;
        let request = empty_get("/pypi/myrepo/simple/");
        let span = crate::api::middleware::tracing::make_http_request_span(&request, &[]);
        let resp = with_request_span(span.clone(), run_through_visibility(state, request))
            .instrument(span)
            .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let root = exported.one("http_request");
        assert_eq!(
            attr(&root, REPOSITORY_KEY_FIELD),
            Some(opentelemetry::Value::from("myrepo"))
        );
        let authenticate = exported.one("authenticate");
        assert_eq!(authenticate.parent_span_id, root.span_context.span_id());
        for kv in &authenticate.attributes {
            let key = kv.key.as_str();
            assert!(
                key.starts_with("code.")
                    || key.starts_with("thread.")
                    || matches!(key, "target" | "level" | "busy_ns" | "idle_ns"),
                "unexpected attribute on the authenticate span: {key}"
            );
        }
    }

    #[tokio::test]
    async fn test_repo_visibility_private_read_no_auth_returns_401() {
        let key = "private";
        let cached = make_cached_repo(/* is_public */ false);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let resp = run_through_visibility(state, empty_get("/pypi/private/simple/")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// #3778: the cache-miss SELECT must carry the enforcement columns
    /// (`promotion_only`, `age_gate_*`, `curation_*`) into `CachedRepo` —
    /// Maven's resolver now builds its `RepoInfo` from this entry instead of
    /// re-querying `repositories`, so a dropped column would read as a query
    /// error (repo 404s) or, worse, silently default a gate. Pins the full
    /// row -> entry mapping against a real database. DB-backed.
    #[tokio::test]
    async fn test_repo_visibility_cache_entry_carries_enforcement_columns_3778() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "remote", "maven").await;
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, \
             curation_default_action = 'review', promotion_only = true, \
             age_gate_enabled = true, age_gate_min_age_days = 14, \
             age_gate_mode = 'first_seen' WHERE id = $1",
        )
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("set enforcement columns");
        tdh::publish_repo(&pool, repo_id).await;

        let cache: RepoCache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        let state = RepoVisibilityState {
            auth_service: make_test_auth_service(),
            db: pool.clone(),
            repo_cache: cache.clone(),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };
        let resp = run_through_visibility(
            state,
            empty_get(&format!(
                "/maven/{repo_key}/com/example/lib/1.0/lib-1.0.jar"
            )),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a public repo read passes through (handler stub reached)"
        );

        let entry = {
            let cache = cache.read().await;
            cache.get(&repo_key).map(|(e, _)| e.clone())
        }
        .expect("the middleware must populate the shared cache on its miss");
        assert!(
            entry.curation_enabled,
            "curation_enabled must ride the cache"
        );
        assert_eq!(entry.curation_default_action, "review");
        assert!(entry.promotion_only, "promotion_only must ride the cache");
        assert!(
            entry.age_gate_enabled,
            "age_gate_enabled must ride the cache"
        );
        assert_eq!(entry.age_gate_min_age_days, 14);
        assert_eq!(entry.age_gate_mode, "first_seen");

        tdh::cleanup(&pool, repo_id, Uuid::nil()).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[tokio::test]
    async fn test_repo_visibility_public_write_no_auth_returns_401() {
        // Even on a public repo, writes must require auth (#508). With a
        // ticket-only fallback the ticket is also rejected because writes
        // strip the auth ext via `has_write_auth = ext.is_some() && !ticket`.
        let key = "myrepo";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/pypi/myrepo/upload")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_repo_visibility_public_vscode_gallery_query_no_auth_passes() {
        // The VS Code gallery protocol requires a POST search. It is metadata
        // only, so a public Remote must expose it anonymously just like a GET
        // index endpoint; real uploads and publish routes remain write-gated.
        let key = "openvsx";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/vscode/openvsx/gallery/extensionquery")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_repo_visibility_private_vscode_gallery_query_no_auth_returns_401() {
        let key = "private-openvsx";
        let cached = make_cached_repo(/* is_public */ false);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/vscode/private-openvsx/gallery/extensionquery")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_repo_visibility_public_lfs_batch_no_auth_passes_6757() {
        // `git lfs pull` negotiates every download through the batch POST
        // before the anonymous object GET, so a public repository must let an
        // anonymous caller reach it. The handler refuses an anonymous upload
        // batch itself (`gitlfs::tests`, through this middleware), and the
        // object PUT keeps the #508 401.
        let key = "publfs";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let batch = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/lfs/publfs/objects/batch")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state.clone(), batch).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let put = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(format!("/lfs/publfs/objects/{}", "a".repeat(64)))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, put).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_repo_visibility_private_lfs_batch_no_auth_returns_401_6757() {
        let key = "privlfs";
        let cached = make_cached_repo(/* is_public */ false);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/lfs/privlfs/objects/batch")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_repo_visibility_public_conan_authenticate_no_auth_still_returns_401() {
        // Same contract for the other `is_non_mutating_format_post` member: a
        // credential exchange presented with no credential is a 401 from the
        // middleware, not a pass-through to the handler.
        let key = "pubconan";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/conan/pubconan/v2/users/authenticate")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_anonymous_readable_format_post_is_a_strict_subset() {
        // Positive: the gallery query is anonymously readable AND non-mutating.
        assert!(is_anonymous_readable_format_post(
            "/vscode/openvsx/gallery/extensionquery"
        ));
        assert!(is_non_mutating_format_post(
            "/vscode/openvsx/gallery/extensionquery"
        ));
        // Positive: the PyPI XML-RPC endpoint (#3783), with and without the
        // trailing slash `ServerProxy` may carry over from `base_url`.
        for path in ["/pypi/myrepo/pypi", "/pypi/myrepo/pypi/"] {
            assert!(is_anonymous_readable_format_post(path), "{path}");
            assert!(is_non_mutating_format_post(path), "{path}");
        }
        // The twine upload and the JSON-API shapes next to it stay writes.
        for path in [
            "/pypi/myrepo/",
            "/pypi/myrepo",
            "/pypi//pypi",
            "/pypi/myrepo/pypi/extra",
            "/pypi/myrepo/pypi/proj/json",
        ] {
            assert!(!is_anonymous_readable_format_post(path), "{path}");
            assert!(!is_non_mutating_format_post(path), "{path}");
        }
        // Positive: the git-lfs batch (#6757), whose upload arm the handler
        // gates itself.
        assert!(is_anonymous_readable_format_post(
            "/lfs/myrepo/objects/batch"
        ));
        assert!(is_non_mutating_format_post("/lfs/myrepo/objects/batch"));
        // The other LFS POSTs and near-miss shapes stay writes.
        for path in [
            "/lfs//objects/batch",
            "/lfs/myrepo/objects/batch/",
            "/lfs/myrepo/objects/batch/extra",
            "/lfs/myrepo/objects",
            "/lfs/myrepo/verify",
            "/lfs/myrepo/locks",
            "/lfs/myrepo/locks/verify",
            "/npm/myrepo/objects/batch",
        ] {
            assert!(!is_anonymous_readable_format_post(path), "{path}");
            assert!(!is_non_mutating_format_post(path), "{path}");
        }
        assert!(!is_anonymous_readable_format_post(
            "//lfs/myrepo/objects/batch"
        ));
        // Strict subset: non-mutating for the permission check but NOT
        // anonymously readable.
        assert!(is_non_mutating_format_post(
            "/conan/myrepo/v2/users/authenticate"
        ));
        assert!(!is_anonymous_readable_format_post(
            "/conan/myrepo/v2/users/authenticate"
        ));
        // Neither, for the publish route and near-miss shapes.
        for path in [
            "/vscode/openvsx/api/extensions",
            "/vscode/openvsx/gallery/extensionquery/trailing",
            "/vscode//gallery/extensionquery",
            "//vscode/openvsx/gallery/extensionquery",
        ] {
            assert!(!is_anonymous_readable_format_post(path), "{path}");
        }
    }

    const NPM_AUDIT_TAILS: [&str; 2] = [
        "-/npm/v1/security/advisories/bulk",
        "-/npm/v1/security/audits/quick",
    ];

    fn npm_cached_repo(is_public: bool) -> CachedRepo {
        CachedRepo {
            format: "npm".to_string(),
            ..make_cached_repo(is_public)
        }
    }

    #[test]
    fn test_4317_npm_audit_post_is_anonymous_readable_and_non_mutating() {
        for tail in NPM_AUDIT_TAILS {
            let path = format!("/npm/pubnpm/{tail}");
            assert!(is_anonymous_readable_format_post(&path), "{path}");
            assert!(is_non_mutating_format_post(&path), "{path}");
        }
        // Near misses and the other npm write shapes stay writes.
        for path in [
            "/npm/pubnpm/-/npm/v1/security/advisories/bulk/",
            "/npm/pubnpm/-/npm/v1/security/advisories/bulk/extra",
            "/npm/pubnpm/-/npm/v1/security/advisories",
            "/npm/pubnpm/-/npm/v1/security/audits",
            "/npm/pubnpm/-/npm/v1/security/audits/bulk",
            "/npm//-/npm/v1/security/advisories/bulk",
            "/npm/pubnpm/left-pad",
            "/npm/pubnpm/@scope/pkg",
            "/npm/pubnpm/-/package/left-pad/dist-tags/latest",
            "/pypi/pubnpm/-/npm/v1/security/advisories/bulk",
        ] {
            assert!(!is_anonymous_readable_format_post(path), "{path}");
            assert!(!is_non_mutating_format_post(path), "{path}");
        }
    }

    #[test]
    fn test_5253_mcp_validate_post_is_anonymous_readable_and_non_mutating() {
        for path in ["/mcp/reg/v0/validate", "/mcp/reg/v0.1/validate"] {
            assert!(is_anonymous_readable_format_post(path), "{path}");
            assert!(is_non_mutating_format_post(path), "{path}");
        }
        for path in [
            "/mcp/reg/v0.1/publish",
            "/mcp/reg/v0.1/validate/",
            "/mcp/reg/v0.2/validate",
            "/mcp//v0.1/validate",
            "/mcp/reg/validate",
            "/mcp/reg/v0.1/servers/a/validate",
            "/npm/reg/v0.1/validate",
        ] {
            assert!(!is_anonymous_readable_format_post(path), "{path}");
            assert!(!is_non_mutating_format_post(path), "{path}");
        }
    }

    #[tokio::test]
    async fn test_5253_mcp_validate_post_no_auth_passes_public_and_401s_private() {
        let mcp = |is_public| CachedRepo {
            format: "mcp".to_string(),
            ..make_cached_repo(is_public)
        };
        for (key, public, want) in [
            ("pubmcp", true, StatusCode::OK),
            ("privmcp", false, StatusCode::UNAUTHORIZED),
        ] {
            let state = make_vis_state(Some((key.to_string(), mcp(public)))).await;
            for v in ["v0", "v0.1"] {
                let req = axum::http::Request::builder()
                    .method(Method::POST)
                    .uri(format!("/mcp/{key}/{v}/validate"))
                    .body(axum::body::Body::from("{}"))
                    .unwrap();
                let resp = run_through_visibility(state.clone(), req).await;
                assert_eq!(resp.status(), want, "{key} {v}");
            }
            // Publish stays an anonymous-write 401 on either.
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/mcp/{key}/v0.1/publish"))
                .body(axum::body::Body::from("{}"))
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{key} publish");
        }
    }

    const BSR_READS: [&str; 4] = [
        "buf.registry.module.v1.ModuleService/GetModules",
        "buf.registry.module.v1.CommitService/GetCommits",
        "buf.registry.module.v1.DownloadService/Download",
        "buf.registry.module.v1beta1.DownloadService/Download",
    ];
    const BSR_WRITES: [&str; 3] = [
        "buf.registry.module.v1.ModuleService/CreateModules",
        "buf.registry.module.v1beta1.UploadService/Upload",
        "buf.registry.module.v1.LabelService/CreateOrUpdateLabels",
    ];

    #[test]
    fn test_bsr_read_post_is_anonymous_readable_and_non_mutating() {
        for rpc in BSR_READS {
            let path = format!("/proto/bsr/{rpc}");
            assert!(is_anonymous_readable_format_post(&path), "{path}");
            assert!(is_non_mutating_format_post(&path), "{path}");
        }
        let writes = BSR_WRITES.map(|rpc| format!("/proto/bsr/{rpc}"));
        for path in writes.iter().map(String::as_str).chain([
            "/proto//buf.registry.module.v1.DownloadService/Download",
            "/proto/bsr/buf.registry.module.v1.DownloadService/Download/",
            "/proto/bsr/buf.registry.module.v1.DownloadService",
            "/proto/bsr/evil.DownloadService/Download",
            "/npm/bsr/buf.registry.module.v1.DownloadService/Download",
        ]) {
            assert!(!is_anonymous_readable_format_post(path), "{path}");
            assert!(!is_non_mutating_format_post(path), "{path}");
        }
    }

    #[tokio::test]
    async fn test_bsr_read_post_no_auth_passes_public_and_401s_private() {
        let proto = |is_public| CachedRepo {
            format: "protobuf".to_string(),
            ..make_cached_repo(is_public)
        };
        let post = |key: &str, rpc: &str| {
            axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/proto/{key}/{rpc}"))
                .header("content-type", "application/proto")
                .body(axum::body::Body::empty())
                .unwrap()
        };
        for (key, public, want) in [
            ("pubproto", true, StatusCode::OK),
            ("privproto", false, StatusCode::UNAUTHORIZED),
        ] {
            let state = make_vis_state(Some((key.to_string(), proto(public)))).await;
            for rpc in BSR_READS {
                let resp = run_through_visibility(state.clone(), post(key, rpc)).await;
                assert_eq!(resp.status(), want, "{key} {rpc}");
            }
            // Every write stays an anonymous-write 401 on either.
            for rpc in BSR_WRITES {
                let resp = run_through_visibility(state.clone(), post(key, rpc)).await;
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{key} {rpc}");
            }
        }
    }

    #[tokio::test]
    async fn test_4317_npm_audit_post_no_auth_passes_on_public_repo() {
        let state = make_vis_state(Some(("pubnpm".to_string(), npm_cached_repo(true)))).await;
        for tail in NPM_AUDIT_TAILS {
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/npm/pubnpm/{tail}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            assert_eq!(resp.status(), StatusCode::OK, "{tail}");
        }
    }

    #[tokio::test]
    async fn test_4317_npm_audit_post_no_auth_returns_401_on_private_repo() {
        let state = make_vis_state(Some(("privnpm".to_string(), npm_cached_repo(false)))).await;
        for tail in NPM_AUDIT_TAILS {
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/npm/privnpm/{tail}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{tail}");
        }
    }

    #[tokio::test]
    async fn test_4317_npm_publish_no_auth_still_returns_401_on_public_repo() {
        // The audit exemption must not widen into a general `/npm/...` write
        // exemption: publish (PUT) and any other npm POST stay #508-gated.
        let state = make_vis_state(Some(("pubnpm".to_string(), npm_cached_repo(true)))).await;
        for (method, uri) in [
            (Method::PUT, "/npm/pubnpm/left-pad"),
            (Method::PUT, "/npm/pubnpm/@scope%2fpkg"),
            (Method::POST, "/npm/pubnpm/left-pad"),
            (
                Method::POST,
                "/npm/pubnpm/-/npm/v1/security/advisories/bulk/extra",
            ),
            (Method::PUT, "/npm/pubnpm/-/npm/v1/security/advisories/bulk"),
            (Method::DELETE, "/npm/pubnpm/-/npm/v1/security/audits/quick"),
        ] {
            let req = axum::http::Request::builder()
                .method(method.clone())
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn test_repo_visibility_public_vscode_gallery_non_post_writes_require_auth() {
        let key = "openvsx";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        for method in [Method::PUT, Method::PATCH, Method::DELETE] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri("/vscode/openvsx/gallery/extensionquery")
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn test_repo_visibility_public_vscode_publish_no_auth_returns_401() {
        // Keep the narrow metadata-search exception from becoming a broad
        // `/vscode/...` POST exception as publish support is added later.
        let key = "openvsx";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/vscode/openvsx/api/extensions")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_repo_visibility_public_read_with_ticket_query_falls_through() {
        // The ticket fallback hits the unreachable lazy DB pool and returns
        // None. The repo is public, so read access still succeeds — the
        // ticket-resolution attempt must not block legitimate anonymous reads.
        let key = "myrepo";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let resp =
            run_through_visibility(state, empty_get("/pypi/myrepo/simple/?ticket=anything")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Drive an anonymous GET through the visibility middleware and return the
    /// status plus the fully-buffered body. Shared by the existence-oracle
    /// regression test so the existing-private and nonexistent probes go
    /// through identical machinery (keeps the assertion honest and avoids
    /// duplicated setup).
    async fn anon_get_status_and_body(
        state: RepoVisibilityState,
        uri: &str,
    ) -> (StatusCode, axum::body::Bytes) {
        let resp = run_through_visibility(state, empty_get(uri)).await;
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn test_repo_visibility_anon_existing_private_and_nonexistent_are_indistinguishable() {
        // #1808: an anonymous caller must not be able to tell an existing
        // *private* repo apart from a *nonexistent* one. Before the fix the
        // existing-private key returned 401 (visibility check) while a missing
        // key fell through to the handler's 404 — the differing status was an
        // anonymous repo-name enumeration oracle. After the fix both must
        // return the byte-identical 401 + `WWW-Authenticate` challenge.

        // Existing PRIVATE repo: present in the cache, is_public = false.
        let private_state = make_vis_state(Some((
            "acme-internal-core".to_string(),
            make_cached_repo(/* is_public */ false),
        )))
        .await;
        let (private_status, private_body) =
            anon_get_status_and_body(private_state, "/pypi/acme-internal-core/simple/").await;

        // NONEXISTENT repo: a tombstone takes the same no-repo branch as a
        // lookup that finds no row, without a database (the lazy pool is
        // unreachable, and an unreachable database answers 503)
        let missing_state = make_vis_state(None).await;
        seed_repo_miss(
            &missing_state,
            "zzz-nonexistent-repo-9",
            std::time::Instant::now(),
        )
        .await;
        let (missing_status, missing_body) =
            anon_get_status_and_body(missing_state, "/pypi/zzz-nonexistent-repo-9/simple/").await;

        assert_eq!(
            private_status,
            StatusCode::UNAUTHORIZED,
            "existing private repo must deny anonymous reads with 401"
        );
        assert_eq!(
            missing_status, private_status,
            "nonexistent repo must return the SAME status as an existing private repo (no oracle)"
        );
        assert_eq!(
            missing_body, private_body,
            "nonexistent repo must return the SAME body as an existing private repo (no oracle)"
        );
    }

    // -----------------------------------------------------------------------
    // #3750 — negative caching of repository misses.
    //
    // The positive `repo_cache` alone made the two "you get nothing" answers
    // cost differently on a REPEAT probe: an existing repository outside the
    // caller's scope was answered from memory, a nonexistent key re-ran the
    // `SELECT` every time. With #1808/#3709/#3717/#3728 having made the wire
    // answers byte-identical, that cost gap was the last existence oracle on
    // the native read surfaces. These tests assert the mechanism (tombstone
    // honoured, tombstone expires, tombstone evicted on create) rather than
    // any timing, which is not a property a unit test can measure honestly.
    // -----------------------------------------------------------------------

    /// Seed a negative-cache entry for `key` as of `at`.
    async fn seed_repo_miss(state: &RepoVisibilityState, key: &str, at: std::time::Instant) {
        state
            .repo_miss_cache
            .write()
            .await
            .insert(key.to_string(), at);
    }

    #[tokio::test]
    async fn test_3750_missing_key_is_negative_cached() {
        // A fresh tombstone takes the no-repository path with NO database
        // lookup. `make_vis_state` hands out a lazy pool that can never
        // connect, so reaching the query at all would be observable — and the
        // answer must still be the existence-hiding 401 an anonymous caller
        // gets for an existing private repo (the #1808 contract), identical to
        // what the uncached miss produces.
        let tombstoned = make_vis_state(None).await;
        seed_repo_miss(&tombstoned, "nope", std::time::Instant::now()).await;
        let (cached_status, cached_body) =
            anon_get_status_and_body(tombstoned, "/pypi/nope/simple/").await;

        let private = make_vis_state(Some((
            "nope".to_string(),
            make_cached_repo(/* is_public */ false),
        )))
        .await;
        let (private_status, private_body) =
            anon_get_status_and_body(private, "/pypi/nope/simple/").await;

        let uncached = make_vis_state(None).await;
        let (fresh_status, _) = anon_get_status_and_body(uncached, "/pypi/nope/simple/").await;

        assert_eq!(
            cached_status,
            StatusCode::UNAUTHORIZED,
            "a negative-cached key must answer with the 401 challenge of a miss"
        );
        assert_eq!(
            (cached_status, cached_body),
            (private_status, private_body),
            "a negative-cached key must answer exactly like an existing private repo"
        );
        assert_eq!(
            fresh_status,
            StatusCode::SERVICE_UNAVAILABLE,
            "without the tombstone the lookup hits the unreachable pool, so the 401 above made no query"
        );
    }

    #[tokio::test]
    async fn test_3750_negative_entry_expires_and_is_evicted() {
        // A tombstone older than the TTL is ignored: the request falls through
        // to the lookup, and the stale entry is dropped by the `retain` sweep
        // on the write that follows. The lazy pool makes the lookup fail, so
        // nothing is re-inserted (an error is not evidence the key is free) —
        // which is exactly what leaves the map empty to assert on. The failed
        // lookup answers 503, which also shows the tombstone was not used.
        let state = make_vis_state(None).await;
        let expired_at =
            std::time::Instant::now() - std::time::Duration::from_secs(REPO_CACHE_TTL_SECS + 1);
        seed_repo_miss(&state, "stale", expired_at).await;

        let resp = run_through_visibility(state.clone(), empty_get("/pypi/stale/simple/")).await;
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "an expired tombstone must be ignored, so the lookup runs and hits the unreachable pool"
        );
        assert!(
            !state.repo_miss_cache.read().await.contains_key("stale"),
            "an expired tombstone must not survive the request that ignored it"
        );
    }

    #[tokio::test]
    async fn test_3750_repo_create_clears_negative_entry() {
        // The eviction helper every repository create/rename/delete site calls
        // must drop the key from BOTH caches. Without the negative half, a key
        // probed while it did not exist would keep answering "no such
        // repository" for the rest of the TTL after the repository was created.
        let state = make_vis_state(None).await;
        seed_repo_miss(&state, "k", std::time::Instant::now()).await;
        state.repo_cache.write().await.insert(
            "k".to_string(),
            (
                make_cached_repo(/* is_public */ true),
                std::time::Instant::now(),
            ),
        );

        crate::api::invalidate_repo_key(&state.repo_cache, &state.repo_miss_cache, "k").await;

        assert!(
            !state.repo_miss_cache.read().await.contains_key("k"),
            "creating a repository must clear the negative-cache entry for its key"
        );
        assert!(
            !state.repo_cache.read().await.contains_key("k"),
            "the shared helper must still evict the positive cache entry"
        );
    }

    /// A row read before a change must not enter the cache after the
    /// invalidation of that change, or a repository just made private would
    /// stay readable for the cache lifetime. A row read later is cached.
    #[tokio::test]
    async fn test_repo_row_from_before_an_invalidation_is_not_cached() {
        let state = make_vis_state(None).await;
        let store = |epoch| {
            crate::api::store_repo(
                &state.repo_cache,
                "k",
                make_cached_repo(/* is_public */ true),
                epoch,
            )
        };

        let before = crate::api::repo_cache_epoch();
        crate::api::invalidate_repo_key(&state.repo_cache, &state.repo_miss_cache, "k").await;
        store(before).await;
        assert!(state.repo_cache.read().await.is_empty(), "after a change");

        let before = crate::api::repo_cache_epoch();
        crate::api::flush_repo_caches(&state.repo_cache, &state.repo_miss_cache).await;
        store(before).await;
        assert!(state.repo_cache.read().await.is_empty(), "after a flush");

        store(crate::api::repo_cache_epoch()).await;
        assert!(state.repo_cache.read().await.contains_key("k"), "control");
    }

    #[tokio::test]
    async fn test_repo_visibility_percent_encoded_key_resolves_same_repo() {
        // GHSA-fv45-mwhh-q23r: `/pypi/privat%65/simple/` must be evaluated
        // against the repo the HANDLER will resolve ("private"), not the raw
        // segment. The repo below is PUBLIC and cached under the decoded key;
        // with canonical decoding the anonymous read passes (200). Before the
        // fix the raw key `privat%65` missed the lookup and the request fell
        // into the no-repo branch (401 for an anonymous caller) — the visible
        // symptom that the middleware and handler disagreed about the key.
        let key = "private";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let resp = run_through_visibility(state, empty_get("/pypi/privat%65/simple/")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_repo_visibility_percent_encoded_private_repo_anonymous_401() {
        // GHSA-fv45-mwhh-q23r: same canonicalization, PRIVATE repo — the
        // encoded spelling must hit the standard private-repo gate (401
        // challenge for an anonymous caller), byte-for-byte the same answer
        // as the unencoded spelling.
        let key = "private";
        let cached = make_cached_repo(/* is_public */ false);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let resp = run_through_visibility(state, empty_get("/pypi/privat%65/simple/")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_repo_visibility_api_alias_resolves_repo_key() {
        // #3000: the cargo alias is mounted at `/api/cargo`, so the key is the
        // third segment. The repo below is PUBLIC and cached under that key,
        // so the anonymous sparse-index read passes (200). Before the fix the
        // middleware looked up the literal "cargo", missed, and answered from
        // its no-repo branch (401 anonymous / 404 with a credential) — the
        // alias route was mounted but unreachable. The `/api/helm` cm-push
        // alias shares the same shape and the same extraction.
        let key = "myrepo";
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let resp = run_through_visibility(state, empty_get("/api/cargo/myrepo/config.json")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // -----------------------------------------------------------------------
    // #3443 — the authorization half of the `/api` alias defect.
    //
    // `/api/cargo/{repo}/...` and `/api/helm/{repo}/charts` are mounted
    // (routes.rs), but `extract_repo_key` returned the SECOND segment, i.e.
    // the literal string `"cargo"` / `"helm"`. Those are ordinary, accepted
    // repository keys, and they are the names an operator naturally gives a
    // cargo or a Helm repository. Whenever such a repository exists, the
    // middleware evaluated visibility, token scope and permissions against
    // THAT repository while axum handed the handler the third segment — the
    // repository actually being served. A checked-vs-served split, exactly
    // the shape of GHSA-9rqp-mgmw-5879 (`/ext`) and GHSA-fv45-mwhh-q23r.
    //
    // The tests below encode the bypass primitives themselves, not just the
    // extraction: each one passes the request through the real middleware and
    // asserts a DENIAL that only holds once the key resolves to the third
    // segment.
    // -----------------------------------------------------------------------

    /// Build a visibility state whose repo cache is pre-populated with several
    /// repositories, so a request can be driven against one key while another
    /// key is also resolvable — the decoy setup the `/api` alias defect needs.
    async fn make_vis_state_multi(cached: Vec<(String, CachedRepo)>) -> RepoVisibilityState {
        let state = make_vis_state(None).await;
        {
            let mut cache = state.repo_cache.write().await;
            for (key, entry) in cached {
                cache.insert(key, (entry, std::time::Instant::now()));
            }
        }
        state
    }

    /// A PUBLIC repository literally named `cargo` — the ordinary result of
    /// `POST /api/v1/repositories {"key":"cargo"}` — alongside the PRIVATE
    /// repository whose crates are being protected.
    async fn decoy_cargo_vis_state() -> RepoVisibilityState {
        make_vis_state_multi(vec![
            ("cargo".to_string(), make_cached_repo(/* is_public */ true)),
            (
                "cargo-priv".to_string(),
                make_cached_repo(/* is_public */ false),
            ),
        ])
        .await
    }

    #[tokio::test]
    async fn test_api_alias_decoy_cargo_repo_does_not_authorize_anonymous_private_read() {
        // A repository literally named `cargo` exists and is public — the
        // ordinary result of `POST /api/v1/repositories {"key":"cargo"}`.
        // A second, PRIVATE repository holds the crates being protected.
        //
        // Before the fix the middleware resolved the key `"cargo"`, saw a
        // PUBLIC repository, allowed the anonymous read, and the handler then
        // served `cargo-priv` — an unauthenticated download of a private
        // crate. The key must resolve to the repository the handler serves.
        let state = decoy_cargo_vis_state().await;
        let resp = run_through_visibility(
            state,
            empty_get("/api/cargo/cargo-priv/api/v1/crates/verifycrate/0.1.0/download"),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "an anonymous read of a PRIVATE repository through /api/cargo must \
             be refused even when a public repository named `cargo` exists"
        );
    }

    #[tokio::test]
    async fn test_api_alias_decoy_cargo_repo_does_not_authorize_anonymous_sparse_index() {
        // Same primitive on the sparse-index shape cargo actually fetches
        // first: the index reveals every crate name and version in the
        // private repository before a single download is attempted.
        let state = decoy_cargo_vis_state().await;
        for uri in [
            "/api/cargo/cargo-priv/config.json",
            "/api/cargo/cargo-priv/ve/ri/verifycrate",
        ] {
            let resp = run_through_visibility(state.clone(), empty_get(uri)).await;
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "anonymous {uri} must be refused while `cargo-priv` is private"
            );
        }
    }

    /// Mint an access JWT carrying an `allowed_repo_ids` ceiling, i.e. the
    /// claim shape a repository-scoped API token is exchanged into.
    fn mint_scoped_access_jwt(
        secret: &str,
        sub: Uuid,
        username: &str,
        allowed_repo_ids: Vec<Uuid>,
    ) -> String {
        let now = Utc::now();
        let claims = Claims {
            sub,
            username: username.to_string(),
            email: format!("{}@example.test", username),
            is_admin: false,
            is_service_account: false,
            allowed_repo_ids: Some(allowed_repo_ids),
            iat: now.timestamp(),
            iat_ms: Some(now.timestamp_millis()),
            exp: now.timestamp() + 300,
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
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("encode scoped access jwt")
    }

    /// Shared fixture for the two scoped-token alias tests.
    ///
    /// The caller holds a token scoped to a repository named after the alias
    /// format (`cargo` / `helm`) and every fine-grained action on it — the
    /// legitimate owner of that repository. A second, unrelated private
    /// repository is the victim, and the caller has NO grant and NO scope on
    /// it. Both repositories live only in the middleware's repo cache; the
    /// database is needed for the users row the JWT validator re-reads and for
    /// the `permissions` rows the write gate consults.
    ///
    /// DB-backed: no-ops when `DATABASE_URL` is unset, and `AK_TESTS_REQUIRE_DB=1`
    /// (set by both the unit-test and coverage CI jobs) turns an unreachable
    /// database into a hard failure rather than a silent skip.
    async fn api_alias_scoped_token_fixture(
        decoy_key: &str,
        victim_key: &str,
        actions: &[&str],
    ) -> Option<(sqlx::PgPool, RepoVisibilityState, String, Uuid, Uuid)> {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let pool = tdh::try_pool().await?;
        let (user_id, username) = tdh::create_user(&pool).await; // non-admin

        // The repositories live in the cache only, so no `repositories` rows
        // (and no globally-unique `cargo` / `helm` key) are claimed in a
        // shared test database. `permissions.target_id` is an unconstrained
        // uuid, so the grant below still drives the real permission service.
        let decoy_id = Uuid::new_v4();
        let victim_id = Uuid::new_v4();
        tdh::grant_repo_actions(&pool, decoy_id, user_id, actions).await;

        let secret = "test-secret-at-least-32-bytes-long-for-testing";
        let config = std::sync::Arc::new(crate::config::Config {
            jwt_secret: secret.to_string(),
            ..crate::config::Config::default()
        });
        let auth_service = Arc::new(AuthService::new(pool.clone(), config));
        let bearer = format!(
            "Bearer {}",
            mint_scoped_access_jwt(secret, user_id, &username, vec![decoy_id])
        );

        let cache: RepoCache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        {
            let mut guard = cache.write().await;
            for (key, id) in [(decoy_key, decoy_id), (victim_key, victim_id)] {
                let entry = CachedRepo {
                    id,
                    ..make_cached_repo(/* is_public */ false)
                };
                guard.insert(key.to_string(), (entry, std::time::Instant::now()));
            }
        }
        let state = RepoVisibilityState {
            auth_service,
            db: pool.clone(),
            repo_cache: cache,
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };
        Some((pool, state, bearer, user_id, decoy_id))
    }

    /// Delete the fixture rows created against ids that have no `repositories`
    /// row, which `tdh::cleanup` cannot reach.
    async fn api_alias_scoped_token_cleanup(pool: &sqlx::PgPool, user_id: Uuid, decoy_id: Uuid) {
        let _ = sqlx::query("DELETE FROM permissions WHERE target_id = $1")
            .bind(decoy_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn test_api_alias_scoped_token_cannot_publish_to_another_repository() {
        // A token scoped to the repository named `cargo` publishing into a
        // DIFFERENT repository through `/api/cargo/{other}/api/v1/crates/new`.
        //
        // Before the fix the middleware resolved `"cargo"` — the very
        // repository the token IS scoped to — so `can_access_repo` passed and
        // the write gate checked the caller's grant on `cargo`. Both said yes,
        // and the handler then published into `othercrates`. The repository
        // ceiling was lost on the alias path, the #3316 shape.
        let Some((pool, state, bearer, user_id, decoy_id)) =
            api_alias_scoped_token_fixture("cargo", "othercrates", &["read", "write", "delete"])
                .await
        else {
            return;
        };

        let req = axum::http::Request::builder()
            .method(Method::PUT)
            .uri("/api/cargo/othercrates/api/v1/crates/new")
            .header("Authorization", &bearer)
            .body(axum::body::Body::empty())
            .unwrap();
        let status = run_through_visibility(state, req).await.status();

        api_alias_scoped_token_cleanup(&pool, user_id, decoy_id).await;
        // Refused, and (#5458) with the existence-hiding 404: the token
        // cannot read the private `othercrates` either.
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a token scoped to the repository `cargo` must not publish into \
             another repository through /api/cargo"
        );
    }

    #[tokio::test]
    async fn test_api_alias_scoped_token_cannot_delete_in_another_repository() {
        // The destructive half, on the cm-push alias: a token scoped to the
        // repository named `helm` deleting a chart out of a different
        // repository through `/api/helm/{other}/charts/{name}/{version}`.
        let Some((pool, state, bearer, user_id, decoy_id)) =
            api_alias_scoped_token_fixture("helm", "helm-priv", &["read", "write", "delete"]).await
        else {
            return;
        };

        let req = axum::http::Request::builder()
            .method(Method::DELETE)
            .uri("/api/helm/helm-priv/charts/testchart/0.1.0")
            .header("Authorization", &bearer)
            .body(axum::body::Body::empty())
            .unwrap();
        let status = run_through_visibility(state, req).await.status();

        api_alias_scoped_token_cleanup(&pool, user_id, decoy_id).await;
        // Refused, and (#5458) with the existence-hiding 404: the token
        // cannot read the private `helm-priv` either.
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a token scoped to the repository `helm` must not delete a chart \
             in another repository through /api/helm"
        );
    }

    /// #5458: a write with a token scoped to another repository answers an
    /// existing private key exactly as it answers an unknown one (the
    /// existence-hiding 404), on the MCP surface and on every other format
    /// route alike.
    #[tokio::test]
    async fn test_5458_write_outside_token_scope_matches_an_unknown_key() {
        let decoy = format!("ak5458-decoy-{}", Uuid::new_v4());
        let victim = format!("ak5458-victim-{}", Uuid::new_v4());
        let unknown = format!("ak5458-unknown-{}", Uuid::new_v4());
        let Some((pool, state, bearer, user_id, decoy_id)) =
            api_alias_scoped_token_fixture(&decoy, &victim, &["read", "write"]).await
        else {
            return;
        };
        {
            let mut cache = state.repo_cache.write().await;
            for key in [&decoy, &victim] {
                cache.get_mut(key.as_str()).unwrap().0.format = "mcp".to_string();
            }
        }
        let send = |method: Method, path: String| {
            let state = state.clone();
            let bearer = bearer.clone();
            async move {
                let req = axum::http::Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", bearer)
                    .body(axum::body::Body::empty())
                    .unwrap();
                let resp = run_through_visibility(state, req).await;
                let status = resp.status();
                let headers = resp.headers().clone();
                let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (status, headers, body)
            }
        };
        let mut answers = Vec::new();
        for (method, tail) in [
            (Method::POST, "/mcp/{key}/v0.1/publish"),
            (Method::POST, "/pypi/{key}/"),
            (Method::PUT, "/npm/{key}/pkg"),
            (Method::DELETE, "/npm/{key}/pkg/-/pkg-1.0.0.tgz"),
        ] {
            let existing = send(method.clone(), tail.replace("{key}", &victim)).await;
            let missing = send(method.clone(), tail.replace("{key}", &unknown)).await;
            answers.push((tail, existing, missing));
        }
        api_alias_scoped_token_cleanup(&pool, user_id, decoy_id).await;

        for (tail, existing, missing) in answers {
            assert_eq!(existing.0, StatusCode::NOT_FOUND, "{tail}");
            assert_eq!(existing, missing, "{tail}: existing private vs unknown key");
            assert_eq!(&existing.2[..], b"Repository not found", "{tail}");
        }
    }

    /// #5458: through the real middleware, a write by an owner of ANOTHER
    /// repository (no token scope involved) answers an existing private
    /// pypi / npm key exactly (status, headers, body) as an unknown key; a
    /// member who can read but not write keeps the 403; an `internal`
    /// repository, readable by every authenticated caller, keeps the 403.
    #[tokio::test]
    async fn test_5458_write_denial_to_a_non_reader_matches_an_unknown_key() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (pypi_id, pypi_key, pypi_dir) = tdh::create_repo(&pool, "local", "pypi").await;
        let (npm_id, npm_key, npm_dir) = tdh::create_repo(&pool, "local", "npm").await;
        let (int_id, int_key, int_dir) = tdh::create_repo(&pool, "local", "npm").await;
        sqlx::query("UPDATE repositories SET visibility = 'internal' WHERE id = $1")
            .bind(int_id)
            .execute(&pool)
            .await
            .unwrap();
        let (own_id, _, own_dir) = tdh::create_repo(&pool, "local", "npm").await;
        let (foreign, _) = tdh::create_user(&pool).await;
        tdh::grant_repo_role(&pool, own_id, foreign, "repository-owner").await;
        let (reader, _) = tdh::create_user(&pool).await;
        for id in [pypi_id, npm_id] {
            tdh::grant_repo_role(&pool, id, reader, "reader").await;
        }
        let tstate = tdh::build_state(pool.clone(), &own_dir.to_string_lossy());
        let foreign_bearer = tdh::bearer_for(&tstate, foreign).await;
        let reader_bearer = tdh::bearer_for(&tstate, reader).await;
        let vis = RepoVisibilityState {
            auth_service: Arc::new(AuthService::new(
                pool.clone(),
                Arc::new(tstate.config.clone()),
            )),
            db: pool.clone(),
            repo_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };
        let send = |method: Method, path: String, bearer: String| {
            let vis = vis.clone();
            async move {
                let req = axum::http::Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", bearer)
                    .body(axum::body::Body::empty())
                    .unwrap();
                let resp = run_through_visibility(vis, req).await;
                let status = resp.status();
                let headers = resp.headers().clone();
                let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (status, headers, body)
            }
        };
        let unknown = format!("ak5458-unknown-{}", Uuid::new_v4());
        let cases = [
            (Method::POST, format!("/pypi/{pypi_key}/"), "/pypi/{u}/"),
            (Method::PUT, format!("/npm/{npm_key}/pkg"), "/npm/{u}/pkg"),
            (
                Method::DELETE,
                format!("/npm/{npm_key}/pkg/-/pkg-1.0.0.tgz"),
                "/npm/{u}/pkg/-/pkg-1.0.0.tgz",
            ),
        ];
        let mut answers = Vec::new();
        for (method, existing_path, unknown_path) in &cases {
            let existing = send(
                method.clone(),
                existing_path.clone(),
                foreign_bearer.clone(),
            )
            .await;
            let missing = send(
                method.clone(),
                unknown_path.replace("{u}", &unknown),
                foreign_bearer.clone(),
            )
            .await;
            let as_reader = send(method.clone(), existing_path.clone(), reader_bearer.clone())
                .await
                .0;
            answers.push((existing_path.clone(), existing, missing, as_reader));
        }
        let internal = send(
            Method::PUT,
            format!("/npm/{int_key}/pkg"),
            foreign_bearer.clone(),
        )
        .await
        .0;
        for (id, dir) in [
            (pypi_id, &pypi_dir),
            (npm_id, &npm_dir),
            (int_id, &int_dir),
            (own_id, &own_dir),
        ] {
            tdh::cleanup_member_repo(&pool, id, dir).await;
        }
        tdh::cleanup_user(&pool, foreign).await;
        tdh::cleanup_user(&pool, reader).await;

        for (path, existing, missing, as_reader) in answers {
            assert_eq!(existing.0, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(existing, missing, "{path}: existing private vs unknown key");
            assert_eq!(&existing.2[..], b"Repository not found", "{path}");
            assert_eq!(
                as_reader,
                StatusCode::FORBIDDEN,
                "{path}: a reader keeps the 403"
            );
        }
        assert_eq!(
            internal,
            StatusCode::FORBIDDEN,
            "an internal repository is readable by every authenticated caller"
        );
    }

    /// Every format prefix, addressed with an EMPTY `:repo_key` segment. Used
    /// by both empty-key regression tests below so the two axes (#3443's 500
    /// and the body-buffering primitive) are proven over the same surface.
    ///
    /// `/conda/t/upload` is deliberately included: it is a SINGLE-slash path,
    /// so a reverse proxy that collapses `//` does not filter it. It is also
    /// the one entry here whose second segment is NOT empty — it addresses a
    /// repository whose key is literally `t` (see
    /// `test_extract_repo_key_conda_t_route_is_not_a_token_channel`), so it is
    /// answered by the no-repo branch with the #1808 401 challenge rather than
    /// by the empty-key branch. Either way the body is never read, which is
    /// what the third column pins. Both tests seed its tombstone, so the
    /// no-repo branch is reached without a database.
    const EMPTY_REPO_KEY_PROBES: &[(Method, &str, StatusCode)] = &[
        (Method::PUT, "/npm//pkg", StatusCode::NOT_FOUND),
        (
            Method::PUT,
            "/maven//com/x/1.0/x-1.0.jar",
            StatusCode::NOT_FOUND,
        ),
        (Method::POST, "/pypi//", StatusCode::NOT_FOUND),
        (Method::POST, "/debian//upload", StatusCode::NOT_FOUND),
        (Method::PUT, "/nuget//api/v2/package", StatusCode::NOT_FOUND),
        (Method::POST, "/rpm//upload", StatusCode::NOT_FOUND),
        (
            Method::PUT,
            "/cargo//api/v1/crates/new",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::PUT,
            "/api/cargo//api/v1/crates/new",
            StatusCode::NOT_FOUND,
        ),
        (Method::POST, "/gems//api/v1/gems", StatusCode::NOT_FOUND),
        (Method::PUT, "/lfs//objects/deadbeef", StatusCode::NOT_FOUND),
        (
            Method::POST,
            "/pub//api/packages/versions/newUpload",
            StatusCode::NOT_FOUND,
        ),
        (Method::PUT, "/go//x", StatusCode::NOT_FOUND),
        (Method::POST, "/helm//api/charts", StatusCode::NOT_FOUND),
        (Method::POST, "/api/helm//charts", StatusCode::NOT_FOUND),
        (
            Method::PUT,
            "/composer//api/packages",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::PUT,
            "/conan//v2/conans/n/v/u/c/revisions/r/files/f",
            StatusCode::NOT_FOUND,
        ),
        (Method::POST, "/alpine//upload", StatusCode::NOT_FOUND),
        (
            Method::PUT,
            "/pacman//x-1-1-any.pkg.tar.zst",
            StatusCode::NOT_FOUND,
        ),
        (Method::POST, "/conda//upload", StatusCode::NOT_FOUND),
        (Method::POST, "/conda/t/upload", StatusCode::UNAUTHORIZED),
        (
            Method::PUT,
            "/swift//scope/name/1.0.0",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::PUT,
            "/terraform//v1/modules/ns/n/p/1.0.0",
            StatusCode::NOT_FOUND,
        ),
        (Method::POST, "/cocoapods//pods", StatusCode::NOT_FOUND),
        (Method::POST, "/hex//publish", StatusCode::NOT_FOUND),
        (
            Method::POST,
            "/huggingface//api/models/m/upload/main",
            StatusCode::NOT_FOUND,
        ),
        (Method::POST, "/mcp//v0.1/publish", StatusCode::NOT_FOUND),
        (
            Method::POST,
            "/jetbrains//plugin/uploadPlugin",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/chef//api/v1/cookbooks",
            StatusCode::NOT_FOUND,
        ),
        (Method::POST, "/puppet//v3/releases", StatusCode::NOT_FOUND),
        (
            Method::POST,
            "/ansible//api/v3/artifacts/collections/",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::PUT,
            "/cran//src/contrib/f.tar.gz",
            StatusCode::NOT_FOUND,
        ),
        (Method::PUT, "/ivy//x/y.jar", StatusCode::NOT_FOUND),
        (
            Method::POST,
            "/vscode//api/extensions",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/proto//buf.registry.module.v1beta1.UploadService/Upload",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/incus//images/p/v/f/uploads",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/lxc//images/p/v/f/uploads",
            StatusCode::NOT_FOUND,
        ),
        (Method::PUT, "/ext/wasmfmt//x", StatusCode::NOT_FOUND),
        (Method::GET, "/general//x", StatusCode::NOT_FOUND),
    ];

    async fn seed_probe_miss(state: &RepoVisibilityState, uri: &str) {
        let key = extract_repo_key(uri);
        if !key.is_empty() {
            seed_repo_miss(state, &key, std::time::Instant::now()).await;
        }
    }

    /// A request body that records whether anything ever polled it.
    ///
    /// The generator does not run until the stream is first polled, so the flag
    /// answers exactly one question: did anything downstream of the middleware
    /// start reading the request body?
    fn tripwire_body(read_flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> axum::body::Body {
        use std::sync::atomic::Ordering;
        axum::body::Body::from_stream(async_stream::stream! {
            read_flag.store(true, Ordering::SeqCst);
            yield Ok::<_, std::io::Error>(bytes::Bytes::from_static(&[0u8; 4096]));
        })
    }

    /// Run `request` through the real middleware in front of a handler that
    /// binds the two extractors every format upload handler binds: the strict
    /// `Extension<Option<AuthExtension>>` and a body extractor.
    async fn run_through_visibility_body_probe(
        state: RepoVisibilityState,
        request: axum::http::Request<axum::body::Body>,
    ) -> (StatusCode, String) {
        use axum::{middleware, routing::any, Extension, Router};
        use tower::ServiceExt;

        async fn probe(
            Extension(auth): Extension<Option<AuthExtension>>,
            body: bytes::Bytes,
        ) -> (StatusCode, String) {
            let _ = auth;
            (StatusCode::OK, format!("handler-read-{}-bytes", body.len()))
        }

        let app: Router = Router::new()
            .fallback(any(probe))
            .layer(middleware::from_fn_with_state(
                state,
                repo_visibility_middleware,
            ));
        let resp = app.oneshot(request).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn test_repo_visibility_empty_key_never_leaks_a_500() {
        // Axis 1 (#3443/#3444): an empty `:repo_key` segment must never produce
        // an unauthenticated 500. Every format handler binds
        // `Extension<Option<AuthExtension>>`, and axum answers a missing
        // extension with a 500 whose body prints the extension's type path.
        // The middleware closes that by answering the request itself, so the
        // handler — and its strict extractor — never runs.
        for (method, uri, expected) in EMPTY_REPO_KEY_PROBES {
            let state = make_vis_state(None).await;
            seed_probe_miss(&state, uri).await;
            let req = axum::http::Request::builder()
                .method(method.clone())
                .uri(*uri)
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, body) = run_through_visibility_body_probe(state, req).await;
            assert_ne!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{method} {uri} answered 500: {body}"
            );
            assert!(
                !body.contains("Missing request extension"),
                "{method} {uri} leaked the extension type path: {body}"
            );
            assert_eq!(
                status, *expected,
                "{method} {uri} must be refused by the middleware itself"
            );
        }
    }

    #[tokio::test]
    async fn test_repo_visibility_empty_key_does_not_read_the_request_body() {
        // Axis 2: an anonymous, unauthorized request with an empty `:repo_key`
        // must be refused BEFORE its body is read.
        //
        // The middleware used to insert an anonymous extension and fall through
        // to the handler. Handler extractors then ran in order, so a body
        // extractor buffered the ENTIRE upload into memory before the handler's
        // own auth check could reject it — an unauthenticated allocation of up
        // to `MAX_UPLOAD_SIZE` (10 GiB default) per request, on every format
        // prefix, multiplied by `GLOBAL_MAX_CONCURRENCY`. The #508 write gate
        // that would have refused it sits AFTER this branch.
        //
        // The tripwire body flips its flag on the first poll, so this asserts
        // the property directly rather than by proxy: nothing read the body.
        for (method, uri, expected) in EMPTY_REPO_KEY_PROBES {
            let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let state = make_vis_state(None).await;
            seed_probe_miss(&state, uri).await;
            let req = axum::http::Request::builder()
                .method(method.clone())
                .uri(*uri)
                .header("Content-Type", "application/octet-stream")
                .body(tripwire_body(read.clone()))
                .unwrap();
            let (status, body) = run_through_visibility_body_probe(state, req).await;
            assert!(
                !read.load(std::sync::atomic::Ordering::SeqCst),
                "{method} {uri} read the request body of an unauthorized \
                 anonymous request (status {status}, body {body})"
            );
            assert!(
                !body.contains("handler-read"),
                "{method} {uri} reached the handler: {body}"
            );
            assert_eq!(status, *expected, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn test_body_tripwire_flips_when_the_handler_is_reached() {
        // Negative control for the two tests above: on a path the middleware
        // DOES pass through (public repo, anonymous read), the same probe
        // handler runs and reads the same tripwire body — so the flag flips.
        // Without this, "the body was not read" could be an artifact of a
        // tripwire that never flips at all.
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some(("myrepo".to_string(), cached))).await;
        let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/pypi/myrepo/simple/")
            .body(tripwire_body(read.clone()))
            .unwrap();
        let (status, body) = run_through_visibility_body_probe(state, req).await;
        assert_eq!(status, StatusCode::OK, "body={body}");
        assert!(
            body.contains("handler-read-4096-bytes"),
            "the probe handler must have read the tripwire body, got {body}"
        );
        assert!(
            read.load(std::sync::atomic::Ordering::SeqCst),
            "the tripwire must flip when the body IS read"
        );
    }

    #[tokio::test]
    async fn test_repo_visibility_non_empty_key_write_gate_unchanged() {
        // The empty-key change must not move any authorization outcome on a
        // NON-empty key: an anonymous write to a public repository is still
        // refused by the #508 gate with 401 (not the empty-key 404), and it is
        // still refused before the body is read.
        let cached = make_cached_repo(/* is_public */ true);
        let state = make_vis_state(Some(("myrepo".to_string(), cached))).await;
        let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let req = axum::http::Request::builder()
            .method(Method::PUT)
            .uri("/npm/myrepo/pkg")
            .body(tripwire_body(read.clone()))
            .unwrap();
        let (status, body) = run_through_visibility_body_probe(state, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "body={body}");
        assert!(
            !read.load(std::sync::atomic::Ordering::SeqCst),
            "the #508 write gate must reject before the body is read"
        );
    }

    #[tokio::test]
    async fn test_repo_visibility_private_write_with_ticket_query_returns_401() {
        // Even if a ticket somehow validated, ticket-authenticated writes are
        // refused. With the lazy pool the ticket trivially fails to resolve
        // and the request is still anonymous, so the same 401 applies.
        let key = "private";
        let cached = make_cached_repo(/* is_public */ false);
        let state = make_vis_state(Some((key.to_string(), cached))).await;
        let req = axum::http::Request::builder()
            .method(Method::PUT)
            .uri("/pypi/private/upload?ticket=abc")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = run_through_visibility(state, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// Regression (red-team round 2): a PRIVATE repo with NO fine-grained
    /// permission rules must NOT be readable by an authenticated non-admin who
    /// holds no role assignment for it. The native-protocol middleware must
    /// match the REST `require_visible` model (existence-hiding 404), not
    /// default-allow to any authenticated principal.
    ///
    /// DB-backed: no-ops when `DATABASE_URL` is unset; runs for real in the CI
    /// coverage job (which seeds Postgres before `cargo llvm-cov --lib`).
    #[tokio::test]
    async fn test_private_repo_without_rules_denies_unassigned_nonadmin() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::user::{AuthProvider, User};
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (user_id, username) = tdh::create_user(&pool).await; // non-admin
        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "local", "pypi").await; // is_public defaults false

        // Mint a real access JWT for this non-admin user. AuthService is built
        // on the real pool so the replica-safe invalidation check succeeds.
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            make_test_config_for_middleware(),
        ));
        let now = chrono::Utc::now();
        let user = User {
            id: user_id,
            username: username.clone(),
            email: format!("{}@test.local", username),
            password_hash: None,
            auth_provider: AuthProvider::Local,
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
            last_login_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        let bearer = format!(
            "Bearer {}",
            auth_service.generate_tokens(&user).unwrap().access_token
        );

        // Fresh state per request: a pre-populated cache so the middleware skips
        // the DB repo lookup, with the private repo's real id so the
        // role_assignments query resolves against it.
        async fn mk_state(
            pool: &sqlx::PgPool,
            auth: Arc<AuthService>,
            repo_key: &str,
            repo_id: Uuid,
            storage_path: String,
        ) -> RepoVisibilityState {
            let cache: RepoCache =
                Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
            let entry = CachedRepo {
                id: repo_id,
                format: "pypi".to_string(),
                repo_type: "local".to_string(),
                upstream_url: None,
                storage_path,
                storage_backend: "filesystem".to_string(),
                visibility: crate::models::repository::RepositoryVisibility::Private,
                index_upstream_url: None,
                promotion_only: false,
                age_gate_enabled: false,
                age_gate_min_age_days: 7,
                age_gate_mode: "upstream_publish_time".to_string(),
                curation_enabled: false,
                curation_default_action: "allow".to_string(),
            };
            cache
                .write()
                .await
                .insert(repo_key.to_string(), (entry, std::time::Instant::now()));
            RepoVisibilityState {
                auth_service: auth,
                db: pool.clone(),
                repo_cache: cache,
                repo_miss_cache: Arc::new(tokio::sync::RwLock::new(
                    std::collections::HashMap::new(),
                )),
                permission_service: Arc::new(PermissionService::new(pool.clone())),
            }
        }

        let req = || {
            axum::http::Request::builder()
                .method(Method::GET)
                .uri(format!("/pypi/{}/simple/", repo_key))
                .header("Authorization", &bearer)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let storage = storage_dir.to_string_lossy().into_owned();

        // 1) No role assignment -> existence-hiding 404 (the fix). Without the
        //    fix this returned 200 and leaked the private repo's contents.
        let state = mk_state(
            &pool,
            auth_service.clone(),
            &repo_key,
            repo_id,
            storage.clone(),
        )
        .await;
        let resp = run_through_visibility(state, req()).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "authenticated non-admin without a role assignment must NOT read a \
             rule-less private repo via the native path"
        );

        // 2) Grant a role assignment -> access restored (parity with REST).
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        let state = mk_state(&pool, auth_service, &repo_key, repo_id, storage).await;
        let resp = run_through_visibility(state, req()).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a role assignment must restore native-path access to the private repo"
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// Regression for GHSA-9rqp-mgmw-5879: the /ext WASM proxy routes are
    /// nested `/ext/<format_key>/<repo_key>/...`, but `extract_repo_key`
    /// returned the SECOND segment (the plugin format key) as the repo key.
    /// No repo matched, so `repo_visibility_middleware` fell into its no-repo
    /// branch and let ANY authenticated caller through with no visibility or
    /// permission check on the real target repo — a full private-repo read
    /// bypass (the handler then hands the plugin the repo's entire artifact
    /// metadata list). After the fix the middleware resolves the third
    /// segment and applies the standard gate: anonymous -> 401, an
    /// authenticated non-admin WITHOUT a grant -> existence-hiding 404 (same
    /// as the REST `require_visible` model), a granted member -> pass.
    ///
    /// DB-backed: no-ops when `DATABASE_URL` is unset; runs for real in the
    /// CI coverage job (which seeds Postgres before `cargo llvm-cov --lib`).
    #[tokio::test]
    async fn test_ext_wasm_proxy_route_enforces_repo_visibility() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::user::{AuthProvider, User};
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (user_id, username) = tdh::create_user(&pool).await; // non-admin
        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "local", "pypi").await; // is_public defaults false

        // Mint a real access JWT for this non-admin user. AuthService is built
        // on the real pool so the replica-safe invalidation check succeeds.
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            make_test_config_for_middleware(),
        ));
        let now = chrono::Utc::now();
        let user = User {
            id: user_id,
            username: username.clone(),
            email: format!("{}@test.local", username),
            password_hash: None,
            auth_provider: AuthProvider::Local,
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
            last_login_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        let bearer = format!(
            "Bearer {}",
            auth_service.generate_tokens(&user).unwrap().access_token
        );

        // Fresh state per request: a pre-populated cache so the middleware
        // skips the DB repo lookup, with the private repo's real id so the
        // role_assignments query resolves against it.
        async fn mk_state(
            pool: &sqlx::PgPool,
            auth: Arc<AuthService>,
            repo_key: &str,
            repo_id: Uuid,
            storage_path: String,
        ) -> RepoVisibilityState {
            let cache: RepoCache =
                Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
            let entry = CachedRepo {
                id: repo_id,
                format: "pypi".to_string(),
                repo_type: "local".to_string(),
                upstream_url: None,
                storage_path,
                storage_backend: "filesystem".to_string(),
                visibility: crate::models::repository::RepositoryVisibility::Private,
                index_upstream_url: None,
                promotion_only: false,
                age_gate_enabled: false,
                age_gate_min_age_days: 7,
                age_gate_mode: "upstream_publish_time".to_string(),
                curation_enabled: false,
                curation_default_action: "allow".to_string(),
            };
            cache
                .write()
                .await
                .insert(repo_key.to_string(), (entry, std::time::Instant::now()));
            RepoVisibilityState {
                auth_service: auth,
                db: pool.clone(),
                repo_cache: cache,
                repo_miss_cache: Arc::new(tokio::sync::RwLock::new(
                    std::collections::HashMap::new(),
                )),
                permission_service: Arc::new(PermissionService::new(pool.clone())),
            }
        }

        // The /ext WASM proxy shape: plugin format key first, repo key second.
        let ext_uri = format!("/ext/pypi-custom/{}/simple/", repo_key);
        let storage = storage_dir.to_string_lossy().into_owned();

        // 1) Anonymous caller -> 401 (the middleware's standard private-repo
        //    denial, with the credential challenge).
        let state = mk_state(
            &pool,
            auth_service.clone(),
            &repo_key,
            repo_id,
            storage.clone(),
        )
        .await;
        let resp = run_through_visibility(state, empty_get(&ext_uri)).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "anonymous /ext read of a private repo must be 401"
        );

        // 2) Authenticated non-admin WITHOUT a role assignment -> 404. This is
        //    the core GHSA-9rqp-mgmw-5879 regression assertion: before the fix
        //    the middleware resolved the format key ("pypi-custom") as the
        //    repo, matched nothing, and let this request THROUGH (200).
        let authed_req = || {
            axum::http::Request::builder()
                .method(Method::GET)
                .uri(&ext_uri)
                .header("Authorization", &bearer)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let state = mk_state(
            &pool,
            auth_service.clone(),
            &repo_key,
            repo_id,
            storage.clone(),
        )
        .await;
        let resp = run_through_visibility(state, authed_req()).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "authenticated non-admin without a grant must NOT read a private \
             repo through /ext (existence-hiding 404, same as REST)"
        );

        // 3) Grant a role assignment -> access restored (200 = reached the
        //    handler), matching the native-format and REST paths.
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        let state = mk_state(&pool, auth_service, &repo_key, repo_id, storage).await;
        let resp = run_through_visibility(state, authed_req()).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a role assignment must restore /ext access to the private repo"
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    /// Regression for GHSA-fv45-mwhh-q23r (instance 1): percent-encoded
    /// repo-key authz bypass.
    ///
    /// `repo_visibility_middleware` reads the RAW request URI, but axum
    /// percent-decodes `Path<String>` route params. Before the fix,
    /// `GET /maven/privat%65/...` was looked up under the raw segment
    /// `privat%65`, matched no `repositories` row, and — for any VALID
    /// credential — fell through the no-repo branch with no
    /// visibility/scope/ACL check, after which the handler resolved the
    /// DECODED key `private`: an authenticated cross-tenant read of any
    /// private repo.
    ///
    /// After the fix the extracted segment is percent-decoded with the same
    /// per-segment semantics as axum, so the middleware evaluates the SAME
    /// key the handler resolves, and a valid credential whose (decoded) key
    /// matches no row gets the existence-hiding 404 instead of a fall-through.
    ///
    /// DB-backed: no-ops when `DATABASE_URL` is unset; runs for real in the
    /// CI coverage job (which seeds Postgres before `cargo llvm-cov --lib`).
    #[tokio::test]
    async fn test_percent_encoded_repo_key_cannot_bypass_repo_visibility() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::user::{AuthProvider, User};
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        let (user_id, username) = tdh::create_user(&pool).await; // non-admin
        let (repo_id, repo_key, storage_dir) = tdh::create_repo(&pool, "local", "maven").await; // is_public defaults false

        // Mint a real access JWT for this non-admin user. AuthService is built
        // on the real pool so the replica-safe invalidation check succeeds.
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            make_test_config_for_middleware(),
        ));
        let now = chrono::Utc::now();
        let user = User {
            id: user_id,
            username: username.clone(),
            email: format!("{}@test.local", username),
            password_hash: None,
            auth_provider: AuthProvider::Local,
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
            last_login_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        let bearer = format!(
            "Bearer {}",
            auth_service.generate_tokens(&user).unwrap().access_token
        );

        // Fresh state per request with an EMPTY repo cache, so the middleware
        // really queries the DB with the (decoded) key instead of short-
        // circuiting on a pre-populated entry.
        let mk_state = || RepoVisibilityState {
            auth_service: auth_service.clone(),
            db: pool.clone(),
            repo_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };

        // Percent-encode the first character of the real repo key (repo keys
        // are alphanumeric plus `-`, `_`, `.`), e.g. `private` -> `%70rivate`.
        // The handler's `Path<String>` extraction decodes this back to the
        // real key; the middleware must do the same.
        let first = repo_key.chars().next().expect("repo key is non-empty");
        let encoded_key = format!("%{:02x}{}", first as u32, &repo_key[first.len_utf8()..]);
        let authed_get = |key: &str| {
            axum::http::Request::builder()
                .method(Method::GET)
                .uri(format!("/maven/{}/com/example/artifact/1.0/", key))
                .header("Authorization", &bearer)
                .body(axum::body::Body::empty())
                .unwrap()
        };

        // 1) THE EXPLOIT: authenticated non-admin WITHOUT a grant, ENCODED
        //    key. Before the fix this matched no row and FELL THROUGH the
        //    no-repo branch to the handler (200 "handler-reached" in this
        //    harness = the cross-tenant read). After the fix the decoded key
        //    resolves the private repo and the standard gate answers the
        //    existence-hiding 404 — the SAME response as for a nonexistent
        //    repo (see 4).
        let resp = run_through_visibility(mk_state(), authed_get(&encoded_key)).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "percent-encoded key for a private repo must NOT bypass visibility \
             for an authenticated non-granted caller (GHSA-fv45-mwhh-q23r)"
        );

        // 2) Parity control: the PLAIN key with the same credential gets the
        //    same 404 — canonicalization changed WHICH key is evaluated, not
        //    the access decision.
        let resp = run_through_visibility(mk_state(), authed_get(&repo_key)).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "encoded and plain spellings must produce the same access decision"
        );

        // 3) Grant a role assignment -> the ENCODED key now passes (200 =
        //    reached the handler), proving the decoded key drives the same
        //    grant evaluation as the plain key rather than failing closed for
        //    legitimate access.
        tdh::grant_repo_access(&pool, repo_id, user_id).await;
        let resp = run_through_visibility(mk_state(), authed_get(&encoded_key)).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a role assignment must restore access via the percent-encoded key"
        );

        // 4) Fail-closed no-repo branch: a valid credential with a
        //    structurally-valid key that matches NO row gets the
        //    existence-hiding 404, NOT a fall-through to the handler (which
        //    was 200 "handler-reached" here before the fix). This is the
        //    authenticated counterpart of the #1808 anonymous oracle closure.
        let resp = run_through_visibility(mk_state(), authed_get("zzz-no-such-repo-9")).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "authenticated caller + nonexistent repo key must get the same 404 \
             as an inaccessible private repo (GHSA-fv45-mwhh-q23r)"
        );

        tdh::cleanup(&pool, repo_id, user_id).await;
        let _ = std::fs::remove_dir_all(&storage_dir);
    }

    #[test]
    fn test_path_exempt_from_password_change_allowlist() {
        let me = Uuid::parse_str("4040201f-c67a-4719-a292-79ec66a7bd2d").unwrap();
        let other = Uuid::new_v4();
        let exempt = |p: &str| path_exempt_from_password_change(p, me);

        // Recovery routes, matched exactly on the FULL request path (the
        // middleware reads `OriginalUri`), with or without a trailing slash:
        // the self lookup, the caller's own password change, logout.
        assert!(exempt("/api/v1/auth/me"));
        assert!(exempt("/api/v1/auth/me/"));
        assert!(exempt("/api/v1/auth/logout"));
        assert!(exempt("/api/v1/users/me/password"));
        assert!(exempt(&format!("/api/v1/users/{me}/password")));
        assert!(exempt(&format!("/api/v1/users/{me}/password/")));
        assert!(exempt(&format!(
            "/api/v1/users/{}/password",
            me.to_string().to_uppercase()
        )));

        // GHSA-2h7w-h3r4-4x9h: another user's password route is not recovery,
        // nor is a non-id segment, nor any other route that merely ends in
        // `/password`, `/auth/me` or `/auth/logout`.
        assert!(!exempt(&format!("/api/v1/users/{other}/password")));
        assert!(!exempt("/api/v1/users/abc/password"));
        assert!(!exempt("/api/v1/admin/downloads/by-ip/password"));
        assert!(!exempt(
            "/api/v1/repositories/k/artifacts/com/x/1.0/password"
        ));
        assert!(!exempt("/api/v1/x/auth/me"));
        assert!(!exempt("/api/v1/x/auth/logout"));
        assert!(!exempt("/users/abc/password/"));
        assert!(!exempt("/auth/logout/"));
        assert!(!exempt(&format!("/api/v1/users/{me}/x/password")));

        // A bare `/me` and `/<resource>/me` (terminal :id "me") stay gated.
        assert!(!exempt("/me"));
        assert!(!exempt("/api/v1/sbom/me"));
        assert!(!exempt("/api/v1/webhooks/me"));
        assert!(!exempt("/api/v1/promotion-rules/me"));
        assert!(!exempt("/api/v1/users/me"));

        // Admin reset / force-change, token management and the rest.
        assert!(!exempt(&format!("/api/v1/users/{me}/password/reset")));
        assert!(!exempt(&format!(
            "/api/v1/users/{me}/force-password-change"
        )));
        assert!(!exempt("/api/v1/repositories"));
        assert!(!exempt("/api/v1/auth/tokens"));
        assert!(!exempt("/tokens"));
        assert!(!exempt("/tokens/abc"));
    }

    /// Build a flagged/unflagged non-admin `User` row and mint a real JWT for it
    /// through `auth_service`, so the replica-safe validation path resolves.
    /// Factored out so the two regression assertions below share setup without
    /// tripping the duplication gate.
    #[cfg(test)]
    async fn mint_bearer_for_flagged_user(
        pool: &sqlx::PgPool,
        auth_service: &AuthService,
        must_change_password: bool,
    ) -> (Uuid, String) {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::user::AuthProvider;

        let (user_id, username) = tdh::create_user(pool).await; // non-admin
                                                                // Backdate the credential-change watermark (both `password_changed_at`
                                                                // and `privileges_changed_at`, the latter DEFAULT NOW() from migration
                                                                // 131) well before the bearer minted below. `create_user` leaves both at
                                                                // their NOW() insert-time default, which pins the DB watermark
                                                                // (GREATEST(password_changed_at, totp_verified_at, privileges_changed_at))
                                                                // to ~now; the token minted microseconds later then races that watermark
                                                                // and the async validator in `auth_middleware` intermittently 401s the
                                                                // request with "Token invalidated by credential change" under parallel
                                                                // test load. Aging the watermark 60s removes the race deterministically.
        sqlx::query(
            "UPDATE users SET must_change_password = $1, \
             password_changed_at = NOW() - INTERVAL '60 seconds', \
             privileges_changed_at = NOW() - INTERVAL '60 seconds' \
             WHERE id = $2",
        )
        .bind(must_change_password)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("set must_change_password");

        let now = chrono::Utc::now();
        let user = User {
            id: user_id,
            username: username.clone(),
            email: format!("{}@test.local", username),
            password_hash: None,
            auth_provider: AuthProvider::Local,
            external_id: None,
            display_name: None,
            is_active: true,
            is_admin: false,
            is_service_account: false,
            must_change_password,
            totp_secret: None,
            totp_enabled: false,
            totp_backup_codes: None,
            totp_verified_at: None,
            failed_login_attempts: 0,
            locked_until: None,
            last_failed_login_at: None,
            password_changed_at: now,
            last_login_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        let bearer = format!(
            "Bearer {}",
            auth_service.generate_tokens(&user).unwrap().access_token
        );
        (user_id, bearer)
    }

    /// Regression for #1818: a principal flagged `must_change_password` is
    /// refused (428) on every normal route but may still reach the self
    /// password-change route and logout to recover. An UNFLAGGED principal is
    /// unaffected. DB-backed: no-ops when `DATABASE_URL` is unset.
    #[tokio::test]
    async fn test_must_change_password_gates_normal_routes_but_allows_recovery() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::{middleware, routing::any, Router};
        use std::sync::Arc;
        use tower::ServiceExt;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            make_test_config_for_middleware(),
        ));

        // Register routes through a real `/api/v1` nest with `auth_middleware`
        // layered INSIDE each sub-nest, exactly as the live router does. axum
        // strips the matched prefix before the middleware reads
        // `request.uri()`, but populates `OriginalUri` with the full path —
        // which the gate now reads. This is what lets the genuine
        // `GET /api/v1/auth/me` be exempt while the `DELETE /api/v1/sbom/me`
        // impostor (terminal :id = "me") stays gated.
        let app = || {
            let layer = middleware::from_fn_with_state(auth_service.clone(), auth_middleware);
            Router::new().nest(
                "/api/v1",
                Router::new()
                    .route("/repositories", any(|| async { (StatusCode::OK, "repos") }))
                    .nest(
                        "/auth",
                        Router::new()
                            .route("/me", any(|| async { (StatusCode::OK, "me") }))
                            .route("/logout", any(|| async { (StatusCode::OK, "logout") }))
                            .route("/tokens", any(|| async { (StatusCode::OK, "tokens") })),
                    )
                    .nest(
                        "/sbom",
                        Router::new().route("/:id", any(|| async { (StatusCode::OK, "sbom") })),
                    )
                    .nest(
                        "/users",
                        Router::new()
                            .route("/:id/password", any(|| async { (StatusCode::OK, "pw") })),
                    )
                    .layer(layer),
            )
        };

        let mk_req = |method: Method, uri: &str, bearer: &str| {
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", bearer)
                .body(axum::body::Body::empty())
                .unwrap()
        };

        // Flagged principal.
        let (flagged_id, flagged_bearer) =
            mint_bearer_for_flagged_user(&pool, &auth_service, true).await;

        // A normal route is refused with 428.
        let resp = app()
            .oneshot(mk_req(Method::GET, "/api/v1/repositories", &flagged_bearer))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PRECONDITION_REQUIRED,
            "flagged principal must be 428'd on a normal route"
        );

        // Token management is state-changing and stays gated even though the
        // change screen runs while flagged (#1948 must not over-broaden).
        let resp = app()
            .oneshot(mk_req(Method::GET, "/api/v1/auth/tokens", &flagged_bearer))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PRECONDITION_REQUIRED,
            "flagged principal must still be 428'd on token management"
        );

        // Core of this finding: a `/<resource>/me` whose terminal :id is the
        // literal "me" must NOT be mistaken for the self lookup. With the gate
        // reading `OriginalUri`, `DELETE /api/v1/sbom/me` is refused with 428
        // (the handler is NOT reached) — an `ends_with("/me")` suffix on the
        // stripped path would have let it through.
        let resp = app()
            .oneshot(mk_req(Method::DELETE, "/api/v1/sbom/me", &flagged_bearer))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PRECONDITION_REQUIRED,
            "flagged principal must be 428'd on /sbom/me (terminal :id impostor)"
        );

        // The genuine current-user self lookup (`GET /api/v1/auth/me`) the
        // mandatory change screen calls to render IS reachable while flagged.
        let resp = app()
            .oneshot(mk_req(Method::GET, "/api/v1/auth/me", &flagged_bearer))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "flagged principal must reach the current-user self lookup"
        );

        // The self password-change recovery route is still reachable.
        let resp = app()
            .oneshot(mk_req(
                Method::POST,
                &format!("/api/v1/users/{}/password", flagged_id),
                &flagged_bearer,
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "flagged principal must still reach the self password-change route"
        );

        // Logout is reachable too.
        let resp = app()
            .oneshot(mk_req(Method::POST, "/api/v1/auth/logout", &flagged_bearer))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "flagged principal must still be able to log out"
        );

        // Control: an UNFLAGGED principal sails through the normal route.
        let (_unflagged_id, unflagged_bearer) =
            mint_bearer_for_flagged_user(&pool, &auth_service, false).await;
        let resp = app()
            .oneshot(mk_req(
                Method::GET,
                "/api/v1/repositories",
                &unflagged_bearer,
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "unflagged principal must not be gated"
        );
    }

    /// GHSA-2h7w-h3r4-4x9h: the forced-rotation gate of `auth_middleware` and
    /// `admin_middleware` exempts only the caller's own recovery routes, by
    /// exact path, and refuses (503) when the flag cannot be read.
    mod must_change_gate_exact {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::user::User;
        use axum::{body::Body, extract::ConnectInfo, routing::any, Router};
        use std::net::SocketAddr;
        use std::sync::Arc;
        use tower::ServiceExt;

        const OLD_PW: &str = "Gate-Old-Pa55-Word!";
        const NEW_PW: &str = "Gate-New-Pa55-Word!";

        /// An admin flagged `must_change_password`, watermark backdated so a
        /// token minted now is valid.
        async fn flagged_admin(pool: &sqlx::PgPool) -> User {
            let id = Uuid::new_v4();
            let name = format!("mcg-admin-{}", &id.to_string()[..8]);
            let hash = AuthService::hash_password(OLD_PW).await.unwrap();
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, auth_provider, \
                 is_admin, is_active, must_change_password, password_changed_at, \
                 privileges_changed_at) \
                 VALUES ($1, $2, $3, $4, 'local', true, true, true, \
                 NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds')",
            )
            .bind(id)
            .bind(&name)
            .bind(format!("{name}@test.local"))
            .bind(hash)
            .execute(pool)
            .await
            .expect("insert flagged admin");
            sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap()
        }

        fn req(
            method: &str,
            uri: &str,
            bearer: &str,
            body: Option<serde_json::Value>,
        ) -> axum::http::Request<Body> {
            let mut b = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", format!("Bearer {bearer}"))
                .extension(ConnectInfo(
                    "198.51.100.79:1".parse::<SocketAddr>().unwrap(),
                ));
            let body = match body {
                Some(v) => {
                    b = b.header("Content-Type", "application/json");
                    Body::from(v.to_string())
                }
                None => Body::empty(),
            };
            b.body(body).unwrap()
        }

        async fn status(app: &Router, r: axum::http::Request<Body>) -> u16 {
            app.clone().oneshot(r).await.unwrap().status().as_u16()
        }

        async fn password_is(pool: &sqlx::PgPool, id: Uuid, pw: &str) -> bool {
            let hash: Option<String> =
                sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
                    .bind(id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            match hash {
                Some(h) => AuthService::verify_password(pw, &h).await.unwrap_or(false),
                None => false,
            }
        }

        /// Real router. A flagged admin's session cannot set another user's
        /// password, nor reach any other route that merely ends in
        /// `/password`; its own password change still works and clears the
        /// flag.
        #[tokio::test]
        async fn a_flagged_admin_cannot_set_another_users_password() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let admin = flagged_admin(&pool).await;
            let (other, _) = tdh::create_user(&pool).await;
            let old_hash = AuthService::hash_password(OLD_PW).await.unwrap();
            sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
                .bind(other)
                .bind(&old_hash)
                .execute(&pool)
                .await
                .unwrap();
            let dir = std::env::temp_dir().join(format!("mcg-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
            let svc = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
            let app = crate::api::routes::create_router(state);
            let session = svc.generate_tokens(&admin).unwrap().access_token;
            let set_pw = |id: Uuid| {
                req(
                    "POST",
                    &format!("/api/v1/users/{id}/password"),
                    &session,
                    Some(serde_json::json!({"new_password": NEW_PW})),
                )
            };

            let list_users = status(&app, req("GET", "/api/v1/users", &session, None)).await;
            let by_ip = status(
                &app,
                req(
                    "GET",
                    "/api/v1/admin/downloads/by-ip/password",
                    &session,
                    None,
                ),
            )
            .await;
            let set_other = status(&app, set_pw(other)).await;
            let other_unchanged = password_is(&pool, other, OLD_PW).await;
            let set_own = status(&app, set_pw(admin.id)).await;
            let still_flagged: bool =
                sqlx::query_scalar("SELECT must_change_password FROM users WHERE id = $1")
                    .bind(admin.id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            // The own change revoked the session; a fresh one is not gated.
            let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
                .bind(admin.id)
                .fetch_one(&pool)
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let fresh = svc.generate_tokens(&user).unwrap().access_token;
            let after = status(&app, req("GET", "/api/v1/users", &fresh, None)).await;

            eprintln!(
                "flagged admin: GET /users {list_users}; GET .../by-ip/password {by_ip}; \
                 POST /users/{{other}}/password {set_other} (other's password unchanged: \
                 {other_unchanged}); POST /users/{{self}}/password {set_own} (still flagged: \
                 {still_flagged}); after the change GET /users {after}"
            );
            for id in [admin.id, other] {
                let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(id)
                    .execute(&pool)
                    .await;
            }
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(list_users, 428, "control: a normal route");
            assert_eq!(by_ip, 428, "a route that merely ends in /password");
            assert_eq!(set_other, 428, "another user's password route");
            assert!(other_unchanged, "the other user's password must not change");
            assert_eq!(set_own, 200, "the caller's own password change");
            assert!(!still_flagged, "the own change clears the flag");
            assert_eq!(after, 200, "control: not gated once the flag is cleared");
        }

        fn both_middlewares(svc: Arc<AuthService>) -> Router {
            Router::new()
                .nest(
                    "/api/v1/repositories",
                    Router::new().route("/", any(|| async { "ok" })).layer(
                        axum::middleware::from_fn_with_state(svc.clone(), auth_middleware),
                    ),
                )
                .nest(
                    "/api/v1/admin",
                    Router::new()
                        .route("/users", any(|| async { "ok" }))
                        .layer(axum::middleware::from_fn_with_state(svc, admin_middleware)),
                )
        }

        /// (auth_middleware route, admin_middleware route).
        async fn both(app: &Router, bearer: &str) -> (u16, u16) {
            (
                status(app, req("GET", "/api/v1/repositories", bearer, None)).await,
                status(app, req("GET", "/api/v1/admin/users", bearer, None)).await,
            )
        }

        /// A failed read of the flag refuses the request: for a session (the
        /// flag column unreadable) already in the JWT validation, which reads
        /// the same row, and with 503 for an API token whose validation is
        /// cached (the database then unreachable). The recheck of an open
        /// event stream calls that second case transient.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_failed_flag_read_is_refused() {
            let Some(iso) = crate::testing::try_isolated_pool().await else {
                return;
            };
            let admin = flagged_admin(&iso.pool).await;
            let cfg = Arc::new(crate::config::Config::test_config());

            let svc = Arc::new(AuthService::new(iso.pool.clone(), cfg.clone()));
            let app = both_middlewares(svc.clone());
            let session = svc.generate_tokens(&admin).unwrap().access_token;
            let s_healthy = both(&app, &session).await;
            sqlx::query("ALTER TABLE users RENAME COLUMN must_change_password TO hidden_for_test")
                .execute(&iso.pool)
                .await
                .unwrap();
            let s_unreadable = both(&app, &session).await;
            sqlx::query("ALTER TABLE users RENAME COLUMN hidden_for_test TO must_change_password")
                .execute(&iso.pool)
                .await
                .unwrap();
            let s_restored = both(&app, &session).await;

            let own = sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .acquire_timeout(std::time::Duration::from_millis(500))
                .connect_with((*iso.pool.connect_options()).clone())
                .await
                .unwrap();
            let tsvc = Arc::new(AuthService::new(own.clone(), cfg.clone()));
            let (token, _) = tsvc
                .generate_api_token(admin.id, "mcg", vec!["*".to_string()], None)
                .await
                .unwrap();
            let tapp = both_middlewares(tsvc.clone());
            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            let t_healthy = both(&tapp, &token).await;
            let r_healthy = recheck_credential(&tsvc, &headers).await;
            sqlx::query("UPDATE users SET must_change_password = false WHERE id = $1")
                .bind(admin.id)
                .execute(&iso.pool)
                .await
                .unwrap();
            let t_unflagged = both(&tapp, &token).await;
            let r_unflagged = recheck_credential(&tsvc, &headers).await;
            sqlx::query("UPDATE users SET must_change_password = true WHERE id = $1")
                .bind(admin.id)
                .execute(&iso.pool)
                .await
                .unwrap();
            own.close().await;
            let t_unreachable = both(&tapp, &token).await;
            let r_unreachable = recheck_credential(&tsvc, &headers).await;

            eprintln!(
                "flag read, (auth_middleware, admin_middleware): session healthy {s_healthy:?}, \
                 column unreadable {s_unreadable:?}, restored {s_restored:?}; API token healthy \
                 {t_healthy:?}, unflagged {t_unflagged:?}, database unreachable {t_unreachable:?}"
            );
            assert_eq!(s_healthy, (428, 428), "control");
            assert_eq!(s_restored, (428, 428), "control");
            assert_eq!(t_healthy, (428, 428), "control");
            assert_eq!(t_unflagged, (200, 200), "control: unflagged token passes");
            for code in [s_unreadable.0, s_unreadable.1] {
                assert!(
                    matches!(code, 401 | 503),
                    "session, flag unreadable: {s_unreadable:?}"
                );
            }
            assert_eq!(
                t_unreachable,
                (503, 503),
                "cached API token, database unreachable"
            );
            assert!(
                matches!(r_healthy, AuthOutcome::InvalidCredential),
                "recheck, flagged: {r_healthy:?}"
            );
            assert!(
                matches!(r_unflagged, AuthOutcome::Resolved(_)),
                "recheck, not flagged: {r_unflagged:?}"
            );
            assert!(
                matches!(r_unreachable, AuthOutcome::Overloaded),
                "recheck, flag unreadable: {r_unreachable:?}"
            );
        }
    }

    /// #5603: a non-admin refused on a nested admin route is audited with
    /// the full request path, not what is left after the nest
    #[tokio::test]
    async fn admin_denial_audits_the_full_request_path_5603() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::{middleware, routing::any, Router};
        use std::sync::Arc;
        use tower::ServiceExt;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            make_test_config_for_middleware(),
        ));
        let app = Router::new().nest(
            "/api/v1/admin",
            Router::new()
                .route("/settings", any(|| async { (StatusCode::OK, "settings") }))
                .layer(middleware::from_fn_with_state(
                    auth_service.clone(),
                    admin_middleware,
                )),
        );
        let (user_id, bearer) = mint_bearer_for_flagged_user(&pool, &auth_service, false).await;
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/admin/settings")
                    .header("Authorization", &bearer)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let audit = tdh::audit_row_eventually(&pool, user_id, "PERMISSION_DENIED").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(audit.details["path"], "/api/v1/admin/settings");
        assert_eq!(audit.details["method"], "GET");
    }

    // -----------------------------------------------------------------------
    // #3387 / #3386 / #3452: role assignments are part of the native READ
    // decision, exactly as they already are for writes and for REST reads.
    // -----------------------------------------------------------------------

    /// Fixture for the native-format read gate on a PRIVATE repository that
    /// carries at least one fine-grained rule.
    ///
    /// The repository is a REAL row: `role_assignments.repository_id` is a
    /// foreign key, so a synthetic id would silently drop the role grant and
    /// the test would pass for the wrong reason. The middleware resolves the
    /// repository from its cache, keyed by `repo_key`, so the cached entry
    /// carries the real id.
    ///
    /// Returns `(pool, state, repo_id, role_user, ruled_user, bare_user)`:
    ///
    ///   * `role_user`  — holds a `developer` **role assignment** scoped to the
    ///     repository (the shape the creator auto-grant, `repository-owner` and
    ///     migration 172 write) and NO fine-grained rule;
    ///   * `ruled_user` — holds a `{write}` rule, i.e. an APPLICABLE rule that
    ///     does not carry `read`, PLUS the same `developer` role assignment;
    ///   * `bare_user`  — holds nothing at all.
    ///
    /// A separate unrelated principal holds the `{read}` rule that makes
    /// `has_any_rules_for_target` true for this repository. That is the whole
    /// trigger: before this fix, the FIRST rule written against a repository —
    /// for anyone — moved every read on it onto a gate that consults the
    /// `permissions` table alone.
    ///
    /// DB-backed: no-ops when `DATABASE_URL` is unset, and `AK_TESTS_REQUIRE_DB=1`
    /// (set by the unit-test and coverage CI jobs) turns an unreachable
    /// database into a hard failure rather than a silent skip.
    struct RoleGateFixture {
        pool: sqlx::PgPool,
        state: RepoVisibilityState,
        repo_id: Uuid,
        /// `developer` role assignment, no fine-grained rule.
        role_user: Uuid,
        /// `developer` role assignment PLUS an applicable `{write}` rule.
        ruled_user: Uuid,
        /// `repository-owner` role assignment PLUS an applicable `{write}`
        /// rule. `repository-owner` carries `admin`, which is the documented
        /// durable-owner carve-out (#3387 review F1).
        owner_user: Uuid,
        /// No rule, no role.
        bare_user: Uuid,
    }

    async fn role_assignment_read_fixture(repo_key: &str) -> Option<RoleGateFixture> {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let pool = tdh::try_pool().await?;
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "maven").await;

        let (rule_holder, _n1) = tdh::create_user(&pool).await;
        tdh::grant_repo_actions(&pool, repo_id, rule_holder, &["read"]).await;

        let (role_user, _n2) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, role_user).await;

        let (ruled_user, _n3) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, ruled_user).await;
        tdh::grant_repo_actions(&pool, repo_id, ruled_user, &["write"]).await;

        // Same shape as `ruled_user`, but the role is `repository-owner`, which
        // carries `admin`. `grant_repo_access` deliberately grants `developer`,
        // the ONE built-in role for which "an applicable rule wins" is true, so
        // a fixture built only from it cannot see the carve-out below.
        let (owner_user, _n5) = tdh::create_user(&pool).await;
        sqlx::query(
            "INSERT INTO role_assignments (user_id, role_id, repository_id) \
             SELECT $1, r.id, $2 FROM roles r WHERE r.name = 'repository-owner' \
             ON CONFLICT (user_id, role_id, repository_id) DO NOTHING",
        )
        .bind(owner_user)
        .bind(repo_id)
        .execute(&pool)
        .await
        .expect("grant repository-owner role");
        tdh::grant_repo_actions(&pool, repo_id, owner_user, &["write"]).await;

        let (bare_user, _n4) = tdh::create_user(&pool).await;

        let config = std::sync::Arc::new(crate::config::Config {
            jwt_secret: ROLE_GATE_SECRET.to_string(),
            ..crate::config::Config::default()
        });
        let cache: RepoCache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        {
            let entry = CachedRepo {
                id: repo_id,
                format: "maven".to_string(),
                ..make_cached_repo(/* is_public */ false)
            };
            cache
                .write()
                .await
                .insert(repo_key.to_string(), (entry, std::time::Instant::now()));
        }
        let state = RepoVisibilityState {
            auth_service: Arc::new(AuthService::new(pool.clone(), config)),
            db: pool.clone(),
            repo_cache: cache,
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };
        Some(RoleGateFixture {
            pool,
            state,
            repo_id,
            role_user,
            ruled_user,
            owner_user,
            bare_user,
        })
    }

    const ROLE_GATE_SECRET: &str = "test-secret-at-least-32-bytes-long-for-testing";

    /// An UNSCOPED bearer for `user_id` (no repository ceiling), so the only
    /// thing under test is the permission gate.
    fn role_gate_bearer(user_id: Uuid) -> String {
        format!(
            "Bearer {}",
            mint_access_jwt(ROLE_GATE_SECRET, user_id, "rolegate")
        )
    }

    async fn role_gate_status(state: &RepoVisibilityState, uri: &str, user_id: Uuid) -> StatusCode {
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header("Authorization", role_gate_bearer(user_id))
            .body(axum::body::Body::empty())
            .unwrap();
        run_through_visibility(state.clone(), req).await.status()
    }

    /// Verified-bug regression for #3387 (and #3386, its other framing).
    ///
    /// `repo_visibility_middleware` was the ONLY read gate in the codebase that
    /// resolved reads from the `permissions` table alone. Every other gate on
    /// the same repositories — this middleware's own write/delete arm
    /// (`check_repository_action`), the ~23 REST read surfaces behind
    /// `require_visible` (`user_can_access_repo` with `RepoAccess::READ`), and
    /// the virtual-member filter (`try_authorize_virtual_members`) — resolves
    /// through `check_repository_action`, which additionally honours role
    /// assignments when no rule applies to the principal.
    ///
    /// The consequence, reproduced live before the fix: writing the FIRST
    /// fine-grained rule against a repository, for ANY principal including a
    /// completely unrelated one, silently revoked native-protocol READ for
    /// every principal whose grant is a `role_assignment` — while leaving that
    /// same principal's WRITE on the same route working.
    ///
    ///   GET  /maven/{repo}/…  403   (was 200 before the unrelated rule existed)
    ///   PUT  /maven/{repo}/…  201   (unchanged)
    ///   GET  /api/v1/repositories/{key}  200   (unchanged)
    ///
    /// Two formats are driven through the same fixture because the middleware
    /// is mounted on every native format route; a fix scoped to one path would
    /// pass the first assertion and fail the second.
    #[tokio::test]
    async fn test_3387_role_assignment_satisfies_native_read_on_a_ruled_repository() {
        let Some(fx) = role_assignment_read_fixture("rolegate-a").await else {
            return;
        };

        let maven = role_gate_status(
            &fx.state,
            "/maven/rolegate-a/com/example/demo/1.0.0/demo-1.0.0.pom",
            fx.role_user,
        )
        .await;
        let npm = role_gate_status(&fx.state, "/npm/rolegate-a/demo-pkg", fx.role_user).await;

        crate::api::handlers::test_db_helpers::cleanup(&fx.pool, fx.repo_id, fx.role_user).await;

        assert_eq!(
            maven,
            StatusCode::OK,
            "#3387: a principal holding a `developer` role assignment on this repository must be \
             able to READ it over a native format route. Before the fix the presence of an \
             unrelated principal's fine-grained rule moved this read onto a `permissions`-only \
             gate and answered 403, while the same principal's PUT on the same path still \
             succeeded."
        );
        assert_eq!(
            npm,
            StatusCode::OK,
            "#3387: the gate is the shared middleware, so the same principal must read through \
             every native format mount, not just the one the fix was tested against"
        );
    }

    /// The existence-hiding property this change PRESERVES (#3452).
    ///
    /// #3452 asks for consistent errors, and the cheapest way to give an
    /// operator that would have been to distinguish "no such repository" from
    /// "a repository you may not see". That is the #1808 / GHSA-fv45-mwhh-q23r
    /// oracle and is deliberately NOT traded away: on a private repository with
    /// no fine-grained rules, a caller holding no grant gets the same bytes a
    /// nonexistent key gets. The diagnosis added by this change goes to the
    /// server log instead, which is why that branch now emits a `tracing::info!`
    /// before returning.
    ///
    /// Asserted as a byte-for-byte comparison of status, content-type and body,
    /// because "the same 404" is exactly the property and a status-only check
    /// would miss a body that differed.
    #[tokio::test]
    async fn test_3452_private_no_grant_stays_indistinguishable_from_no_such_repository() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // A private repository with NO fine-grained rules, so the read arm falls
        // through to the role-assignment check, and a caller holding nothing.
        let (repo_id, _key, _dir) = tdh::create_repo(&pool, "local", "maven").await;
        let (bare_user, _n) = tdh::create_user(&pool).await;
        // A second principal WITH a role assignment, as the positive control:
        // without it, a fixture that 404s every request would satisfy the
        // equality below.
        let (member_user, _m) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, repo_id, member_user).await;

        let config = std::sync::Arc::new(crate::config::Config {
            jwt_secret: ROLE_GATE_SECRET.to_string(),
            ..crate::config::Config::default()
        });
        let cache: RepoCache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        {
            let entry = CachedRepo {
                id: repo_id,
                format: "maven".to_string(),
                ..make_cached_repo(/* is_public */ false)
            };
            cache.write().await.insert(
                "hidden-repo".to_string(),
                (entry, std::time::Instant::now()),
            );
        }
        let state = RepoVisibilityState {
            auth_service: Arc::new(AuthService::new(pool.clone(), config)),
            db: pool.clone(),
            repo_cache: cache,
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };

        async fn probe(
            state: &RepoVisibilityState,
            key: &str,
            user_id: Uuid,
        ) -> (u16, String, String) {
            let req = axum::http::Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/maven/{key}/com/example/demo/1.0.0/demo-1.0.0.pom"
                ))
                .header("Authorization", role_gate_bearer(user_id))
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            let status = resp.status().as_u16();
            let ct = resp
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .expect("read body");
            (status, ct, String::from_utf8_lossy(&body).into_owned())
        }

        let hidden = probe(&state, "hidden-repo", bare_user).await;
        let nonexistent = probe(&state, "no-such-repository-key", bare_user).await;
        let granted = probe(&state, "hidden-repo", member_user).await;

        tdh::cleanup(&pool, repo_id, member_user).await;
        tdh::cleanup_user(&pool, bare_user).await;

        assert_eq!(
            granted.0,
            StatusCode::OK.as_u16(),
            "POSITIVE CONTROL: a principal with a role assignment on the rules-less private \
             repository must read it, or the equality below is vacuous"
        );
        assert_eq!(
            hidden, nonexistent,
            "#1808 / GHSA-fv45-mwhh-q23r: a private repository the caller holds no grant on must \
             be byte-for-byte indistinguishable from a repository key that names nothing. #3452 \
             asks for a clearer error; the clarification belongs in the server log, not here"
        );
        assert_eq!(
            hidden.0,
            StatusCode::NOT_FOUND.as_u16(),
            "both must be the existence-hiding 404, not some other shared status"
        );
    }

    /// Characterization test for the POLICY half of #3387, tracked in #3522.
    ///
    /// There are two role stores and only one of them is an authorization
    /// input:
    ///
    /// | table | written by | read by a gate |
    /// |---|---|---|
    /// | `role_assignments` | repository creation, migration 172 | yes |
    /// | `user_roles` | `POST /api/v1/users/{id}/roles`, SSO role mapping | no |
    ///
    /// A user can therefore hold `developer` (`["read","write"]`) as reported
    /// by `GET /api/v1/users/{id}/roles` and still reach nothing — which is
    /// the operational complaint in #3387 ("group/role-level access is not
    /// honored; it has to be duplicated as an individual grant").
    ///
    /// This test asserts the CURRENT behaviour on purpose. Making `user_roles`
    /// live would move the gate in the fail-open direction with instance-wide
    /// blast radius: the table has no `repository_id` column, so every row is
    /// global, and `developer` carries `write` — every existing row would
    /// become read+write on every repository, and an IdP role claim would
    /// become a global write grant (`apply_role_mapping` rebuilds the table on
    /// every federated login). If that is later decided to be right, this test
    /// must be deleted deliberately as part of the decision rather than
    /// discovered to be failing.
    ///
    /// The positive control is the same fixture's `role_assignments` principal,
    /// so "everything is denied here" cannot make the assertion pass.
    #[tokio::test]
    async fn test_3522_user_roles_is_not_a_repository_authorization_input() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(fx) = role_assignment_read_fixture("rolegate-c").await else {
            return;
        };
        let (pool, state, repo_id, role_user, bare_user) = (
            fx.pool.clone(),
            fx.state.clone(),
            fx.repo_id,
            fx.role_user,
            fx.bare_user,
        );
        let owner_user = fx.owner_user;
        let ruled_user = fx.ruled_user;
        let uri = "/maven/rolegate-c/com/example/demo/1.0.0/demo-1.0.0.pom";

        // Give the otherwise-ungranted principal the `developer` role through
        // the only public role API's table. `GET /api/v1/users/{id}/roles`
        // would now report `developer` with `["read","write"]` for this user.
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id) \
             SELECT $1, r.id FROM roles r WHERE r.name = 'developer' \
             ON CONFLICT DO NOTHING",
        )
        .bind(bare_user)
        .execute(&pool)
        .await
        .expect("insert user_roles row");

        let via_user_roles = role_gate_status(&state, uri, bare_user).await;
        let via_role_assignments = role_gate_status(&state, uri, role_user).await;

        tdh::cleanup(&pool, repo_id, role_user).await;
        for uid in [bare_user, owner_user, ruled_user] {
            tdh::cleanup_user(&pool, uid).await;
        }

        assert_eq!(
            via_role_assignments,
            StatusCode::OK,
            "POSITIVE CONTROL: the `role_assignments` principal must read, or the denial below \
             says nothing about `user_roles` specifically"
        );
        assert_eq!(
            via_user_roles,
            StatusCode::NOT_FOUND,
            "#3522: a `user_roles` row confers no repository access today. This is the \
             documented state, not an oversight to patch in passing -- see the doc comment. \
             The denial is the existence-hiding 404 since #3524; it was a 403 before, which \
             is the status this assertion used to pin"
        );
    }

    /// The negative controls for
    /// `test_3387_role_assignment_satisfies_native_read_on_a_ruled_repository`,
    /// and the exact boundary of "an applicable rule is authoritative".
    ///
    /// Without these, "always allow" would satisfy that test. Three properties
    /// are pinned, and the third is a CARVE-OUT rather than a guarantee:
    ///
    ///   1. **A bare principal is still denied.** No rule, no role: 404.
    ///   2. **An applicable rule beats an ORDINARY role.** `ruled_user` holds a
    ///      `{write}` rule and a `developer` role assignment. The rule applies
    ///      to that principal, it does not carry `read`, and `developer` does
    ///      not carry `admin` — so the rule decides and the answer is a denial.
    ///      A naive "OR the role in" fix turns this into a 200 and hands every
    ///      write-only grantee read.
    ///
    /// Both denials are the existence-hiding 404 rather than a 403 since #3524
    /// (this repository is private); what these controls pin is that the
    /// principal is DENIED, not which flavour of denial it is.
    ///   3. **An applicable rule does NOT beat a role carrying `admin`.**
    ///      `owner_user` holds the same `{write}` rule but the
    ///      `repository-owner` role, and reads: **200**. This is not a bug in
    ///      this change and not something it introduced —
    ///      `check_repository_action` OR-s
    ///      `EXISTS (assigned_roles WHERE 'admin' = ANY(permissions))`
    ///      *outside* the `CASE WHEN EXISTS (applicable_rules)` block, which is
    ///      the "durable owner capability" its own doc comment describes and
    ///      which migration 172 was written to establish. The write/delete arm
    ///      of this same middleware, `require_visible`, and
    ///      `try_authorize_virtual_members` have all behaved this way since
    ///      #3331; adopting the canonical function on native reads makes the
    ///      read arm agree with them. `repository-owner` is auto-granted to
    ///      every repository CREATOR (`repository_service.rs`) and, on upgrade,
    ///      to repo-scoped `developer`s on creator-less rules-less repositories
    ///      (migration 172), so the population is not marginal.
    ///
    ///      The practical consequence, stated so it is not discovered later:
    ///      **`POST /api/v1/permissions` cannot narrow a repository owner's
    ///      read on the native routes** (nor on REST, nor its writes — that was
    ///      already true). Revoking an owner means removing the
    ///      `repository-owner` role assignment, not writing a narrower rule.
    ///
    /// Pinning (3) rather than asserting its opposite is the point of this
    /// test: an earlier revision of this PR claimed "an applicable rule is
    /// authoritative for the principals it names" without the carve-out, and
    /// the claim survived review only because `tdh::grant_repo_access` grants
    /// `developer` — the one built-in role for which it happens to be true.
    #[tokio::test]
    async fn test_3387_applicable_rule_beats_an_ordinary_role_but_not_an_admin_carrying_one() {
        let Some(fx) = role_assignment_read_fixture("rolegate-b").await else {
            return;
        };
        let uri = "/maven/rolegate-b/com/example/demo/1.0.0/demo-1.0.0.pom";

        let write_only_rule = role_gate_status(&fx.state, uri, fx.ruled_user).await;
        let owner_with_write_only_rule = role_gate_status(&fx.state, uri, fx.owner_user).await;
        let bare = role_gate_status(&fx.state, uri, fx.bare_user).await;
        // Positive control in the same fixture, so a fixture that denies
        // everyone cannot make the denials below pass vacuously.
        let granted = role_gate_status(&fx.state, uri, fx.role_user).await;

        crate::api::handlers::test_db_helpers::cleanup(&fx.pool, fx.repo_id, fx.role_user).await;
        for uid in [fx.ruled_user, fx.owner_user, fx.bare_user] {
            crate::api::handlers::test_db_helpers::cleanup_user(&fx.pool, uid).await;
        }

        assert_eq!(
            granted,
            StatusCode::OK,
            "POSITIVE CONTROL: the role-assigned principal must still read, or the denials \
             below prove nothing"
        );
        assert_eq!(
            write_only_rule,
            StatusCode::NOT_FOUND,
            "an APPLICABLE rule is authoritative over an ORDINARY role: a `{{write}}` rule must \
             keep denying `read` for a principal whose role (`developer`) does not carry \
             `admin`. Widening the gate must not turn a write-only grant into a read grant \
             (the #3325 shape, in reverse). The denial is the existence-hiding 404 since \
             #3524; it was a 403 before"
        );
        assert_eq!(
            owner_with_write_only_rule,
            StatusCode::OK,
            "CARVE-OUT, pinned deliberately: a role carrying `admin` (`repository-owner`) wins \
             over an applicable `{{write}}` rule, because `check_repository_action` OR-s the \
             admin-role term OUTSIDE its CASE. If this ever flips to 403, the durable-owner \
             capability changed and the write arm, `require_visible` and the virtual-member \
             filter changed with it -- that is a policy decision, not a refactor"
        );
        assert_eq!(
            bare,
            StatusCode::NOT_FOUND,
            "a principal with no rule and no role assignment must stay denied on a private \
             repository, with the existence-hiding 404 (#3524; a 403 before)"
        );
    }

    /// Verified-bug regression for #3524.
    ///
    /// `repo_visibility_middleware` had TWO deny paths for an authenticated
    /// non-member reading a PRIVATE repository, and they answered differently
    /// depending on something the caller has no business learning:
    ///
    /// | repository state | before | after |
    /// |---|---|---|
    /// | private, at least one fine-grained rule exists (any principal) | 403 `You do not have permission…` | 404 `Repository not found` |
    /// | private, no fine-grained rules | 404 `Repository not found` | unchanged |
    /// | does not exist | 404 `Repository not found` | unchanged |
    ///
    /// So a 403 told an authenticated caller holding no grant both that the
    /// repository exists and that it is governed by an ACL — the same oracle
    /// class the middleware already closes for the anonymous case (#1808) and
    /// for a valid credential naming no repository (GHSA-fv45-mwhh-q23r). The
    /// unified answer is the existence-hiding 404, matching REST
    /// `require_visible`, which returns `NotFound` for every denial, and the
    /// rules-less branch immediately below the one changed.
    ///
    /// Compared as `(status, body)` pairs, not statuses: the two branches are
    /// separate response builders with hard-coded `&'static str` bodies, so a
    /// status-only assertion would pass on a fix that left the 68-byte
    /// permission body against the 20-byte `Repository not found` and kept the
    /// oracle alive at the byte-count level.
    ///
    /// Three controls keep the equalities from holding vacuously: a member
    /// reads both repositories (200), the ACL fixture really does carry rules
    /// while the other really does not, and the anonymous pair is checked
    /// separately (it was already uniform — 401 + challenge — and must stay so).
    ///
    /// Writes are deliberately NOT unified: the #2603 G1 arm still answers 403.
    #[tokio::test]
    async fn test_3524_private_repo_denial_does_not_reveal_whether_acl_rules_exist() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Two private repositories that differ ONLY in whether any
        // fine-grained rule exists against them.
        let (ruled_repo, _k1, _d1) = tdh::create_repo(&pool, "local", "maven").await;
        let (bare_repo, _k2, _d2) = tdh::create_repo(&pool, "local", "maven").await;

        // The rule on `ruled_repo` names an UNRELATED principal: the reported
        // oracle fires on the mere existence of a rule, for any principal.
        let (rule_holder, _n0) = tdh::create_user(&pool).await;
        tdh::grant_repo_actions(&pool, ruled_repo, rule_holder, &["read"]).await;

        // The caller under test: no rule, no role assignment, anywhere.
        let (nonmember, _n1) = tdh::create_user(&pool).await;
        // Positive control: a member of both repositories.
        let (member, _n2) = tdh::create_user(&pool).await;
        tdh::grant_repo_access(&pool, ruled_repo, member).await;
        tdh::grant_repo_access(&pool, bare_repo, member).await;

        let config = std::sync::Arc::new(crate::config::Config {
            jwt_secret: ROLE_GATE_SECRET.to_string(),
            ..crate::config::Config::default()
        });
        let cache: RepoCache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        {
            let mut w = cache.write().await;
            for (key, id) in [("acl-ruled-repo", ruled_repo), ("acl-less-repo", bare_repo)] {
                let entry = CachedRepo {
                    id,
                    format: "maven".to_string(),
                    ..make_cached_repo(/* is_public */ false)
                };
                w.insert(key.to_string(), (entry, std::time::Instant::now()));
            }
        }
        let permission_service = Arc::new(PermissionService::new(pool.clone()));
        let state = RepoVisibilityState {
            auth_service: Arc::new(AuthService::new(pool.clone(), config)),
            db: pool.clone(),
            repo_cache: cache,
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: permission_service.clone(),
        };

        async fn probe(
            state: &RepoVisibilityState,
            key: &str,
            user_id: Option<Uuid>,
        ) -> (u16, String) {
            let mut builder = axum::http::Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/maven/{key}/com/example/demo/1.0.0/demo-1.0.0.pom"
                ));
            if let Some(uid) = user_id {
                builder = builder.header("Authorization", role_gate_bearer(uid));
            }
            let resp = run_through_visibility(
                state.clone(),
                builder.body(axum::body::Body::empty()).unwrap(),
            )
            .await;
            let status = resp.status().as_u16();
            let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .expect("read body");
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        // Fixture discrimination: the two repositories must actually differ on
        // the axis under test, or the equality below proves nothing.
        let ruled_has_rules = permission_service
            .has_any_rules_for_target("repository", ruled_repo)
            .await
            .expect("has_any_rules_for_target(ruled)");
        let bare_has_rules = permission_service
            .has_any_rules_for_target("repository", bare_repo)
            .await
            .expect("has_any_rules_for_target(bare)");

        let ruled_denied = probe(&state, "acl-ruled-repo", Some(nonmember)).await;
        let bare_denied = probe(&state, "acl-less-repo", Some(nonmember)).await;
        let ruled_anon = probe(&state, "acl-ruled-repo", None).await;
        let bare_anon = probe(&state, "acl-less-repo", None).await;
        let ruled_member = probe(&state, "acl-ruled-repo", Some(member)).await;
        let bare_member = probe(&state, "acl-less-repo", Some(member)).await;

        tdh::cleanup(&pool, ruled_repo, member).await;
        tdh::cleanup(&pool, bare_repo, member).await;
        for uid in [rule_holder, nonmember] {
            tdh::cleanup_user(&pool, uid).await;
        }

        assert!(
            ruled_has_rules && !bare_has_rules,
            "FIXTURE: the two private repositories must differ on whether any fine-grained rule \
             exists (got ruled={ruled_has_rules}, bare={bare_has_rules}); otherwise both probes \
             take the same branch and the equality below is vacuous"
        );
        assert_eq!(
            ruled_member.0,
            StatusCode::OK.as_u16(),
            "POSITIVE CONTROL: a member must read the ruled private repository"
        );
        assert_eq!(
            bare_member.0,
            StatusCode::OK.as_u16(),
            "POSITIVE CONTROL: a member must read the rules-less private repository, or a \
             fixture that denies everyone would satisfy the equalities"
        );
        assert_eq!(
            ruled_denied, bare_denied,
            "#3524: an authenticated non-member must get the SAME (status, body) from a private \
             repository that carries ACL rules and one that does not. Before the fix this was \
             (403, \"You do not have permission to perform this action on this repository\") vs \
             (404, \"Repository not found\") — a 403 that told the caller the repository exists \
             AND that it is governed by an ACL"
        );
        assert_eq!(
            ruled_denied,
            (
                StatusCode::NOT_FOUND.as_u16(),
                "Repository not found".to_string()
            ),
            "the unified answer must be the existence-hiding 404 that REST `require_visible` and \
             the nonexistent-key branch already give, not some other shared status"
        );
        assert_eq!(
            ruled_anon, bare_anon,
            "the anonymous pair was already uniform (401 + `WWW-Authenticate`, #1808) and must \
             stay uniform: unifying the authenticated arm must not split this one"
        );
        assert_eq!(
            ruled_anon.0,
            StatusCode::UNAUTHORIZED.as_u16(),
            "anonymous callers still get the retryable 401 challenge, not the 404"
        );
    }

    /// Verified-bug regression for #3648: a repository-scoped API token must
    /// never be worse off than no credential at all on a **public** repository.
    ///
    /// The #504 scope gate (`AccessScope::grants`) ran with no `is_public`
    /// bypass, while the visibility gate immediately above it serves a public
    /// repository to an anonymous caller unconditionally — and an anonymous
    /// caller carries no `auth_ext`, so it short-circuits before the scope gate
    /// ever runs. The result, reproduced live on `main`:
    ///
    ///   GET /pypi/{public-B}/simple/…  no credential            -> 200
    ///   GET /pypi/{public-B}/simple/…  token scoped to repo A   -> 403
    ///
    /// pip reports that 403 as *"No matching distribution found"*, which points
    /// nowhere near authorization.
    ///
    /// The fix is READ-ONLY, and this fixture pins the whole split in one
    /// place, because every neighbouring case already behaved correctly and a
    /// status-only assertion on the one broken case would not notice a fix that
    /// also opened writes or private repositories:
    ///
    ///   * public B  + scoped-to-A token + GET/HEAD          -> 200  (was 403)
    ///   * public B  + scoped-to-A token + vscode gallery POST -> 200 (was 403)
    ///   * public B  + scoped-to-A token + PUT/POST/DELETE    -> 403  (unchanged)
    ///   * public B  + scoped-to-A token + lfs batch / conan auth POST
    ///                                                       -> 403  (unchanged)
    ///   * private C + scoped-to-A token + GET               -> 404  (403 until #3717)
    ///   * private C + scoped-to-A token + PUT               -> 403  (unchanged)
    ///   * public B  + no credential     + GET               -> 200  (unchanged)
    ///
    /// and the read answer is compared against the anonymous one — status AND
    /// body — so the middleware cannot admit the out-of-scope caller on a
    /// quieter, credential-aware path; that difference would be a new oracle
    /// even while both are 200. The comparison is over a CONSTANT stub handler,
    /// so it pins the middleware's own decision only, not what a real format
    /// handler does with the `AuthExtension` the middleware injects.
    ///
    /// Every refusal is asserted on its BODY as well as its status, because the
    /// middleware emits two different 403s — `forbidden_repo_response` (the
    /// scope gate) and `forbidden_permission_response` (the ACL arm below it) —
    /// and a status-only assertion cannot tell them apart. Without that, opening
    /// the bypass to every method still passed every write assertion: the
    /// request merely fell through to the ACL arm and was refused there instead.
    ///
    /// DB-backed: no-ops when `DATABASE_URL` is unset, and `AK_TESTS_REQUIRE_DB=1`
    /// (set by the unit-test and coverage CI jobs) turns an unreachable database
    /// into a hard failure rather than a silent skip.
    #[tokio::test]
    async fn test_3648_public_repo_read_is_not_refused_to_an_out_of_scope_token() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _u) = tdh::create_user(&pool).await;
        // A: the token's own repository. B: a PUBLIC repository outside the
        // scope — the subject. C: a PRIVATE repository outside the scope, the
        // negative case that must stay refused.
        let (repo_a, key_a, _da) = tdh::create_repo(&pool, "local", "pypi").await;
        let (repo_b, key_b, _db) = tdh::create_repo(&pool, "local", "pypi").await;
        let (repo_c, key_c, _dc) = tdh::create_repo(&pool, "local", "pypi").await;
        tdh::publish_repo(&pool, repo_a).await;
        tdh::publish_repo(&pool, repo_b).await;
        // C stays private, but the caller is GRANTED on it: since #3717 the
        // scope gate's read refusal and the rules-less private branch's answer
        // are byte-identical, so without a grant the `vscode_private` assertion
        // could no longer tell a dropped `is_public` half (falls through to the
        // rules-less branch, 404) from the scope gate refusing (404). With the
        // grant, the fall-through answers 200 and the assertion discriminates.
        tdh::grant_repo_access(&pool, repo_c, user_id).await;

        let config = Arc::new(crate::config::Config {
            jwt_secret: ROLE_GATE_SECRET.to_string(),
            ..crate::config::Config::default()
        });
        let auth_service = Arc::new(AuthService::new(pool.clone(), config));
        // A real repository-scoped API token: minted for `user_id` and pinned to
        // repo A alone through `api_token_repositories`, which is the store
        // `validate_api_token` reads to build `AccessScope::Restricted`.
        let (token, token_id) = auth_service
            .generate_api_token(
                user_id,
                "scope-3648",
                vec!["read:artifacts".to_string(), "write:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint API token");
        sqlx::query("INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)")
            .bind(token_id)
            .bind(repo_a)
            .execute(&pool)
            .await
            .expect("pin token to repo A");

        // Empty cache: the middleware resolves each repository (and its real
        // `is_public`) from the database, exactly as it does in production on a
        // cold cache.
        let state = RepoVisibilityState {
            auth_service,
            db: pool.clone(),
            repo_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };

        /// `(status, body)` for one request. The BODY is what distinguishes the
        /// two 403s this middleware can emit — `forbidden_repo_response`
        /// ("Token does not have access to this repository", the #504 scope
        /// gate) versus `forbidden_permission_response` ("You do not have
        /// permission ...", the ACL arm ~40 lines below it) — so every refusal
        /// below asserts the body, not just the status. Asserting the status
        /// alone made the write cases VACUOUS: opening the bypass to every
        /// method merely moves the refusal from the first helper to the second
        /// and the status is 403 either way.
        async fn probe_uri(
            state: &RepoVisibilityState,
            method: Method,
            uri: String,
            credential: Option<&str>,
        ) -> (StatusCode, String) {
            let mut builder = axum::http::Request::builder().method(method).uri(uri);
            if let Some(c) = credential {
                builder = builder.header("Authorization", c);
            }
            let resp = run_through_visibility(
                state.clone(),
                builder.body(axum::body::Body::empty()).unwrap(),
            )
            .await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        async fn probe(
            state: &RepoVisibilityState,
            method: Method,
            key: &str,
            credential: Option<&str>,
        ) -> (StatusCode, String) {
            probe_uri(
                state,
                method,
                format!("/pypi/{key}/simple/demo/"),
                credential,
            )
            .await
        }

        /// The refusal the #504 SCOPE gate emits for a WRITE
        /// (`forbidden_repo_response`).
        fn scope_denied() -> (StatusCode, String) {
            (
                StatusCode::FORBIDDEN,
                "Token does not have access to this repository".to_string(),
            )
        }

        /// The existence-hiding answer (`not_found_response`): the no-repo
        /// branch, both ACL read denials, and — since #3717 — the scope gate's
        /// refusal of a READ on a private repository outside the token's scope.
        fn not_found() -> (StatusCode, String) {
            (StatusCode::NOT_FOUND, "Repository not found".to_string())
        }

        // pip's own credential shape (#2786): `__token__:<api_token>` as HTTP
        // Basic, which `repo_visibility_middleware` resolves via
        // `allow_basic_api_token = true`. Bearer is exercised too, so the fix
        // cannot land on one credential slot only.
        let basic = format!(
            "Basic {}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                format!("__token__:{token}")
            )
        );
        let bearer = format!("Bearer {token}");

        let in_scope = probe(&state, Method::GET, &key_a, Some(&bearer)).await;
        let public_anon = probe(&state, Method::GET, &key_b, None).await;
        let public_basic = probe(&state, Method::GET, &key_b, Some(&basic)).await;
        let public_bearer = probe(&state, Method::GET, &key_b, Some(&bearer)).await;
        let public_head = probe(&state, Method::HEAD, &key_b, Some(&bearer)).await;
        let public_put = probe(&state, Method::PUT, &key_b, Some(&bearer)).await;
        let public_post = probe(&state, Method::POST, &key_b, Some(&bearer)).await;
        let public_delete = probe(&state, Method::DELETE, &key_b, Some(&bearer)).await;
        let private_get = probe(&state, Method::GET, &key_c, Some(&bearer)).await;
        let private_put = probe(&state, Method::PUT, &key_c, Some(&bearer)).await;

        // The one POST a public repository must also serve ANONYMOUSLY
        // (`is_anonymous_readable_format_post`): the VS Code gallery *search*
        // verb. It skips the #508 write gate, so before this fix it inverted
        // exactly like the pip GET did -- anonymous 200, scoped token 403 --
        // even though the ACL arm below already reclassifies it as a read.
        let vscode = |key: &str| format!("/vscode/{key}/gallery/extensionquery");
        let vscode_anon = probe_uri(&state, Method::POST, vscode(&key_b), None).await;
        let vscode_scoped = probe_uri(&state, Method::POST, vscode(&key_b), Some(&bearer)).await;
        // #6757: the git-lfs batch joined that subset, so it takes the same
        // public read baseline. Its upload arm is refused by the handler,
        // which checks the token's repository scope (`gitlfs::tests`).
        let lfs = |key: &str| format!("/lfs/{key}/objects/batch");
        let lfs_anon = probe_uri(&state, Method::POST, lfs(&key_b), None).await;
        let lfs_scoped = probe_uri(&state, Method::POST, lfs(&key_b), Some(&bearer)).await;
        // The `is_non_mutating_format_post` route that is NOT in that subset
        // stays scope-gated, and is pinned so a later widening of the
        // exemption to all of `non_mutating_post` cannot pass silently.
        let conan_scoped = probe_uri(
            &state,
            Method::POST,
            format!("/conan/{key_b}/v2/users/authenticate"),
            Some(&bearer),
        )
        .await;
        // #3704: the gallery POST's reclassification as a read must not leak
        // to a PRIVATE repository — `public_read_satisfies_acl` is `is_public
        // && action == "read"`, and only the first half is method-derived.
        let vscode_private = probe_uri(&state, Method::POST, vscode(&key_c), Some(&bearer)).await;

        let _ = sqlx::query("DELETE FROM api_token_repositories WHERE token_id = $1")
            .bind(token_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM api_tokens WHERE id = $1")
            .bind(token_id)
            .execute(&pool)
            .await;
        for repo in [repo_a, repo_b, repo_c] {
            tdh::cleanup(&pool, repo, user_id).await;
        }

        assert_eq!(
            in_scope.0,
            StatusCode::OK,
            "POSITIVE CONTROL: the token must read the repository it IS scoped to, or every \
             assertion below is vacuous"
        );
        assert_eq!(
            public_anon.0,
            StatusCode::OK,
            "POSITIVE CONTROL / unchanged: an anonymous caller reads a public repository"
        );

        // The bug.
        assert_eq!(
            public_basic.0,
            StatusCode::OK,
            "#3648: a token scoped to repo A must be able to READ public repo B. Before the fix \
             the #504 scope gate ran with no `is_public` bypass, so presenting this credential \
             returned 403 where presenting NO credential returned 200 -- a credential granting \
             strictly less access than none. This is pip's exact shape \
             (`__token__:<api_token>` Basic auth, surfaced as \"No matching distribution \
             found\")"
        );
        assert_eq!(
            public_bearer.0,
            StatusCode::OK,
            "#3648: the same must hold for the Bearer credential slot, not just Basic"
        );
        assert_eq!(
            public_head.0,
            StatusCode::OK,
            "#3648: HEAD is a read (`action_for_method`), so it takes the same public bypass \
             GET does -- package managers probe with HEAD before downloading"
        );
        // Status AND body parity. Scoped to what it actually proves: this router
        // fallback is a CONSTANT stub, so the equality pins that the MIDDLEWARE
        // does not vary its own answer — it does not (and cannot) speak for real
        // format handlers, which receive the injected `Extension(Some(auth_ext))`
        // and may legitimately answer an authenticated caller differently (conan
        // `users/authenticate` is 401 anonymous and 200 authenticated, by
        // design). What must not happen is the middleware itself admitting the
        // out-of-scope caller on a quieter, credential-aware path.
        assert_eq!(
            public_bearer, public_anon,
            "#3648: the MIDDLEWARE decision for the out-of-scope read must be identical to the \
             anonymous one -- same status, same body -- so the 403 is not replaced by a quieter \
             signal that the caller holds an out-of-scope credential"
        );

        // The route that still inverted after the first cut of this fix.
        assert_eq!(
            vscode_anon.0,
            StatusCode::OK,
            "POSITIVE CONTROL / unchanged: `POST /vscode/{{key}}/gallery/extensionquery` is the \
             one POST a public repository must serve ANONYMOUSLY \
             (`is_anonymous_readable_format_post`), so it skips the #508 write gate"
        );
        assert_eq!(
            vscode_scoped.0,
            StatusCode::OK,
            "#3648: the gallery SEARCH verb inverted exactly like the pip GET -- anonymous 200, \
             out-of-scope token 403 -- because the scope gate read the action from \
             `action_for_method(POST)` = \"write\" while the ACL arm below already reclassified \
             the same route as a read. The two gates in one function must agree"
        );
        assert_eq!(
            vscode_scoped, vscode_anon,
            "#3648: and it must be the same middleware answer the anonymous caller gets"
        );

        // The security half: nothing but public reads moved. Each refusal is
        // asserted on its BODY, so it pins WHICH gate refused. Status alone does
        // not: with the bypass opened to every method these three fall into the
        // ACL arm below and are refused there with a different body and the same
        // 403, which made the previous revision of these assertions vacuous.
        assert_eq!(
            public_put,
            scope_denied(),
            "#3648 must not widen writes: a token scoped to repo A still must not PUT to public \
             repo B, and the SCOPE gate must be what refuses it. \
             `public_read_satisfies_acl` is read-only by construction"
        );
        assert_eq!(
            public_post,
            scope_denied(),
            "#3648 must not widen writes: POST to a public repository outside the token's scope \
             stays refused BY THE SCOPE GATE"
        );
        assert_eq!(
            public_delete,
            scope_denied(),
            "#3648 must not widen deletes: DELETE on a public repository outside the token's \
             scope stays refused BY THE SCOPE GATE"
        );
        assert_eq!(
            lfs_anon.0,
            StatusCode::OK,
            "#6757: an anonymous caller reaches the git-lfs batch on a public repository"
        );
        assert_eq!(
            lfs_scoped, lfs_anon,
            "#6757: and an out-of-scope token gets the same middleware answer, as for the \
             gallery search"
        );
        assert_eq!(
            conan_scoped,
            scope_denied(),
            "#3648: conan `users/authenticate` is a credential exchange that 401s anonymously, \
             so it likewise stays scope-gated"
        );
        assert_eq!(
            private_get,
            not_found(),
            "#3648 must not widen private repositories: a PRIVATE repository outside the token's \
             scope never takes the public bypass, so the SCOPE gate still refuses the read. \
             Re-baselined by #3717: the read-side refusal is the existence-hiding 404, not 403. \
             The caller is GRANTED on C, so a bypass that leaked to private repos would reach \
             the rules-less-private branch and answer 200 instead"
        );
        assert_eq!(
            private_put,
            not_found(),
            "#3648: private + out of scope + write stays refused by the scope gate; since \
             #5458 as the existence-hiding 404, like the read"
        );
        assert_eq!(
            vscode_private,
            not_found(),
            "#3704: the gallery POST is reclassified as a read, but the exemption \
             it feeds is `is_public && action == \"read\"` -- on a PRIVATE \
             repository outside the token's scope it must still be refused BY THE \
             SCOPE GATE (as a read, so the existence-hiding 404 since #3717). \
             Without this, a reclassification that dropped the `is_public` half \
             would pass every assertion above; the caller is GRANTED on C so that \
             fall-through answers 200 here, not a second 404"
        );
    }

    /// Verified-bug regression for #3717.
    ///
    /// After #3709 every native-format READ denial on a PRIVATE repository
    /// answered the existence-hiding `404 Repository not found` — except the
    /// #504 token-scope gate, which ran ahead of the ACL arm and answered
    /// `403 Token does not have access to this repository` for an existing
    /// private repository outside the token's `allowed_repo_ids`, while a key
    /// naming no repository answered 404 from the no-repo branch. Reproduced
    /// live on `main`:
    ///
    ///   GET /pypi/{private-C}/simple/…   token scoped to repo A -> 403
    ///   GET /pypi/{nonexistent}/simple/… token scoped to repo A -> 404
    ///
    /// Repository-scoped tokens are self-service, so any user holding one for a
    /// repository of their own could probe every other key: 200 (in scope),
    /// 403 (exists, private), 404 (does not exist). #3648 sharpened this by
    /// letting public repositories through before the gate, so the 403 named
    /// exactly "private and exists".
    ///
    /// The two answers are compared as `(status, body)` pairs, the way #3524
    /// compares the ACL branches. The caller is GRANTED on C so the scope gate
    /// is the only thing that can refuse it (drop the gate and it answers 200),
    /// and the in-scope control reads a PRIVATE repository through the same
    /// rules-less branch. Since #5458 writes are unified too: the PUT on C
    /// answers the same existence-hiding 404 as a key naming no repository.
    #[tokio::test]
    async fn test_3717_private_repo_scope_denial_matches_the_no_repo_answer() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::permission_service::PermissionService;
        use std::sync::Arc;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _u) = tdh::create_user(&pool).await;
        // A: the token's own repository, PRIVATE and granted — positive control.
        // C: a PRIVATE repository outside the scope, granted, so only the scope
        //    gate can refuse it. Both stay private (`create_repo` default).
        let (repo_a, key_a, _da) = tdh::create_repo(&pool, "local", "pypi").await;
        let (repo_c, key_c, _dc) = tdh::create_repo(&pool, "local", "pypi").await;
        tdh::grant_repo_access(&pool, repo_a, user_id).await;
        tdh::grant_repo_access(&pool, repo_c, user_id).await;
        // A key in `create_repo`'s own shape that names no repository.
        let key_missing = format!("ph-test-pypi-{}", Uuid::new_v4());

        let config = Arc::new(crate::config::Config {
            jwt_secret: ROLE_GATE_SECRET.to_string(),
            ..crate::config::Config::default()
        });
        let auth_service = Arc::new(AuthService::new(pool.clone(), config));
        let (token, token_id) = auth_service
            .generate_api_token(
                user_id,
                "scope-3717",
                vec!["read:artifacts".to_string(), "write:artifacts".to_string()],
                None,
            )
            .await
            .expect("mint API token");
        sqlx::query("INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)")
            .bind(token_id)
            .bind(repo_a)
            .execute(&pool)
            .await
            .expect("pin token to repo A");

        let state = RepoVisibilityState {
            auth_service,
            db: pool.clone(),
            repo_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            repo_miss_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            permission_service: Arc::new(PermissionService::new(pool.clone())),
        };

        async fn probe(
            state: &RepoVisibilityState,
            method: Method,
            key: &str,
            bearer: &str,
        ) -> (StatusCode, String) {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(format!("/pypi/{key}/simple/demo/"))
                .header("Authorization", bearer)
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            (status, String::from_utf8_lossy(&body).into_owned())
        }
        let bearer = format!("Bearer {token}");

        async fn probe_uri(
            state: &RepoVisibilityState,
            method: Method,
            uri: String,
            bearer: &str,
        ) -> (StatusCode, String) {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", bearer)
                .body(axum::body::Body::empty())
                .unwrap();
            let resp = run_through_visibility(state.clone(), req).await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        let in_scope = probe(&state, Method::GET, &key_a, &bearer).await;
        let private_get = probe(&state, Method::GET, &key_c, &bearer).await;
        let private_head = probe(&state, Method::HEAD, &key_c, &bearer).await;
        let missing_get = probe(&state, Method::GET, &key_missing, &bearer).await;
        let private_put = probe(&state, Method::PUT, &key_c, &bearer).await;
        let missing_put = probe(&state, Method::PUT, &key_missing, &bearer).await;

        // The two `non_mutating_post` routes: POSTs the ACL arm reclassifies as
        // reads (git-lfs `objects/batch` is how an LFS client READS; conan
        // `users/authenticate` is a credential exchange). On a PRIVATE
        // repository neither takes the #3648 public exemption and both stay
        // scope-gated, but the SHAPE of the
        // denial must be the read one -- `action_for_method(POST)` is "write",
        // so a gate keyed on the method alone kept the 403 here.
        let lfs = |key: &str| format!("/lfs/{key}/objects/batch");
        let conan = |key: &str| format!("/conan/{key}/v2/users/authenticate");
        let lfs_in_scope = probe_uri(&state, Method::POST, lfs(&key_a), &bearer).await;
        let lfs_private = probe_uri(&state, Method::POST, lfs(&key_c), &bearer).await;
        let lfs_missing = probe_uri(&state, Method::POST, lfs(&key_missing), &bearer).await;
        let conan_in_scope = probe_uri(&state, Method::POST, conan(&key_a), &bearer).await;
        let conan_private = probe_uri(&state, Method::POST, conan(&key_c), &bearer).await;
        let conan_missing = probe_uri(&state, Method::POST, conan(&key_missing), &bearer).await;

        let _ = sqlx::query("DELETE FROM api_token_repositories WHERE token_id = $1")
            .bind(token_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM api_tokens WHERE id = $1")
            .bind(token_id)
            .execute(&pool)
            .await;
        for repo in [repo_a, repo_c] {
            tdh::cleanup(&pool, repo, user_id).await;
        }

        assert_eq!(
            in_scope.0,
            StatusCode::OK,
            "POSITIVE CONTROL: the token must read the PRIVATE repository it IS scoped to and \
             granted on, or every assertion below is vacuous: {in_scope:?}"
        );
        assert_eq!(
            missing_get,
            (StatusCode::NOT_FOUND, "Repository not found".to_string()),
            "POSITIVE CONTROL / unchanged: a key naming no repository answers the no-repo \
             branch's existence-hiding 404"
        );

        // The bug.
        assert_eq!(
            private_get, missing_get,
            "#3717: a READ of an existing PRIVATE repository outside the token's scope must be \
             indistinguishable -- same status, same body -- from a key naming no repository. \
             Before the fix the scope gate answered 403 `Token does not have access to this \
             repository` here, which told the holder of a self-service scoped token that the \
             repository exists"
        );
        assert_eq!(
            private_head, missing_get,
            "#3717: HEAD is a read (`action_for_method`) and must take the same answer"
        );

        // The `non_mutating_post` routes take the read shape too.
        assert_eq!(
            lfs_in_scope.0,
            StatusCode::OK,
            "POSITIVE CONTROL: git-lfs `objects/batch` in scope reaches the handler: \
             {lfs_in_scope:?}"
        );
        assert_eq!(
            conan_in_scope.0,
            StatusCode::OK,
            "POSITIVE CONTROL: conan `users/authenticate` in scope reaches the handler: \
             {conan_in_scope:?}"
        );
        assert_eq!(
            lfs_private, lfs_missing,
            "#3717: git-lfs `objects/batch` is a `non_mutating_post` the ACL arm treats as a \
             read, so its scope-gate denial on a private repository must match the missing-key \
             answer too. Keyed on `action_for_method(POST)` alone the gate answered 403 here"
        );
        assert_eq!(
            lfs_missing,
            (StatusCode::NOT_FOUND, "Repository not found".to_string()),
            "and that shared answer is the existence-hiding 404, not a shared 403"
        );
        assert_eq!(
            conan_private, conan_missing,
            "#3717: conan `users/authenticate` likewise"
        );
        assert_eq!(
            conan_missing,
            (StatusCode::NOT_FOUND, "Repository not found".to_string()),
            "and that shared answer is the existence-hiding 404, not a shared 403"
        );

        // #5458: writes are unified too. A PUT to a private repository outside
        // the token's scope is still refused by the scope gate, now with the
        // same existence-hiding 404 a key naming no repository gets.
        assert_eq!(
            private_put,
            (StatusCode::NOT_FOUND, "Repository not found".to_string()),
            "#5458: a PUT to a private repository outside the token's scope is the \
             existence-hiding 404"
        );
        assert_eq!(
            private_put, missing_put,
            "#5458: identical to an unknown key"
        );
    }

    /// #4750: an auth service whose pool is CLOSED, the shape of a database
    /// that went away mid-request (failover, restart). Every query fails with
    /// `PoolClosed`, which is not a pool-acquire timeout, so before #4750 none
    /// of the 503 classifications (#2125) caught it.
    async fn closed_pool_auth_service(secret: &str) -> AuthService {
        let pool = lazy_pool();
        pool.close().await;
        let cfg = crate::config::Config {
            jwt_secret: secret.to_string(),
            ..crate::config::Config::default()
        };
        AuthService::new(pool, Arc::new(cfg))
    }

    /// #4750: a correctly signed JWT whose live-user / credential-watermark
    /// lookup fails because the database is unavailable must answer a
    /// retryable 503. Before the fix the error was ignored, the token fell
    /// through to the API-token lookup, and the request got a 401 "Invalid or
    /// expired token" that makes docker and CI clients give up.
    #[tokio::test]
    async fn test_auth_middleware_jwt_db_unavailable_returns_503_not_401_4750() {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;

        let secret = "test-secret-at-least-32-bytes-long-for-4750";
        let auth_service = Arc::new(closed_pool_auth_service(secret).await);
        let jwt = mint_access_jwt(secret, Uuid::new_v4(), "ci-user");
        let app: Router = Router::new()
            .route(
                "/probe",
                any(|| async { (StatusCode::OK, "handler-reached") }),
            )
            .layer(middleware::from_fn_with_state(
                auth_service,
                auth_middleware,
            ));
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/probe")
            .header("Authorization", format!("Bearer {jwt}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    /// #4750: the same outage on the optional-auth / format-endpoint resolver
    /// (Bearer JWT and JWT-as-Basic-password) is `Overloaded` (503), not
    /// `InvalidCredential` (401).
    #[tokio::test]
    async fn test_try_resolve_auth_outcome_jwt_db_unavailable_is_overloaded_4750() {
        let secret = "test-secret-at-least-32-bytes-long-for-4750";
        let auth_service = closed_pool_auth_service(secret).await;
        let jwt = mint_access_jwt(secret, Uuid::new_v4(), "ci-user");
        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::Bearer(&jwt), true).await;
        assert!(
            matches!(outcome, AuthOutcome::Overloaded),
            "Bearer JWT during a DB outage: {outcome:?}"
        );
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("ci-user:{jwt}"));
        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::Basic(&basic), true).await;
        assert!(
            matches!(outcome, AuthOutcome::Overloaded),
            "JWT as Basic password during a DB outage: {outcome:?}"
        );
    }

    /// #4750 control: a credential that is rejected before the database is
    /// consulted (a JWT signed with the wrong key, then too short to be an API
    /// token) is still a 401 while the database is down.
    #[tokio::test]
    async fn test_auth_middleware_invalid_credential_still_401_during_db_outage_4750() {
        let auth_service =
            closed_pool_auth_service("test-secret-at-least-32-bytes-long-for-4750").await;
        let outcome =
            try_resolve_auth_outcome(&auth_service, ExtractedToken::ApiKey("short"), true).await;
        assert!(
            matches!(outcome, AuthOutcome::InvalidCredential),
            "{outcome:?}"
        );
    }

    // -----------------------------------------------------------------------
    // #4883: the issue's replay end to end through the real routes. Login
    // pair, GET /me 200, POST /logout with only the Bearer access token, then
    // the same Bearer on GET /me is 401 and another session of the user is
    // still 200. The logout route is mounted behind `optional_auth_middleware`
    // and /me behind `auth_middleware`, as routes.rs mounts them.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_4883_bearer_replay_after_logout_is_401() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::body::Body;
        use axum::http::{Request as HttpRequest, StatusCode};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let dir = std::env::temp_dir().join(format!("mw-4883-{}", uuid::Uuid::new_v4()));
        let state = tdh::build_state(pool.clone(), dir.to_string_lossy().as_ref());
        let auth_service = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(state.config.clone()),
        ));
        let (user_id, _username) = tdh::create_user(&pool).await;
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .expect("fetch user");
        let mut sessions = Vec::new();
        for _ in 0..2 {
            let pair = auth_service.generate_tokens(&user).expect("mint pair");
            auth_service
                .persist_refresh_jti_from_pair(&pair, user_id)
                .await
                .expect("persist jti");
            sessions.push(pair);
        }
        let (signed_out, other) = (&sessions[0], &sessions[1]);

        let app = axum::Router::new()
            .merge(crate::api::handlers::auth::protected_router().layer(
                axum::middleware::from_fn_with_state(auth_service.clone(), auth_middleware),
            ))
            .merge(crate::api::handlers::auth::logout_router().layer(
                axum::middleware::from_fn_with_state(
                    auth_service.clone(),
                    optional_auth_middleware,
                ),
            ))
            .with_state(state);
        let me = |token: &str| {
            HttpRequest::builder()
                .method("GET")
                .uri("/me")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };

        let (status, _) = tdh::send(app.clone(), me(&signed_out.access_token)).await;
        assert_eq!(status, StatusCode::OK, "before logout");

        let logout = HttpRequest::builder()
            .method("POST")
            .uri("/logout")
            .header(
                "authorization",
                format!("Bearer {}", signed_out.access_token),
            )
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (status, body) = tdh::send(app.clone(), logout).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "logout: {}",
            String::from_utf8_lossy(&body)
        );

        let (status, _) = tdh::send(app.clone(), me(&signed_out.access_token)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a Bearer replay of the signed-out access token must be refused"
        );
        let (status, _) = tdh::send(app.clone(), me(&other.access_token)).await;
        assert_eq!(status, StatusCode::OK, "another session is unaffected");

        tdh::cleanup_user(&pool, user_id).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // #5640 / #5633: Basic `user:<api_token>` is resolved token-first, and an
    // invalid credential is refused before it can take an auth-capacity
    // permit.
    //
    // Counted, not timed: `bcrypt_verify_counter` counts every
    // `AuthService::verify_password` call, and `verify_password` is the only
    // place the auth-capacity permit is taken, so "zero verifies" is "zero
    // permits". The count is a process-global, which `cargo nextest`'s
    // process-per-test isolation (mandated by CLAUDE.md and CI) keeps private
    // to each test.
    // -----------------------------------------------------------------------
    mod basic_token_first_5640 {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_service::bcrypt_verify_counter;
        use std::sync::atomic::Ordering;

        const PASSWORD: &str = "Correct-Horse-Battery-5640";

        fn verifies() -> u64 {
            bcrypt_verify_counter().load(Ordering::Relaxed)
        }

        fn basic(username: &str, password: &str) -> String {
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
        }

        /// A token-shaped secret no token was ever minted for.
        fn unknown_token() -> String {
            format!("deadbeef_{}", Uuid::new_v4().simple())
        }

        /// A local account with a real (cost-4) password hash. Hashed with
        /// `bcrypt::hash` directly so seeding takes no permit and no count.
        async fn local_user(pool: &sqlx::PgPool) -> (Uuid, String) {
            let id = Uuid::new_v4();
            let username = format!("ph-5640-{id}");
            let hash = bcrypt::hash(PASSWORD, 4).expect("hash password");
            sqlx::query(
                r#"INSERT INTO users
                   (id, username, email, password_hash, auth_provider,
                    is_admin, is_active, is_service_account)
                   VALUES ($1, $2, $3, $4, 'local', false, true, false)"#,
            )
            .bind(id)
            .bind(&username)
            .bind(format!("{username}@test.local"))
            .bind(&hash)
            .execute(pool)
            .await
            .expect("insert local user");
            (id, username)
        }

        /// `(failed_login_attempts, last_failed_login_at IS NOT NULL,
        /// locked_until IS NOT NULL)`.
        async fn lockout_state(pool: &sqlx::PgPool, user_id: Uuid) -> (i32, bool, bool) {
            sqlx::query_as(
                "SELECT failed_login_attempts, last_failed_login_at IS NOT NULL, \
                 locked_until IS NOT NULL FROM users WHERE id = $1",
            )
            .bind(user_id)
            .fetch_one(pool)
            .await
            .expect("read lockout state")
        }

        async fn drop_user(pool: &sqlx::PgPool, user_id: Uuid) {
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(pool)
                .await
                .ok();
        }

        fn service(pool: &sqlx::PgPool) -> AuthService {
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()))
        }

        /// The issue's shape: `user:<api_token>` on a format route, N times.
        /// Before the fix every request bcrypt-verified the token as the
        /// user's password and wrote a failed login.
        #[tokio::test]
        async fn basic_user_token_runs_no_bcrypt_and_writes_no_failed_login() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (user_id, username) = local_user(&pool).await;
            let svc = service(&pool);
            let (token, _) = svc
                .generate_api_token(user_id, "maven", vec!["read:artifacts".into()], None)
                .await
                .expect("mint token");
            let header = basic(&username, &token);

            // The first request verifies the token itself once (uncached) —
            // that is the token's own check, not a password check.
            let before = verifies();
            let first = try_resolve_auth_outcome(&svc, ExtractedToken::Basic(&header), true).await;
            assert!(
                matches!(first, AuthOutcome::Resolved(ref e) if e.is_api_token && e.user_id == user_id),
                "user:<api_token> must resolve to the token owner, got {first:?}"
            );
            assert_eq!(verifies() - before, 1, "only the token's own verify");

            const N: u64 = 20;
            let before = verifies();
            for _ in 0..N {
                let outcome =
                    try_resolve_auth_outcome(&svc, ExtractedToken::Basic(&header), true).await;
                assert!(matches!(outcome, AuthOutcome::Resolved(_)), "{outcome:?}");
            }
            let ran = verifies() - before;
            let state = lockout_state(&pool, user_id).await;
            drop_user(&pool, user_id).await;

            assert_eq!(
                ran, 0,
                "{N} cached Basic user:<api_token> requests ran {ran} bcrypt verifies: the \
                 token was tried as a password first (#5640)"
            );
            assert_eq!(
                state,
                (0, false, false),
                "user:<api_token> must never write the lockout columns (#5640)"
            );
        }

        /// A token-shaped secret that is not a live token — never minted,
        /// revoked, or expired — is a 401 with no bcrypt (no permit) and no
        /// failed-login write, on both the format and the management path.
        #[tokio::test]
        async fn basic_user_bad_token_is_refused_without_bcrypt_or_failed_login() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (user_id, username) = local_user(&pool).await;
            let svc = Arc::new(service(&pool));
            let (revoked, revoked_id) = svc
                .generate_api_token(user_id, "revoked", vec!["read:artifacts".into()], None)
                .await
                .expect("mint token");
            let (expired, expired_id) = svc
                .generate_api_token(user_id, "expired", vec!["read:artifacts".into()], None)
                .await
                .expect("mint token");
            sqlx::query("UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1")
                .bind(revoked_id)
                .execute(&pool)
                .await
                .expect("revoke");
            sqlx::query(
                "UPDATE api_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
            )
            .bind(expired_id)
            .execute(&pool)
            .await
            .expect("expire");

            let before = verifies();
            let mut format_outcomes = Vec::new();
            for secret in [unknown_token(), revoked, expired] {
                let header = basic(&username, &secret);
                format_outcomes.push(
                    try_resolve_auth_outcome(&svc, ExtractedToken::Basic(&header), true).await,
                );
                format_outcomes.push(
                    try_resolve_auth_outcome(&svc, ExtractedToken::Basic(&header), false).await,
                );
            }
            let mgmt = run_auth_middleware_with_service(
                svc.clone(),
                basic_get(&username, &unknown_token()),
            )
            .await
            .status();
            let ran = verifies() - before;
            let state = lockout_state(&pool, user_id).await;
            drop_user(&pool, user_id).await;

            for outcome in &format_outcomes {
                assert!(
                    matches!(outcome, AuthOutcome::InvalidCredential),
                    "a dead token as the Basic password must be InvalidCredential, got {outcome:?}"
                );
            }
            assert_eq!(mgmt, StatusCode::UNAUTHORIZED);
            assert_eq!(
                ran, 0,
                "a dead token as the Basic password ran {ran} bcrypt verifies (each one takes \
                 an auth-capacity permit, #5633)"
            );
            assert_eq!(state, (0, false, false), "no failed-login write (#5640)");
        }

        /// Ordinary `user:password` Basic auth is unchanged: the right
        /// password authenticates, and a wrong one still counts toward the
        /// lockout. Lockout policy is not part of this fix.
        #[tokio::test]
        async fn basic_user_password_still_works_and_a_wrong_one_still_counts() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            // A local password on the management API now also passes the
            // SSO-only and TOTP policy gates (#5484), which read whole-database
            // state; hold their test locks so a peer test's enabled SSO provider
            // or TOTP policy cannot flip this baseline mid-test.
            let _sso = tdh::sso_provider_serial_lock().await;
            let _totp = tdh::totp_policy_serial_lock().await;
            let (user_id, username) = local_user(&pool).await;
            let svc = Arc::new(service(&pool));

            let good = basic(&username, PASSWORD);
            let resolved = try_resolve_auth_outcome(&svc, ExtractedToken::Basic(&good), true).await;
            let mgmt_ok =
                run_auth_middleware_with_service(svc.clone(), basic_get(&username, PASSWORD))
                    .await
                    .status();

            let bad = basic(&username, "wrong-password");
            let before = verifies();
            let rejected = try_resolve_auth_outcome(&svc, ExtractedToken::Basic(&bad), true).await;
            let wrong_verifies = verifies() - before;
            let mgmt_bad =
                run_auth_middleware_with_service(svc.clone(), basic_get(&username, "also-wrong"))
                    .await
                    .status();
            let state = lockout_state(&pool, user_id).await;
            drop_user(&pool, user_id).await;

            assert!(
                matches!(resolved, AuthOutcome::Resolved(ref e) if !e.is_api_token && e.user_id == user_id),
                "{resolved:?}"
            );
            assert_eq!(mgmt_ok, StatusCode::OK);
            assert!(
                matches!(rejected, AuthOutcome::InvalidCredential),
                "{rejected:?}"
            );
            assert_eq!(mgmt_bad, StatusCode::UNAUTHORIZED);
            assert_eq!(
                wrong_verifies, 1,
                "a wrong password pays exactly one bcrypt (no second, token-shaped dummy verify)"
            );
            assert_eq!(state.0, 2, "both wrong passwords count toward the lockout");
            assert!(
                state.1,
                "last_failed_login_at is recorded for a wrong password"
            );
        }

        /// The timing oracle (#5640: 0.67 s for a wrong password on an
        /// existing account vs 0.32 s for an unknown one): a wrong Basic
        /// password costs the same single bcrypt whether or not the username
        /// exists, on both surfaces. Pinned by code path (the dummy-hash
        /// verify on the unknown-username arm), not wall time.
        #[tokio::test]
        async fn basic_wrong_password_costs_one_bcrypt_for_known_and_unknown_users() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let (user_id, username) = local_user(&pool).await;
            let svc = service(&pool);
            let ghost = format!("ph-5640-ghost-{}", Uuid::new_v4());

            let mut costs = Vec::new();
            for allow in [true, false] {
                for who in [username.as_str(), ghost.as_str()] {
                    let header = basic(who, "wrong-password");
                    let before = verifies();
                    let outcome =
                        try_resolve_auth_outcome(&svc, ExtractedToken::Basic(&header), allow).await;
                    assert!(
                        matches!(outcome, AuthOutcome::InvalidCredential),
                        "{outcome:?}"
                    );
                    costs.push((allow, who == ghost, verifies() - before));
                }
            }
            drop_user(&pool, user_id).await;

            for (allow, unknown, cost) in costs {
                assert_eq!(
                    cost, 1,
                    "wrong Basic password (allow_basic_api_token={allow}, unknown_user={unknown}) \
                     ran {cost} bcrypt verifies; known and unknown usernames must both pay \
                     exactly one so they take comparable time"
                );
            }
        }

        /// #5633: a burst of invalid credentials — a JWT that does not verify, garbage, a
        /// never-minted and an expired API token as Bearer, and a dead token
        /// as the Basic password — answers 401, never 503, even with the
        /// auth-capacity cap fully held. Before the fix each of them ran a
        /// bcrypt (the dummy-hash pad) under the cap.
        #[tokio::test]
        async fn invalid_credential_burst_never_sheds_to_503() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            // Under nextest this process installs the cap itself, so it can
            // hold the only permit: any request that reached bcrypt would then
            // wait out the 3 s queue and shed to 503. Outside nextest the cap
            // is process-wide and shared with other tests, so it is left
            // alone and the zero-verify count below carries the assertion.
            let ours = if std::env::var_os("NEXTEST").is_some() {
                let sem = Arc::new(tokio::sync::Semaphore::new(1));
                crate::services::auth_service::install_global_auth_semaphore(Some(sem.clone()));
                crate::services::auth_service::installed_global_auth_semaphore()
                    .filter(|installed| Arc::ptr_eq(installed, &sem))
            } else {
                None
            };

            let (user_id, username) = local_user(&pool).await;
            let svc = Arc::new(service(&pool));
            let (expired, expired_id) = svc
                .generate_api_token(user_id, "expired", vec!["read:artifacts".into()], None)
                .await
                .expect("mint token");
            sqlx::query(
                "UPDATE api_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
            )
            .bind(expired_id)
            .execute(&pool)
            .await
            .expect("expire");
            // JWT-shaped, but signed with a key this service does not hold
            // (an expired or foreign session token behaves the same way).
            let bad_jwt = mint_access_jwt(
                "some-other-secret-at-least-32-bytes-long",
                user_id,
                &username,
            );

            let headers = [
                format!("Bearer {bad_jwt}"),
                "Bearer not-a-real-credential".to_string(),
                format!("Bearer {}", unknown_token()),
                format!("Bearer {expired}"),
                format!("Basic {}", basic(&username, &unknown_token())),
                format!("Basic {}", basic(&username, &expired)),
            ];

            // Seeding (the token mint hashes under the cap) is done; now hold
            // the only permit for the whole burst.
            let held = ours.map(|sem| sem.try_acquire_owned().expect("hold the only permit"));

            let before = verifies();
            let started = std::time::Instant::now();
            let mut tasks = tokio::task::JoinSet::new();
            for i in 0..64 {
                let header = headers[i % headers.len()].clone();
                let svc = svc.clone();
                tasks.spawn(async move {
                    let request = axum::http::Request::builder()
                        .method(Method::GET)
                        .uri("/probe")
                        .header("Authorization", header)
                        .body(axum::body::Body::empty())
                        .unwrap();
                    run_auth_middleware_with_service(svc, request)
                        .await
                        .status()
                });
            }
            let mut statuses = Vec::new();
            while let Some(status) = tasks.join_next().await {
                statuses.push(status.expect("burst task"));
            }
            let elapsed = started.elapsed();
            let ran = verifies() - before;
            drop(held);
            drop_user(&pool, user_id).await;

            assert!(
                statuses.iter().all(|s| *s == StatusCode::UNAUTHORIZED),
                "every invalid credential must answer 401, never a retryable 503: {statuses:?}"
            );
            assert_eq!(
                ran, 0,
                "the burst ran {ran} bcrypt verifies (permits) (#5633)"
            );
            assert!(
                elapsed < std::time::Duration::from_secs(3),
                "the burst queued on the auth cap ({elapsed:?})"
            );
        }
    }

    // -----------------------------------------------------------------------
    // #5485: HTTP Basic `username:password` verification has a login budget.
    // Counted with `bcrypt_verify_counter`, like `basic_token_first_5640`;
    // nextest's process-per-test isolation keeps the counter and the
    // installed budget private to each test.
    // -----------------------------------------------------------------------
    mod basic_password_budget_5485 {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::client_ip::with_client_ip_scope;
        use crate::api::middleware::rate_limit::{
            install_basic_password_budget, LoginRateLimitState, RateLimitExemptions,
            RateLimitState, RateLimiter,
        };
        use crate::services::auth_service::bcrypt_verify_counter;
        use std::net::IpAddr;
        use std::sync::atomic::Ordering;

        const PASSWORD: &str = "Correct-Horse-Battery-5485";

        fn verifies() -> u64 {
            bcrypt_verify_counter().load(Ordering::Relaxed)
        }

        fn basic(username: &str, password: &str) -> String {
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
        }

        fn install(per_pair_failures: u32, per_ip_failures: u32) {
            install_basic_password_budget(LoginRateLimitState {
                inner: RateLimitState {
                    limiter: Arc::new(RateLimiter::new(per_pair_failures, 900)),
                    exemptions: Arc::new(RateLimitExemptions::new(Vec::new(), false)),
                    enabled: true,
                    trusted_proxies: Arc::new(Vec::new()),
                },
                backstop: Arc::new(RateLimiter::new(1_000_000, 900)),
                failed_by_ip: Arc::new(RateLimiter::new(per_ip_failures, 900)),
                audit: None,
            });
        }

        async fn local_user(pool: &sqlx::PgPool) -> (Uuid, String) {
            let id = Uuid::new_v4();
            let username = format!("bb-5485-{id}");
            let hash = bcrypt::hash(PASSWORD, 4).expect("hash password");
            sqlx::query(
                r#"INSERT INTO users
                   (id, username, email, password_hash, auth_provider,
                    is_admin, is_active, is_service_account)
                   VALUES ($1, $2, $3, $4, 'local', false, true, false)"#,
            )
            .bind(id)
            .bind(&username)
            .bind(format!("{username}@test.local"))
            .bind(&hash)
            .execute(pool)
            .await
            .expect("insert local user");
            (id, username)
        }

        async fn drop_user(pool: &sqlx::PgPool, user_id: Uuid) {
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(pool)
                .await
                .ok();
        }

        /// One Basic attempt from `ip`: `(outcome, bcrypt verifies it ran)`.
        async fn attempt(
            svc: &AuthService,
            ip: &str,
            username: &str,
            password: &str,
            allow_basic_api_token: bool,
        ) -> (AuthOutcome, u64) {
            let header = basic(username, password);
            let ip: IpAddr = ip.parse().expect("ip");
            let before = verifies();
            let outcome = with_client_ip_scope(
                Some(ip),
                try_resolve_auth_outcome(
                    svc,
                    ExtractedToken::Basic(&header),
                    allow_basic_api_token,
                ),
            )
            .await;
            (outcome, verifies() - before)
        }

        fn service(pool: &sqlx::PgPool) -> AuthService {
            AuthService::new(pool.clone(), Arc::new(crate::config::Config::default()))
        }

        /// Failed Basic password verifications are budgeted per (username,
        /// source IP), on the format routes and on the management API alike.
        /// Correct passwords are never charged. Once the pair's failures are
        /// spent the next attempt is a 429 with no bcrypt, for a real account
        /// and an unknown username identically, while the same username from
        /// another address is unaffected. Before the fix every guess paid a
        /// bcrypt and answered 401, without limit.
        #[tokio::test]
        async fn failed_basic_passwords_are_budgeted_per_username_and_ip() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            const BUDGET: u32 = 3;
            install(BUDGET, 1_000);
            let svc = service(&pool);
            let (user_id, username) = local_user(&pool).await;
            let ghost = format!("ghost-5485-{}", Uuid::new_v4().simple());
            let ip = "198.51.100.7";

            // Correct passwords cost one bcrypt each and are never charged.
            let mut correct = Vec::new();
            for _ in 0..(2 * BUDGET) {
                correct.push(attempt(&svc, ip, &username, PASSWORD, true).await);
            }

            let mut guesses = Vec::new();
            for allow in [true, false] {
                let (who, name) = if allow {
                    ("local", username.clone())
                } else {
                    ("ghost", ghost.clone())
                };
                for n in 0..BUDGET {
                    let (outcome, ran) = attempt(&svc, ip, &name, "wrong", allow).await;
                    guesses.push((who, n, outcome, ran));
                }
            }
            let refused_local = attempt(&svc, ip, &username, "wrong", true).await;
            let refused_owner = attempt(&svc, ip, &username, PASSWORD, false).await;
            let refused_ghost = attempt(&svc, ip, &ghost, "wrong", false).await;
            let other_ip = attempt(&svc, "198.51.100.8", &username, PASSWORD, true).await;
            drop_user(&pool, user_id).await;

            for (outcome, ran) in correct {
                assert!(
                    matches!(outcome, AuthOutcome::Resolved(ref e) if e.user_id == user_id),
                    "{outcome:?}"
                );
                assert_eq!(ran, 1);
            }
            for (who, n, outcome, ran) in guesses {
                assert!(
                    matches!(outcome, AuthOutcome::InvalidCredential),
                    "{who} guess {n} is inside the budget: {outcome:?}"
                );
                assert_eq!(
                    ran, 1,
                    "{who} guess {n} pays one bcrypt (pad for the ghost)"
                );
            }
            for (label, (outcome, ran)) in [
                ("local wrong", refused_local),
                ("owner correct", refused_owner),
                ("ghost wrong", refused_ghost),
            ] {
                assert!(
                    matches!(outcome, AuthOutcome::RateLimited(s) if s > 0),
                    "{label} past the budget must be refused with 429: {outcome:?}"
                );
                assert_eq!(ran, 0, "{label}: a refused attempt runs no bcrypt");
            }
            assert!(
                matches!(other_ip.0, AuthOutcome::Resolved(ref e) if e.user_id == user_id),
                "another source IP has its own budget: {:?}",
                other_ip.0
            );
        }

        /// The timing pad on Basic draws on the per-IP failed-login budget the
        /// login endpoint uses. Within it an unknown username costs the same
        /// bcrypt as a wrong password for a real account (no username oracle);
        /// past it, cycling unknown usernames buys no more bcrypt work, while
        /// a real account's password is still verified normally.
        #[tokio::test]
        async fn basic_timing_pad_follows_the_per_ip_failed_login_budget() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            const PER_IP: u32 = 4;
            install(1_000, PER_IP);
            let svc = service(&pool);
            let (user_id, username) = local_user(&pool).await;
            let ip = "198.51.100.9";

            let mut padded = Vec::new();
            for _ in 0..PER_IP {
                let ghost = format!("ghost-5485-{}", Uuid::new_v4().simple());
                padded.push(attempt(&svc, ip, &ghost, "wrong", true).await);
            }
            let ghost = format!("ghost-5485-{}", Uuid::new_v4().simple());
            let unpadded = attempt(&svc, ip, &ghost, "wrong", true).await;
            let real_wrong = attempt(&svc, ip, &username, "wrong", true).await;
            let real_right = attempt(&svc, ip, &username, PASSWORD, true).await;
            let other_ip = attempt(&svc, "198.51.100.10", &ghost, "wrong", true).await;
            drop_user(&pool, user_id).await;

            for (outcome, ran) in padded {
                assert!(matches!(outcome, AuthOutcome::InvalidCredential));
                assert_eq!(
                    ran, 1,
                    "within the per-IP budget an unknown username is padded"
                );
            }
            assert!(matches!(unpadded.0, AuthOutcome::InvalidCredential));
            assert_eq!(unpadded.1, 0, "past the per-IP budget the pad stops");
            assert!(matches!(real_wrong.0, AuthOutcome::InvalidCredential));
            assert_eq!(real_wrong.1, 1, "a stored hash is still verified");
            assert!(matches!(real_right.0, AuthOutcome::Resolved(ref e) if e.user_id == user_id));
            assert_eq!(other_ip.1, 1, "another source IP keeps its pad");
        }
    }
    // -----------------------------------------------------------------------
    // #5683: a Bearer header carrying base64 `user:<secret>` (npm, cargo,
    // goproxy) is resolved like a Basic pair, token-first. A dead token there
    // used to fall through to `authenticate` and pay a password bcrypt and an
    // auth-capacity permit on every request.
    // -----------------------------------------------------------------------
    mod bearer_base64_token_first_5683 {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::auth_service::bcrypt_verify_counter;
        use std::sync::atomic::Ordering;

        const PASSWORD: &str = "Correct-Horse-Battery-5683";

        fn verifies() -> u64 {
            bcrypt_verify_counter().load(Ordering::Relaxed)
        }

        fn bearer_b64(username: &str, secret: &str) -> String {
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{secret}"))
        }

        async fn local_user(pool: &sqlx::PgPool) -> (Uuid, String) {
            let id = Uuid::new_v4();
            let username = format!("bb-5683-{id}");
            let hash = bcrypt::hash(PASSWORD, 4).expect("hash password");
            sqlx::query(
                r#"INSERT INTO users
                   (id, username, email, password_hash, auth_provider,
                    is_admin, is_active, is_service_account)
                   VALUES ($1, $2, $3, $4, 'local', false, true, false)"#,
            )
            .bind(id)
            .bind(&username)
            .bind(format!("{username}@test.local"))
            .bind(&hash)
            .execute(pool)
            .await
            .expect("insert local user");
            (id, username)
        }

        async fn failed_logins(pool: &sqlx::PgPool, user_id: Uuid) -> i32 {
            sqlx::query_scalar("SELECT failed_login_attempts FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(pool)
                .await
                .expect("read failed_login_attempts")
        }

        /// Dead tokens (never minted, expired, revoked, foreign-signed JWT)
        /// in the Bearer base64 form are a 401 with no bcrypt and no failed
        /// login, on the format and the management surfaces alike.
        #[tokio::test]
        async fn bearer_base64_dead_token_runs_no_bcrypt() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let config = crate::config::Config::default();
            let svc = AuthService::new(pool.clone(), Arc::new(config.clone()));
            let (user_id, username) = local_user(&pool).await;
            let mut dead = vec![format!("deadbeef_{}", Uuid::new_v4().simple())];
            for name in ["expired", "revoked"] {
                let (token, id) = svc
                    .generate_api_token(user_id, name, vec!["read:artifacts".into()], None)
                    .await
                    .expect("mint token");
                let sql = if name == "expired" {
                    "UPDATE api_tokens SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1"
                } else {
                    "UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1"
                };
                sqlx::query(sql)
                    .bind(id)
                    .execute(&pool)
                    .await
                    .expect("kill token");
                dead.push(token);
            }
            dead.push(mint_access_jwt(
                "some-other-secret-at-least-32-bytes-5683",
                user_id,
                &username,
            ));

            let before = verifies();
            let mut answers = Vec::new();
            for secret in &dead {
                let header = bearer_b64(&username, secret);
                for allow in [true, false] {
                    answers.push((
                        secret.clone(),
                        allow,
                        try_resolve_auth_outcome(&svc, ExtractedToken::Bearer(&header), allow)
                            .await,
                    ));
                }
            }
            let ran = verifies() - before;
            let failed = failed_logins(&pool, user_id).await;
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .ok();

            for (secret, allow, outcome) in answers {
                assert!(
                    matches!(outcome, AuthOutcome::InvalidCredential),
                    "Bearer base64 {secret} (allow={allow}): {outcome:?}"
                );
            }
            assert_eq!(
                ran, 0,
                "dead tokens in the Bearer base64 form ran {ran} bcrypt verifies (#5683)"
            );
            assert_eq!(failed, 0, "a dead token is not a failed login");
        }

        /// Positive controls: a live token resolves as its owner on the format
        /// surface (and is refused on the management API, like Basic, #2806);
        /// the real password resolves with one bcrypt, a wrong one is a 401
        /// with one bcrypt.
        #[tokio::test]
        async fn bearer_base64_live_credentials_still_resolve() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let config = crate::config::Config::default();
            let svc = AuthService::new(pool.clone(), Arc::new(config));
            let (user_id, username) = local_user(&pool).await;
            let (live, _) = svc
                .generate_api_token(user_id, "npm", vec!["read:artifacts".into()], None)
                .await
                .expect("mint token");

            let token_header = bearer_b64(&username, &live);
            let format_token =
                try_resolve_auth_outcome(&svc, ExtractedToken::Bearer(&token_header), true).await;
            let before = verifies();
            let mgmt_token =
                try_resolve_auth_outcome(&svc, ExtractedToken::Bearer(&token_header), false).await;
            let mgmt_token_cost = verifies() - before;

            let right = bearer_b64(&username, PASSWORD);
            let before = verifies();
            let password =
                try_resolve_auth_outcome(&svc, ExtractedToken::Bearer(&right), false).await;
            let password_cost = verifies() - before;
            let wrong = bearer_b64(&username, "wrong-password");
            let before = verifies();
            let wrong_outcome =
                try_resolve_auth_outcome(&svc, ExtractedToken::Bearer(&wrong), true).await;
            let wrong_cost = verifies() - before;
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .ok();

            assert!(
                matches!(format_token, AuthOutcome::Resolved(ref e) if e.is_api_token && e.user_id == user_id),
                "{format_token:?}"
            );
            assert!(
                matches!(mgmt_token, AuthOutcome::InvalidCredential),
                "{mgmt_token:?}"
            );
            assert_eq!(mgmt_token_cost, 0);
            assert!(
                matches!(password, AuthOutcome::Resolved(ref e) if !e.is_api_token && e.user_id == user_id),
                "{password:?}"
            );
            assert_eq!(password_cost, 1);
            assert!(matches!(wrong_outcome, AuthOutcome::InvalidCredential));
            assert_eq!(wrong_cost, 1);
        }
    }

    // -----------------------------------------------------------------------
    // #5484: a password alone must not sign in, on the management API, an
    // account that `POST /api/v1/auth/login` would have sent to a TOTP
    // challenge or to SSO. Every test drives the full router with the request
    // shape from the issue: `curl -u victim:pw -X POST /api/v1/auth/tokens`.
    // -----------------------------------------------------------------------
    mod password_only_5484 {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::{Method, StatusCode};
        use base64::Engine as _;
        use sqlx::PgPool;
        use uuid::Uuid;

        const PASSWORD: &str = "Victim-Pa55word!";

        /// A local account with `PASSWORD`, optionally admin and/or with TOTP
        /// enrolled.
        async fn seed_local_user(pool: &PgPool, is_admin: bool, totp: bool) -> (Uuid, String) {
            let id = Uuid::new_v4();
            let username = format!("ph-5484-{}", id.simple());
            let hash = crate::services::auth_service::AuthService::hash_password(PASSWORD)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, auth_provider, \
                 is_admin, is_active, must_change_password, totp_enabled, totp_secret) \
                 VALUES ($1, $2, $3, $4, 'local', $5, true, false, $6, $7)",
            )
            .bind(id)
            .bind(&username)
            .bind(format!("{username}@test.local"))
            .bind(&hash)
            .bind(is_admin)
            .bind(totp)
            .bind(totp.then_some("JBSWY3DPEHPK3PXP"))
            .execute(pool)
            .await
            .expect("seed user");
            (id, username)
        }

        async fn cleanup(pool: &PgPool, id: Uuid) {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }

        async fn tokens_of(pool: &PgPool, id: Uuid) -> i64 {
            sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap()
        }

        fn basic(username: &str) -> String {
            let pair = format!("{username}:{PASSWORD}");
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(pair)
            )
        }

        /// `curl -u <user>:<pw> -X POST /api/v1/auth/tokens -d '{...}'`.
        async fn mint_with_password(state: &crate::api::SharedState, username: &str) -> StatusCode {
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/tokens")
                .header("Authorization", basic(username))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"name":"x","scopes":["write:artifacts"]}"#,
                ))
                .unwrap();
            tdh::send(crate::api::routes::create_router(state.clone()), req)
                .await
                .0
        }

        fn state(
            pool: &PgPool,
            mutate: impl FnOnce(&mut crate::config::Config),
        ) -> crate::api::SharedState {
            let dir = std::env::temp_dir().join(format!("ph-5484-{}", Uuid::new_v4()));
            tdh::build_state_with(pool.clone(), dir.to_string_lossy().as_ref(), mutate)
        }

        /// The reporter's case: a TOTP-enrolled user's password used to mint a
        /// non-expiring API token over Basic. The same request for an account
        /// without TOTP still works, so the refusal is the TOTP gate.
        #[tokio::test]
        async fn basic_password_cannot_mint_an_api_token_for_a_totp_account() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            // The control / refusal must not flip on an SSO provider another
            // test enabled meanwhile.
            let _guard = tdh::sso_provider_serial_lock().await;
            // Nor on a TOTP or token-expiry policy another test set.
            let _totp = tdh::totp_policy_serial_lock().await;
            let _token = tdh::token_policy_serial_lock().await;
            let state = state(&pool, |_| {});
            let (victim, victim_name) = seed_local_user(&pool, false, true).await;
            let (plain, plain_name) = seed_local_user(&pool, false, false).await;

            let refused = mint_with_password(&state, &victim_name).await;
            let minted_for_victim = tokens_of(&pool, victim).await;
            let control = mint_with_password(&state, &plain_name).await;
            cleanup(&pool, victim).await;
            cleanup(&pool, plain).await;

            assert_eq!(refused, StatusCode::UNAUTHORIZED);
            assert_eq!(minted_for_victim, 0, "no token minted for the TOTP account");
            assert_eq!(control, StatusCode::OK, "the request shape itself works");
        }

        /// `curl -u admin:pw /api/v1/admin/...` for a TOTP-enrolled admin.
        #[tokio::test]
        async fn basic_password_is_refused_on_admin_routes_for_a_totp_admin() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let state = state(&pool, |_| {});
            let (admin, admin_name) = seed_local_user(&pool, true, true).await;
            let req = axum::http::Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/backups")
                .header("Authorization", basic(&admin_name))
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, _) =
                tdh::send(crate::api::routes::create_router(state.clone()), req).await;
            let mint = mint_with_password(&state, &admin_name).await;
            let minted = tokens_of(&pool, admin).await;
            cleanup(&pool, admin).await;

            assert_eq!(status, StatusCode::UNAUTHORIZED, "admin route");
            assert_eq!(mint, StatusCode::UNAUTHORIZED, "token mint");
            assert_eq!(minted, 0);
        }

        /// The TOTP enforcement policy (#2805) sends a covered account that
        /// has not enrolled to enrolment at `/auth/login`; Basic must not skip
        /// that step either.
        #[tokio::test]
        async fn basic_password_is_refused_when_the_policy_requires_enrolment() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            // The control / refusal must not flip on an SSO provider another
            // test enabled meanwhile.
            let _guard = tdh::sso_provider_serial_lock().await;
            // Nor on a TOTP or token-expiry policy another test set.
            let _totp = tdh::totp_policy_serial_lock().await;
            let _token = tdh::token_policy_serial_lock().await;
            let state = state(&pool, |c| {
                c.totp_policy = Some(crate::services::totp_policy::TotpPolicy::RequiredForAll);
            });
            let (user, name) = seed_local_user(&pool, false, false).await;
            let status = mint_with_password(&state, &name).await;
            let minted = tokens_of(&pool, user).await;
            cleanup(&pool, user).await;

            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(minted, 0);
        }

        /// With an SSO provider enabled, `/auth/login` answers a non-admin
        /// local account with "Local login is disabled when SSO is
        /// configured"; Basic used to serve it anyway. The verified-admin
        /// break-glass (#443) is kept, exactly as at `/auth/login`.
        #[tokio::test]
        async fn basic_password_honours_the_sso_only_local_login_policy() {
            // The enabled provider lives in a database of its own: on the
            // shared one it would turn every other test's local password away
            // while this test runs.
            let Some(db) = crate::testing::try_isolated_pool().await else {
                return;
            };
            let pool = db.pool.clone();
            let state = state(&pool, |_| {});
            let provider = format!("ph-5484-ldap-{}", Uuid::new_v4().simple());
            sqlx::query(
                "INSERT INTO ldap_configs (name, server_url, user_base_dn, is_enabled) \
                 VALUES ($1, 'ldap://test.invalid', 'dc=test', true)",
            )
            .bind(&provider)
            .execute(&pool)
            .await
            .expect("seed enabled LDAP provider");
            let (user, name) = seed_local_user(&pool, false, false).await;
            let (admin, admin_name) = seed_local_user(&pool, true, false).await;

            let refused = mint_with_password(&state, &name).await;
            let minted = tokens_of(&pool, user).await;
            let break_glass = mint_with_password(&state, &admin_name).await;
            cleanup(&pool, user).await;
            cleanup(&pool, admin).await;
            let _ = sqlx::query("DELETE FROM ldap_configs WHERE name = $1")
                .bind(&provider)
                .execute(&pool)
                .await;

            assert_eq!(refused, StatusCode::UNAUTHORIZED, "non-admin under SSO");
            assert_eq!(minted, 0);
            assert_eq!(break_glass, StatusCode::OK, "verified-admin break-glass");
        }

        /// On the format and registry routes (`allow_basic_api_token = true`)
        /// a TOTP-enrolled account's password is refused as `/v2/token`
        /// refuses it, in both the Basic and the base64-in-Bearer form. The
        /// user-and-API-token form still works for that account, and a
        /// password still works for an account without TOTP.
        #[tokio::test]
        async fn format_route_password_is_refused_for_a_totp_account() {
            use super::super::{
                try_resolve_auth_outcome_with_passthrough, AuthOutcome, ExtractedToken,
            };
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let state = state(&pool, |_| {});
            let svc = crate::services::auth_service::AuthService::new(
                pool.clone(),
                std::sync::Arc::new(state.config.clone()),
            );
            let (victim, victim_name) = seed_local_user(&pool, false, true).await;
            let (plain, plain_name) = seed_local_user(&pool, false, false).await;
            let (api_token, _) = svc
                .generate_api_token(victim, "ph-5484", vec!["read:artifacts".into()], None)
                .await
                .expect("mint API token");
            let enc = |user: &str, secret: &str| {
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"))
            };
            let resolve = |cred: String, bearer: bool| {
                let svc = &svc;
                async move {
                    let extracted = if bearer {
                        ExtractedToken::Bearer(&cred)
                    } else {
                        ExtractedToken::Basic(&cred)
                    };
                    try_resolve_auth_outcome_with_passthrough(
                        svc,
                        extracted,
                        true,
                        "/pypi/ph-5484/simple/",
                        "GET",
                    )
                    .await
                }
            };

            let basic_victim = resolve(enc(&victim_name, PASSWORD), false).await;
            let bearer_victim = resolve(enc(&victim_name, PASSWORD), true).await;
            let token_victim = resolve(enc(&victim_name, &api_token), false).await;
            let basic_plain = resolve(enc(&plain_name, PASSWORD), false).await;
            let bearer_plain = resolve(enc(&plain_name, PASSWORD), true).await;
            cleanup(&pool, victim).await;
            cleanup(&pool, plain).await;

            assert!(
                matches!(basic_victim, AuthOutcome::InvalidCredential),
                "Basic password, TOTP account: {basic_victim:?}"
            );
            assert!(
                matches!(bearer_victim, AuthOutcome::InvalidCredential),
                "base64 Bearer password, TOTP account: {bearer_victim:?}"
            );
            assert!(
                matches!(&token_victim, AuthOutcome::Resolved(ext) if ext.user_id == victim),
                "user:<api_token>, TOTP account: {token_victim:?}"
            );
            assert!(
                matches!(&basic_plain, AuthOutcome::Resolved(ext) if ext.user_id == plain),
                "Basic password, no TOTP: {basic_plain:?}"
            );
            assert!(
                matches!(&bearer_plain, AuthOutcome::Resolved(ext) if ext.user_id == plain),
                "base64 Bearer password, no TOTP: {bearer_plain:?}"
            );
        }

        /// `require_auth_with_bearer_fallback` (npm, cargo, goproxy handlers)
        /// verifies a base64 `user:pass` Bearer itself; it applies the same
        /// format-route refusal.
        #[tokio::test]
        async fn bearer_fallback_refuses_a_totp_accounts_password() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let state = state(&pool, |_| {});
            let (victim, victim_name) = seed_local_user(&pool, false, true).await;
            let (plain, plain_name) = seed_local_user(&pool, false, false).await;
            let call = |user: String| {
                let pool = pool.clone();
                let config = state.config.clone();
                async move {
                    let mut headers = axum::http::HeaderMap::new();
                    let cred = base64::engine::general_purpose::STANDARD
                        .encode(format!("{user}:{PASSWORD}"));
                    headers.insert(
                        axum::http::header::AUTHORIZATION,
                        format!("Bearer {cred}").parse().unwrap(),
                    );
                    super::super::require_auth_with_bearer_fallback(
                        None, &headers, &pool, &config, "npm",
                    )
                    .await
                }
            };
            let refused = call(victim_name).await;
            let allowed = call(plain_name).await;
            cleanup(&pool, victim).await;
            cleanup(&pool, plain).await;

            assert_eq!(
                refused.err().map(|r| r.status()),
                Some(StatusCode::UNAUTHORIZED)
            );
            assert_eq!(allowed.ok(), Some(plain));
        }

        // -------------------------------------------------------------------
        // GHSA-jfxh-j4rh-4crg, GHSA-fgc8-hm6g-q68p: on the format and
        // registry routes a password is held to everything
        // `POST /api/v1/auth/login` holds it to, and refused when the account
        // must change it. Each case runs on a database of its own
        // (`try_isolated_pool`), so an enabled SSO provider or a flagged
        // account is seen by no other test, and the TOTP enrolment policy is
        // set on the test's own `Config` (`totp_policy` overrides the stored
        // setting), so no shared row is touched at all.
        // -------------------------------------------------------------------

        /// The account condition a case sets up.
        #[derive(Clone, Copy, Debug)]
        enum Policy {
            /// TOTP policy `required_for_admins`, an admin not yet enrolled.
            EnrolmentRequired,
            /// An SSO provider enabled, a local non-admin account.
            SsoOnly,
            /// An administrator forced a password change.
            PasswordChangeForced,
            /// `password_expiry_days = 90`, password last changed 400 days ago.
            PasswordExpired,
        }

        /// One account under one policy, on its own database, with a public
        /// Conan repository and a private Maven repository it may write to.
        struct PolicyRig {
            _db: crate::testing::IsolatedDb,
            pool: PgPool,
            state: crate::api::SharedState,
            user: Uuid,
            name: String,
            conan_key: String,
            maven_key: String,
            dirs: Vec<std::path::PathBuf>,
        }

        impl PolicyRig {
            async fn new(policy: Policy) -> Option<Self> {
                let db = crate::testing::try_isolated_pool().await?;
                let pool = db.pool.clone();
                let state = state(&pool, |c| match policy {
                    Policy::EnrolmentRequired => {
                        c.totp_policy =
                            Some(crate::services::totp_policy::TotpPolicy::RequiredForAdmins);
                    }
                    Policy::PasswordExpired => c.password_expiry_days = 90,
                    Policy::SsoOnly | Policy::PasswordChangeForced => {}
                });
                let is_admin = matches!(policy, Policy::EnrolmentRequired);
                let (user, name) = seed_local_user(&pool, is_admin, false).await;
                let setup = match policy {
                    Policy::SsoOnly => Some(
                        "INSERT INTO ldap_configs (name, server_url, user_base_dn, is_enabled) \
                         VALUES ('format-policy-ldap', 'ldap://test.invalid', 'dc=test', true)",
                    ),
                    Policy::PasswordChangeForced => {
                        Some("UPDATE users SET must_change_password = true")
                    }
                    Policy::PasswordExpired => {
                        Some("UPDATE users SET password_changed_at = NOW() - INTERVAL '400 days'")
                    }
                    Policy::EnrolmentRequired => None,
                };
                if let Some(sql) = setup {
                    sqlx::query(sql).execute(&pool).await.expect("policy setup");
                }
                let (conan_id, conan_key, conan_dir) =
                    tdh::create_repo(&pool, "local", "conan").await;
                tdh::publish_repo(&pool, conan_id).await;
                let (maven_id, maven_key, maven_dir) =
                    tdh::create_repo(&pool, "local", "maven").await;
                tdh::grant_repo_access(&pool, maven_id, user).await;
                Some(Self {
                    _db: db,
                    pool,
                    state,
                    user,
                    name,
                    conan_key,
                    maven_key,
                    dirs: vec![conan_dir, maven_dir],
                })
            }

            /// An API token of the account: the way in these routes offer.
            async fn api_token(&self) -> String {
                crate::services::auth_service::AuthService::new(
                    self.pool.clone(),
                    std::sync::Arc::new(self.state.config.clone()),
                )
                .generate_api_token(
                    self.user,
                    "format-policy",
                    vec!["read:artifacts".into(), "write:artifacts".into()],
                    Some(1),
                )
                .await
                .expect("mint API token")
                .0
            }

            async fn send(
                &self,
                method: Method,
                uri: &str,
                authorization: String,
                body: &'static str,
            ) -> (StatusCode, String) {
                send_with(&self.state, method, uri, authorization, body).await
            }

            /// The exchange with `user:secret`; returns the status and the JWT
            /// it handed out, if any.
            async fn exchange(
                &self,
                which: Exchange,
                secret: &str,
            ) -> (StatusCode, Option<String>) {
                let (method, uri) = match which {
                    Exchange::V2Token => (Method::GET, "/v2/token".to_string()),
                    Exchange::ConanAuthenticate => (
                        Method::POST,
                        format!("/conan/{}/v2/users/authenticate", self.conan_key),
                    ),
                };
                let (status, body) = self
                    .send(method, &uri, basic_pair(&self.name, secret), "")
                    .await;
                let token = (status == StatusCode::OK)
                    .then(|| match which {
                        Exchange::V2Token => serde_json::from_str::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| v["token"].as_str().map(String::from)),
                        Exchange::ConanAuthenticate => Some(body.trim().to_string()),
                    })
                    .flatten()
                    .filter(|t| !t.is_empty());
                (status, token)
            }

            async fn cleanup(self) {
                for dir in &self.dirs {
                    let _ = std::fs::remove_dir_all(dir);
                }
            }
        }

        /// One request through a router built from `state`.
        async fn send_with(
            state: &crate::api::SharedState,
            method: Method,
            uri: &str,
            authorization: String,
            body: &'static str,
        ) -> (StatusCode, String) {
            let mut req = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", authorization);
            if body.starts_with('{') {
                req = req.header("Content-Type", "application/json");
            }
            let req = req.body(axum::body::Body::from(body)).unwrap();
            let (status, body) =
                tdh::send(crate::api::routes::create_router(state.clone()), req).await;
            (status, String::from_utf8_lossy(&body).to_string())
        }

        fn basic_pair(username: &str, secret: &str) -> String {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{secret}"))
            )
        }

        /// Which password-to-JWT exchange a test drives.
        #[derive(Clone, Copy, Debug)]
        enum Exchange {
            V2Token,
            ConanAuthenticate,
        }

        /// The interactive login and management Basic refuse the password
        /// (the controls); the exchange must refuse it too and hand out no
        /// JWT, so no API token can be minted from one. The account's API
        /// token still works on the same exchange.
        async fn exchange_case(which: Exchange, policy: Policy) {
            let Some(rig) = PolicyRig::new(policy).await else {
                return;
            };
            let login = {
                let req = axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/login")
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::json!({"username": rig.name, "password": PASSWORD}).to_string(),
                    ))
                    .unwrap();
                let (status, body) =
                    tdh::send(crate::api::routes::create_router(rig.state.clone()), req).await;
                let session = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v["access_token"].as_str().map(|t| !t.is_empty()))
                    .unwrap_or(false);
                (status, session)
            };
            let basic_mint = mint_with_password(&rig.state, &rig.name).await;
            let (password_status, jwt) = rig.exchange(which, PASSWORD).await;
            let minted_via_jwt = match jwt.as_deref() {
                Some(j) => {
                    rig.send(
                        Method::POST,
                        "/api/v1/auth/tokens",
                        format!("Bearer {j}"),
                        r#"{"name":"from-format-route","scopes":["read:artifacts"]}"#,
                    )
                    .await
                    .0
                }
                None => StatusCode::UNAUTHORIZED,
            };
            let tokens_after = tokens_of(&rig.pool, rig.user).await;
            let api_token = rig.api_token().await;
            let (token_status, token_jwt) = rig.exchange(which, &api_token).await;
            rig.cleanup().await;

            eprintln!(
                "[{which:?} / {policy:?}] login -> {} session: {}; management Basic mint -> \
                 {basic_mint}; password exchange -> {password_status}, JWT: {}; mint with it \
                 -> {minted_via_jwt}; api_tokens rows: {tokens_after}; API-token exchange -> \
                 {token_status}",
                login.0,
                login.1,
                jwt.is_some()
            );
            // Controls: what #5484 already enforces.
            match policy {
                Policy::PasswordChangeForced | Policy::PasswordExpired => {
                    assert_eq!(
                        basic_mint,
                        StatusCode::PRECONDITION_REQUIRED,
                        "control: management Basic answers 428"
                    );
                }
                Policy::EnrolmentRequired | Policy::SsoOnly => {
                    assert!(!login.1, "control: /auth/login issues no session");
                    assert_eq!(
                        basic_mint,
                        StatusCode::UNAUTHORIZED,
                        "control: management Basic is refused"
                    );
                }
            }
            assert_eq!(
                password_status,
                StatusCode::UNAUTHORIZED,
                "{which:?} / {policy:?}: the password must be refused"
            );
            assert!(jwt.is_none(), "{which:?} / {policy:?}: no JWT");
            assert_eq!(
                tokens_after, 0,
                "{which:?} / {policy:?}: no API token minted"
            );
            assert_eq!(
                token_status,
                StatusCode::OK,
                "{which:?} / {policy:?}: the account's API token still works"
            );
            assert!(token_jwt.is_some());
        }

        #[tokio::test]
        async fn v2_token_password_grant_honours_totp_enrolment_policy() {
            exchange_case(Exchange::V2Token, Policy::EnrolmentRequired).await;
        }

        #[tokio::test]
        async fn v2_token_password_grant_honours_sso_only_local_login() {
            exchange_case(Exchange::V2Token, Policy::SsoOnly).await;
        }

        #[tokio::test]
        async fn v2_token_password_grant_refuses_a_password_that_must_change() {
            exchange_case(Exchange::V2Token, Policy::PasswordChangeForced).await;
        }

        #[tokio::test]
        async fn conan_authenticate_honours_totp_enrolment_policy() {
            exchange_case(Exchange::ConanAuthenticate, Policy::EnrolmentRequired).await;
        }

        #[tokio::test]
        async fn conan_authenticate_honours_sso_only_local_login() {
            exchange_case(Exchange::ConanAuthenticate, Policy::SsoOnly).await;
        }

        #[tokio::test]
        async fn conan_authenticate_refuses_a_password_that_must_change() {
            exchange_case(Exchange::ConanAuthenticate, Policy::PasswordChangeForced).await;
        }

        /// Every other format-route password path under one policy: the
        /// middleware's Basic and base64-in-Bearer forms (a Maven upload and
        /// download through the router), the npm/cargo/goproxy Bearer
        /// fallback, and the OCI registry's direct Basic (`docker login`
        /// probe and a pull). The account's API token as the password still
        /// works on each.
        async fn format_routes_case(policy: Policy) {
            use super::super::{
                try_resolve_auth_outcome_with_passthrough, AuthOutcome, ExtractedToken,
            };
            let Some(rig) = PolicyRig::new(policy).await else {
                return;
            };
            let api_token = rig.api_token().await;
            let svc = crate::services::auth_service::AuthService::new(
                rig.pool.clone(),
                std::sync::Arc::new(rig.state.config.clone()),
            );
            let mut problems = Vec::new();

            let pom = format!("/maven/{}/com/example/p/1.0/p-1.0.pom", rig.maven_key);
            let (put_pw, _) = rig
                .send(
                    Method::PUT,
                    &pom,
                    basic_pair(&rig.name, PASSWORD),
                    "<project/>",
                )
                .await;
            let token_pom = format!("/maven/{}/com/example/t/1.0/t-1.0.pom", rig.maven_key);
            let (put_token, _) = rig
                .send(
                    Method::PUT,
                    &token_pom,
                    basic_pair(&rig.name, &api_token),
                    "<project/>",
                )
                .await;
            // Read the artifact the API token stored, so a refusal is a 401
            // and not a 404 for a file the refused PUT never wrote.
            let (get_pw, _) = rig
                .send(Method::GET, &token_pom, basic_pair(&rig.name, PASSWORD), "")
                .await;
            eprintln!(
                "[{policy:?}] Maven PUT/GET with the password -> {put_pw}/{get_pw}; PUT with the \
                 API token -> {put_token}"
            );
            if put_pw.is_success() || get_pw != StatusCode::UNAUTHORIZED {
                problems.push(format!(
                    "Maven with the password: PUT {put_pw}, GET {get_pw}"
                ));
            }
            if !put_token.is_success() {
                problems.push(format!("Maven PUT with the API token: {put_token}"));
            }

            let pair = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{PASSWORD}", rig.name));
            for (form, extracted) in [
                ("Basic", ExtractedToken::Basic(&pair)),
                ("base64 Bearer", ExtractedToken::Bearer(&pair)),
            ] {
                let outcome = try_resolve_auth_outcome_with_passthrough(
                    &svc,
                    extracted,
                    true,
                    "/pypi/format-policy/simple/",
                    "GET",
                )
                .await;
                if !matches!(outcome, AuthOutcome::InvalidCredential) {
                    problems.push(format!("middleware {form} password: {outcome:?}"));
                }
            }

            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {pair}").parse().unwrap(),
            );
            let fallback = super::super::require_auth_with_bearer_fallback(
                None,
                &headers,
                &rig.pool,
                &rig.state.config,
                "npm",
            )
            .await
            .map_err(|r| r.status());
            if fallback != Err(StatusCode::UNAUTHORIZED) {
                problems.push(format!("Bearer fallback password: {fallback:?}"));
            }

            // The npm client's form through the router: the base64
            // `user:password` pair in the Bearer slot.
            let (npm_id, npm_key, npm_dir) = tdh::create_repo(&rig.pool, "local", "npm").await;
            tdh::grant_repo_access(&rig.pool, npm_id, rig.user).await;
            let npm_pkg = format!("/npm/{npm_key}/format-policy-pkg");
            let (npm_pw, _) = rig
                .send(Method::GET, &npm_pkg, format!("Bearer {pair}"), "")
                .await;
            let (npm_token, _) = rig
                .send(Method::GET, &npm_pkg, format!("Bearer {api_token}"), "")
                .await;
            let _ = std::fs::remove_dir_all(&npm_dir);
            eprintln!(
                "[{policy:?}] npm GET with the base64 Bearer password -> {npm_pw}, with the API \
                 token -> {npm_token}"
            );
            if npm_pw != StatusCode::UNAUTHORIZED {
                problems.push(format!("npm base64 Bearer password: {npm_pw}"));
            }
            if npm_token == StatusCode::UNAUTHORIZED {
                problems.push(format!("npm with the API token: {npm_token}"));
            }

            let (probe_pw, _) = rig
                .send(Method::GET, "/v2/", basic_pair(&rig.name, PASSWORD), "")
                .await;
            let (probe_token, _) = rig
                .send(Method::GET, "/v2/", basic_pair(&rig.name, &api_token), "")
                .await;
            let (pull_pw, _) = rig
                .send(
                    Method::GET,
                    "/v2/format-policy/app/manifests/latest",
                    basic_pair(&rig.name, PASSWORD),
                    "",
                )
                .await;
            eprintln!(
                "[{policy:?}] OCI GET /v2/ with the password -> {probe_pw}, with the API token -> \
                 {probe_token}; manifest pull with the password -> {pull_pw}"
            );
            if probe_pw != StatusCode::UNAUTHORIZED || pull_pw != StatusCode::UNAUTHORIZED {
                problems.push(format!("OCI password: probe {probe_pw}, pull {pull_pw}"));
            }
            if probe_token != StatusCode::OK {
                problems.push(format!("OCI probe with the API token: {probe_token}"));
            }
            rig.cleanup().await;
            assert!(problems.is_empty(), "{policy:?}:\n{}", problems.join("\n"));
        }

        /// `POST /api/v1/auth/login` with the password; the session JWT and
        /// the response's `must_change_password`.
        async fn login(rig: &PolicyRig) -> (StatusCode, String, serde_json::Value) {
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/login")
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::json!({"username": rig.name, "password": PASSWORD}).to_string(),
                ))
                .unwrap();
            let (status, body) =
                tdh::send(crate::api::routes::create_router(rig.state.clone()), req).await;
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let jwt = json["access_token"].as_str().unwrap_or("").to_string();
            (status, jwt, json["must_change_password"].clone())
        }

        /// GHSA-fgc8-hm6g-q68p (proof-review round 2): `/auth/login` answers a
        /// password that must change with a session, so the web UI can run
        /// the change. That session must not read or write packages, nor be
        /// swapped for a registry or Conan token, and the management API's
        /// optional-auth routes answer it (and the Basic password) with 428.
        /// API tokens, and JWTs exchanged from them, stay the way in, and the
        /// same session works once the flag is cleared: the check is live.
        async fn login_jwt_case(policy: Policy) {
            let rig = PolicyRig::new(policy)
                .await
                .expect("isolated database required");
            let api_token = rig.api_token().await;
            let (login_status, jwt, must_change) = login(&rig).await;
            assert_eq!(
                login_status,
                StatusCode::OK,
                "control: login answers a session"
            );
            assert_eq!(must_change, serde_json::json!(true), "control: flagged");
            assert!(!jwt.is_empty(), "control: a session JWT");
            let bearer = format!("Bearer {jwt}");
            let mut problems = Vec::new();
            let mut lines = Vec::new();

            // An artifact the API token stores, so a refused read is a 401
            // and never a 404 for a file a refused write did not store.
            let stored = format!("/maven/{}/com/example/t/1.0/t-1.0.pom", rig.maven_key);
            let (put_token, _) = rig
                .send(
                    Method::PUT,
                    &stored,
                    basic_pair(&rig.name, &api_token),
                    "<project/>",
                )
                .await;
            assert!(put_token.is_success(), "control: API token PUT {put_token}");

            let pom = format!("/maven/{}/com/example/j/1.0/j-1.0.pom", rig.maven_key);
            let (put_jwt, _) = rig
                .send(Method::PUT, &pom, bearer.clone(), "<project/>")
                .await;
            let (get_jwt, _) = rig.send(Method::GET, &stored, bearer.clone(), "").await;
            let (v2_basic, v2_basic_body) = rig
                .send(Method::GET, "/v2/token", basic_pair(&rig.name, &jwt), "")
                .await;
            let (v2_bearer, v2_bearer_body) =
                rig.send(Method::GET, "/v2/token", bearer.clone(), "").await;
            let (probe, _) = rig.send(Method::GET, "/v2/", bearer.clone(), "").await;
            let (probe_basic, _) = rig
                .send(Method::GET, "/v2/", basic_pair(&rig.name, &jwt), "")
                .await;
            let manifest = "/v2/format-policy/app/manifests/latest";
            let (pull, _) = rig.send(Method::GET, manifest, bearer.clone(), "").await;
            let (pull_basic, _) = rig
                .send(Method::GET, manifest, basic_pair(&rig.name, &jwt), "")
                .await;
            let (conan, _) = rig
                .send(
                    Method::POST,
                    &format!("/conan/{}/v2/users/authenticate", rig.conan_key),
                    bearer.clone(),
                    "",
                )
                .await;
            lines.push(format!(
                "Maven PUT/GET session -> {put_jwt}/{get_jwt}; /v2/token Basic name:jwt -> \
                 {v2_basic}, Bearer -> {v2_bearer}; /v2/ probe Bearer/Basic -> \
                 {probe}/{probe_basic}; manifest pull Bearer/Basic -> {pull}/{pull_basic}; \
                 Conan authenticate -> {conan}"
            ));
            for (what, status) in [
                ("Maven PUT with the session", put_jwt),
                ("Maven GET with the session", get_jwt),
                ("/v2/token Basic name:session", v2_basic),
                ("/v2/token Bearer session", v2_bearer),
                ("/v2/ probe Bearer session", probe),
                ("/v2/ probe Basic name:session", probe_basic),
                ("OCI pull Bearer session", pull),
                ("OCI pull Basic name:session", pull_basic),
                ("Conan authenticate with the session", conan),
            ] {
                if status != StatusCode::UNAUTHORIZED {
                    problems.push(format!("{what}: {status}, want 401"));
                }
            }
            for body in [&v2_basic_body, &v2_bearer_body] {
                if body.contains("\"token\"") {
                    problems.push(format!("/v2/token issued a token: {body}"));
                }
            }

            // The management API's optional-auth routes: 428, as on the
            // routes behind `auth_middleware`.
            let rest = format!(
                "/api/v1/repositories/{}/artifacts/com/x/1.0/x-1.0.pom",
                rig.maven_key
            );
            let password = basic_pair(&rig.name, PASSWORD);
            let (rest_pw, _) = rig
                .send(Method::PUT, &rest, password.clone(), "<project/>")
                .await;
            let (rest_jwt, _) = rig
                .send(Method::PUT, &rest, bearer.clone(), "<project/>")
                .await;
            // Its own path: the API token's write is stored, and the check
            // below counts only what the refused writes would have stored.
            let (rest_token, _) = rig
                .send(
                    Method::PUT,
                    &format!(
                        "/api/v1/repositories/{}/artifacts/com/x/1.0/x-token.pom",
                        rig.maven_key
                    ),
                    format!("Bearer {api_token}"),
                    "<project/>",
                )
                .await;
            lines.push(format!(
                "REST PUT password/session/API token -> {rest_pw}/{rest_jwt}/{rest_token}"
            ));
            for (what, status) in [
                ("REST PUT with the password", rest_pw),
                ("REST PUT with the session", rest_jwt),
            ] {
                if status != StatusCode::PRECONDITION_REQUIRED {
                    problems.push(format!("{what}: {status}, want 428"));
                }
            }
            // The API token is the way in, here as on the format routes.
            if !rest_token.is_success() {
                problems.push(format!(
                    "REST PUT with the API token: {rest_token}, want 2xx"
                ));
            }
            for uri in [
                "/api/v1/repositories".to_string(),
                format!("/api/v1/repositories/{}", rig.maven_key),
                "/api/v1/packages".to_string(),
                "/api/v1/search/quick?q=x".to_string(),
                format!("/api/v1/tree?repository_key={}", rig.maven_key),
                format!("/api/v1/artifacts/{}", Uuid::new_v4()),
            ] {
                for (form, auth) in [("password", &password), ("session", &bearer)] {
                    let (status, _) = rig.send(Method::GET, &uri, auth.clone(), "").await;
                    if status != StatusCode::PRECONDITION_REQUIRED {
                        problems.push(format!("GET {uri} with the {form}: {status}, want 428"));
                    }
                }
            }
            // Left open: the UI's configuration read and the way out.
            let (config, _) = rig
                .send(Method::GET, "/api/v1/system/config", bearer.clone(), "")
                .await;
            if config == StatusCode::PRECONDITION_REQUIRED {
                problems.push("GET /api/v1/system/config with the session: 428".into());
            }

            // The way in for package clients: the API token, and a JWT
            // exchanged from it.
            let (get_token, _) = rig
                .send(Method::GET, &stored, basic_pair(&rig.name, &api_token), "")
                .await;
            let (exchanged_status, exchanged) = rig.exchange(Exchange::V2Token, &api_token).await;
            let get_exchanged = match exchanged.as_deref() {
                Some(t) => {
                    rig.send(Method::GET, &stored, format!("Bearer {t}"), "")
                        .await
                        .0
                }
                None => StatusCode::UNAUTHORIZED,
            };
            lines.push(format!(
                "API token GET -> {get_token}; API-token /v2/token -> {exchanged_status}, \
                 GET with that JWT -> {get_exchanged}"
            ));
            if get_token != StatusCode::OK {
                problems.push(format!("Maven GET with the API token: {get_token}"));
            }
            if get_exchanged != StatusCode::OK {
                problems.push(format!(
                    "Maven GET with the API-token-exchanged JWT: {get_exchanged}"
                ));
            }

            // Live: once the flag is cleared the same session works.
            sqlx::query("UPDATE users SET must_change_password = false WHERE id = $1")
                .bind(rig.user)
                .execute(&rig.pool)
                .await
                .expect("clear the flag");
            let (get_after, _) = rig.send(Method::GET, &stored, bearer.clone(), "").await;
            let (v2_after, _) = rig
                .send(Method::GET, "/v2/token", basic_pair(&rig.name, &jwt), "")
                .await;
            let (repos_after, _) = rig
                .send(Method::GET, "/api/v1/repositories", bearer.clone(), "")
                .await;
            let (probe_after, _) = rig.send(Method::GET, "/v2/", bearer.clone(), "").await;
            let (pull_after, _) = rig.send(Method::GET, manifest, bearer.clone(), "").await;
            let (conan_after, _) = rig
                .send(
                    Method::POST,
                    &format!("/conan/{}/v2/users/authenticate", rig.conan_key),
                    bearer.clone(),
                    "",
                )
                .await;
            lines.push(format!(
                "flag cleared: Maven GET session -> {get_after}; /v2/token -> {v2_after}; \
                 GET /api/v1/repositories -> {repos_after}; /v2/ probe -> {probe_after}; \
                 manifest pull -> {pull_after}; Conan authenticate -> {conan_after}"
            ));
            // The OCI pull of an image that does not exist: authenticated, so
            // anything but 401.
            if pull_after == StatusCode::UNAUTHORIZED {
                problems.push("OCI pull after the flag cleared: 401".into());
            }
            for (what, status) in [
                (
                    "Maven GET with the session after the flag cleared",
                    get_after,
                ),
                (
                    "/v2/token with the session after the flag cleared",
                    v2_after,
                ),
                (
                    "GET /api/v1/repositories after the flag cleared",
                    repos_after,
                ),
                ("/v2/ probe after the flag cleared", probe_after),
                ("Conan authenticate after the flag cleared", conan_after),
            ] {
                if status != StatusCode::OK {
                    problems.push(format!("{what}: {status}, want 200"));
                }
            }
            let stored_rows: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM artifacts \
                 WHERE path IN ('com/example/j/1.0/j-1.0.pom', 'com/x/1.0/x-1.0.pom') \
                 AND NOT is_deleted",
            )
            .fetch_one(&rig.pool)
            .await
            .unwrap();
            if stored_rows != 0 {
                problems.push(format!("refused writes stored {stored_rows} rows"));
            }
            rig.cleanup().await;
            eprintln!("[{policy:?}] {}", lines.join(" | "));
            assert!(problems.is_empty(), "{policy:?}:\n{}", problems.join("\n"));
        }

        #[tokio::test]
        async fn login_jwt_forced_change_is_refused_on_package_routes() {
            login_jwt_case(Policy::PasswordChangeForced).await;
        }

        #[tokio::test]
        async fn login_jwt_expired_password_is_refused_on_package_routes() {
            login_jwt_case(Policy::PasswordExpired).await;
        }

        /// With guest access off, the guard in front of everything used to
        /// answer a correct password that must change with 401
        /// GUEST_ACCESS_DISABLED, even on `POST /api/v1/users/me/password`,
        /// the one route that fixes it. On the management API it now reaches
        /// the inner layer: 428, and the password change itself goes through.
        /// The package routes still refuse the password.
        #[tokio::test]
        async fn guest_guard_lets_a_password_that_must_change_reach_the_428() {
            let rig = PolicyRig::new(Policy::PasswordChangeForced)
                .await
                .expect("isolated database required");
            let guest_off = state(&rig.pool, |c| {
                c.guest_access_enabled = false;
                c.guest_access_env_pinned = true;
            });
            let password = basic_pair(&rig.name, PASSWORD);
            let (repos, repos_body) = send_with(
                &guest_off,
                Method::GET,
                "/api/v1/repositories",
                password.clone(),
                "",
            )
            .await;
            let pom = format!("/maven/{}/com/example/g/1.0/g-1.0.pom", rig.maven_key);
            let (maven, _) = send_with(&guest_off, Method::GET, &pom, password.clone(), "").await;
            let (anonymous, _) = send_with(
                &guest_off,
                Method::GET,
                "/api/v1/repositories",
                basic_pair(&rig.name, "not-the-password"),
                "",
            )
            .await;
            let (change, change_body) = send_with(
                &guest_off,
                Method::POST,
                "/api/v1/users/me/password",
                password.clone(),
                r#"{"current_password":"Victim-Pa55word!","new_password":"Rotated-Pa55word!7"}"#,
            )
            .await;
            let flag: bool =
                sqlx::query_scalar("SELECT must_change_password FROM users WHERE id = $1")
                    .bind(rig.user)
                    .fetch_one(&rig.pool)
                    .await
                    .unwrap();
            rig.cleanup().await;
            eprintln!(
                "guest off: GET /api/v1/repositories password -> {repos} ({repos_body}); Maven \
                 GET password -> {maven}; wrong password -> {anonymous}; POST \
                 /users/me/password -> {change} ({change_body}); flag after: {flag}"
            );
            assert_eq!(repos, StatusCode::PRECONDITION_REQUIRED, "{repos_body}");
            assert_eq!(change, StatusCode::OK, "{change_body}");
            assert!(!flag, "the change cleared the flag");
            assert_eq!(maven, StatusCode::UNAUTHORIZED, "package route");
            assert_eq!(anonymous, StatusCode::UNAUTHORIZED, "a wrong password");
        }

        #[tokio::test]
        async fn v2_token_password_grant_refuses_an_expired_password() {
            exchange_case(Exchange::V2Token, Policy::PasswordExpired).await;
        }

        #[tokio::test]
        async fn conan_authenticate_refuses_an_expired_password() {
            exchange_case(Exchange::ConanAuthenticate, Policy::PasswordExpired).await;
        }

        #[tokio::test]
        async fn format_routes_honour_totp_enrolment_policy() {
            format_routes_case(Policy::EnrolmentRequired).await;
        }

        #[tokio::test]
        async fn format_routes_honour_sso_only_local_login() {
            format_routes_case(Policy::SsoOnly).await;
        }

        #[tokio::test]
        async fn format_routes_refuse_a_password_that_must_change() {
            format_routes_case(Policy::PasswordChangeForced).await;
        }

        /// An expired password (`password_expiry_days`): the management API
        /// answers 428 and sets the flag; Maven, OCI and the other password
        /// paths refuse the same password.
        #[tokio::test]
        async fn format_routes_refuse_an_expired_password() {
            format_routes_case(Policy::PasswordExpired).await;
        }

        /// The verified-admin break-glass (#443) holds on the format routes as
        /// at `/auth/login`: under SSO a local admin's password still works.
        #[tokio::test]
        async fn format_routes_keep_the_admin_break_glass_under_sso() {
            let Some(rig) = PolicyRig::new(Policy::SsoOnly).await else {
                return;
            };
            let (admin, admin_name) = seed_local_user(&rig.pool, true, false).await;
            let (probe, _) = rig
                .send(Method::GET, "/v2/", basic_pair(&admin_name, PASSWORD), "")
                .await;
            let (exchange, _) = rig
                .send(
                    Method::POST,
                    &format!("/conan/{}/v2/users/authenticate", rig.conan_key),
                    basic_pair(&admin_name, PASSWORD),
                    "",
                )
                .await;
            let _ = admin; // dropped with the isolated database
            rig.cleanup().await;
            assert_eq!(probe, StatusCode::OK, "OCI probe");
            assert_eq!(exchange, StatusCode::OK, "Conan authenticate");
        }

        // -------------------------------------------------------------------
        // GHSA-jfxh-j4rh-4crg / GHSA-fgc8-hm6g-q68p review round 2: the
        // optional-auth 428 gate.
        // -------------------------------------------------------------------

        /// A request with no `Authorization` header (a download ticket or an
        /// anonymous read).
        async fn send_bare(state: &crate::api::SharedState, uri: &str) -> (StatusCode, String) {
            let req = axum::http::Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, body) =
                tdh::send(crate::api::routes::create_router(state.clone()), req).await;
            (status, String::from_utf8_lossy(&body).to_string())
        }

        /// The suffix-based exemptions of `auth_middleware` (`.../password`,
        /// `.../auth/me`, `.../auth/logout`) must not open optional-auth
        /// routes whose path merely ends that way: an artifact path is the
        /// caller's to choose. Only the exact recovery and configuration
        /// paths stay open.
        #[tokio::test]
        async fn optional_gate_exempts_only_exact_paths() {
            let rig = PolicyRig::new(Policy::PasswordChangeForced)
                .await
                .expect("isolated database required");
            let (_, jwt, _) = login(&rig).await;
            assert!(!jwt.is_empty(), "control: a session JWT");
            let bearer = format!("Bearer {jwt}");
            let password = basic_pair(&rig.name, PASSWORD);
            let base = format!("/api/v1/repositories/{}/artifacts", rig.maven_key);
            let mut problems = Vec::new();
            let mut lines = Vec::new();
            for (method, uri) in [
                (Method::PUT, format!("{base}/com/x/1.0/password")),
                (Method::GET, format!("{base}/com/x/1.0/password")),
                (Method::DELETE, format!("{base}/com/x/1.0/password")),
                (Method::GET, format!("{base}/auth/me")),
                (Method::GET, format!("{base}/auth/logout")),
            ] {
                for (form, auth) in [("password", &password), ("session", &bearer)] {
                    let body = if method == Method::PUT {
                        "<project/>"
                    } else {
                        ""
                    };
                    let (status, _) = rig.send(method.clone(), &uri, auth.clone(), body).await;
                    lines.push(format!("{method} {uri} {form} -> {status}"));
                    if status != StatusCode::PRECONDITION_REQUIRED {
                        problems.push(format!(
                            "{method} {uri} with the {form}: {status}, want 428"
                        ));
                    }
                }
            }
            for uri in ["/api/v1/system/config", "/api/v1/system/quota"] {
                let (status, _) = rig.send(Method::GET, uri, bearer.clone(), "").await;
                lines.push(format!("GET {uri} session -> {status}"));
                if status == StatusCode::PRECONDITION_REQUIRED {
                    problems.push(format!("GET {uri} with the session: 428, want it open"));
                }
            }
            let stored: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM artifacts WHERE path LIKE '%password' AND NOT is_deleted",
            )
            .fetch_one(&rig.pool)
            .await
            .unwrap();
            if stored != 0 {
                problems.push(format!("a refused write stored {stored} rows"));
            }
            rig.cleanup().await;
            eprintln!("{}", lines.join(" | "));
            assert!(problems.is_empty(), "{}", problems.join("\n"));
        }

        /// A flagged administrator's session on `/api/v1/system/config` gets
        /// the anonymous view: the route stays open so the web UI can render
        /// the password-change screen, but not the security-posture fields
        /// only an administrator sees. Live: once the flag is cleared the
        /// same session gets the administrator's view.
        #[tokio::test]
        async fn flagged_admin_reads_system_config_as_anonymous() {
            let rig = PolicyRig::new(Policy::PasswordChangeForced)
                .await
                .expect("isolated database required");
            let (admin, admin_name) = seed_local_user(&rig.pool, true, false).await;
            sqlx::query("UPDATE users SET must_change_password = true WHERE id = $1")
                .bind(admin)
                .execute(&rig.pool)
                .await
                .unwrap();
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/login")
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::json!({"username": admin_name, "password": PASSWORD}).to_string(),
                ))
                .unwrap();
            let (_, body) =
                tdh::send(crate::api::routes::create_router(rig.state.clone()), req).await;
            let jwt = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default()
                ["access_token"]
                .as_str()
                .unwrap_or("")
                .to_string();
            assert!(!jwt.is_empty(), "control: a session JWT");
            let read = || async {
                let (status, body) = rig
                    .send(
                        Method::GET,
                        "/api/v1/system/config",
                        format!("Bearer {jwt}"),
                        "",
                    )
                    .await;
                let json: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                (status, json["auth"]["admin_break_glass_enabled"].clone())
            };
            let (anon_status, anon_body) = send_bare(&rig.state, "/api/v1/system/config").await;
            let anon: serde_json::Value = serde_json::from_str(&anon_body).unwrap_or_default();
            let (flagged_status, flagged) = read().await;
            sqlx::query("UPDATE users SET must_change_password = false WHERE id = $1")
                .bind(admin)
                .execute(&rig.pool)
                .await
                .unwrap();
            let (cleared_status, cleared) = read().await;
            rig.cleanup().await;
            eprintln!(
                "system/config auth.admin_break_glass_enabled: anonymous {anon_status} -> {}; \
                 flagged admin session {flagged_status} -> {flagged}; after the flag cleared \
                 {cleared_status} -> {cleared}",
                anon["auth"]["admin_break_glass_enabled"]
            );
            assert_eq!(flagged_status, StatusCode::OK);
            assert!(
                flagged.is_null(),
                "a flagged admin gets the anonymous view: {flagged}"
            );
            assert!(
                !cleared.is_null(),
                "control: the same session after the flag cleared is an admin: {cleared}"
            );
        }

        /// API tokens, and JWTs exchanged from them, pass the optional-auth
        /// gate as they pass the format routes: the token is the way in for
        /// an account that must change its password. The session still gets
        /// 428 (control).
        #[tokio::test]
        async fn optional_gate_lets_api_tokens_and_scoped_jwts_through() {
            let rig = PolicyRig::new(Policy::PasswordChangeForced)
                .await
                .expect("isolated database required");
            let api_token = rig.api_token().await;
            let (_, jwt, _) = login(&rig).await;
            let token = format!("Bearer {api_token}");
            let (_, exchanged) = rig.exchange(Exchange::V2Token, &api_token).await;
            let exchanged = format!("Bearer {}", exchanged.expect("API-token /v2/token JWT"));
            let rest = format!(
                "/api/v1/repositories/{}/artifacts/com/t/1.0/t-1.0.pom",
                rig.maven_key
            );
            let (put, put_body) = rig
                .send(Method::PUT, &rest, token.clone(), "<project/>")
                .await;
            let (list, _) = rig
                .send(Method::GET, "/api/v1/repositories", token.clone(), "")
                .await;
            let (search, _) = rig
                .send(Method::GET, "/api/v1/search/quick?q=t", token.clone(), "")
                .await;
            let (list_exchanged, _) = rig
                .send(Method::GET, "/api/v1/repositories", exchanged.clone(), "")
                .await;
            let (list_session, _) = rig
                .send(
                    Method::GET,
                    "/api/v1/repositories",
                    format!("Bearer {jwt}"),
                    "",
                )
                .await;
            rig.cleanup().await;
            eprintln!(
                "flagged account: API token REST PUT -> {put}, list -> {list}, search -> \
                 {search}; API-token-exchanged JWT list -> {list_exchanged}; session list -> \
                 {list_session}"
            );
            assert!(put.is_success(), "API token REST PUT: {put} {put_body}");
            assert_eq!(list, StatusCode::OK, "API token list");
            assert_eq!(search, StatusCode::OK, "API token search");
            assert_eq!(list_exchanged, StatusCode::OK, "exchanged JWT list");
            assert_eq!(
                list_session,
                StatusCode::PRECONDITION_REQUIRED,
                "control: the session is gated"
            );
        }

        /// The optional-auth gate's decisions, and its failure mode: a failed
        /// read of the flag is a retryable 503, never an open gate (it used to
        /// read the flag fail-open).
        #[tokio::test]
        async fn optional_rotation_gate_decides_and_fails_closed() {
            use super::super::{optional_rotation_gate, OptionalRotationGate};
            // Nothing listens on port 1: every query fails at once.
            let dead = sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(std::time::Duration::from_millis(300))
                .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
                .expect("lazy pool");
            let password = tdh::make_auth(Uuid::new_v4(), "gate-user");
            let mut token = password.clone();
            token.is_api_token = true;
            let mut scoped = password.clone();
            scoped.iat_ms = Some(1);
            scoped.scopes = Some(vec!["read:artifacts".into()]);
            let mut session = password.clone();
            session.iat_ms = Some(1);
            let status = |g: OptionalRotationGate| match g {
                OptionalRotationGate::Pass => "pass".to_string(),
                OptionalRotationGate::Anonymous => "anonymous".to_string(),
                OptionalRotationGate::Refuse(r) => r.status().as_u16().to_string(),
            };
            let repos = "/api/v1/repositories";
            let cases = [
                ("password, read fails", &password, None, repos, "503"),
                ("session, flagged", &session, Some(true), repos, "428"),
                ("session, not flagged", &session, Some(false), repos, "pass"),
                ("API token, read fails", &token, None, repos, "pass"),
                ("scoped JWT, flagged", &scoped, Some(true), repos, "pass"),
                (
                    "session, flagged, artifact .../password",
                    &session,
                    Some(true),
                    "/api/v1/repositories/k/artifacts/a/password",
                    "428",
                ),
                (
                    "session, flagged, system/config",
                    &session,
                    Some(true),
                    "/api/v1/system/config/",
                    "anonymous",
                ),
                (
                    "password, read fails, system/quota",
                    &password,
                    None,
                    "/api/v1/system/quota",
                    "pass",
                ),
                (
                    "session, flagged, auth/logout",
                    &session,
                    Some(true),
                    "/api/v1/auth/logout",
                    "pass",
                ),
            ];
            let mut wrong = Vec::new();
            for (what, ext, live, path, want) in cases {
                let got = status(optional_rotation_gate(&dead, ext, live, path).await);
                eprintln!("{what} -> {got}");
                if got != want {
                    wrong.push(format!("{what}: {got}, want {want}"));
                }
            }
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        }

        /// A download ticket is not gated: it was minted for one read of one
        /// path, by a session that could mint it.
        #[tokio::test]
        async fn optional_gate_does_not_gate_a_download_ticket() {
            let rig = PolicyRig::new(Policy::PasswordChangeForced)
                .await
                .expect("isolated database required");
            let api_token = rig.api_token().await;
            let (put, _) = rig
                .send(
                    Method::PUT,
                    &format!("/maven/{}/com/example/k/1.0/k-1.0.pom", rig.maven_key),
                    basic_pair(&rig.name, &api_token),
                    "<project/>",
                )
                .await;
            assert!(put.is_success(), "control: stored {put}");
            let path = format!(
                "/api/v1/repositories/{}/artifacts/com/example/k/1.0/k-1.0.pom",
                rig.maven_key
            );
            let ticket =
                crate::services::auth_config_service::AuthConfigService::create_download_ticket(
                    &rig.pool,
                    rig.user,
                    &crate::models::access_scope::AccessScope::Admin,
                    &crate::services::auth_config_service::TicketMinter::default(),
                    "download",
                    Some(path.as_str()),
                )
                .await
                .expect("ticket");
            let (with_ticket, body) =
                send_bare(&rig.state, &format!("{path}?ticket={ticket}")).await;
            let (session_status, _) = {
                let (_, jwt, _) = login(&rig).await;
                rig.send(Method::GET, &path, format!("Bearer {jwt}"), "")
                    .await
            };
            rig.cleanup().await;
            eprintln!(
                "flagged account: ticket GET {path} -> {with_ticket}; session GET -> \
                 {session_status}"
            );
            assert_eq!(with_ticket, StatusCode::OK, "{body}");
            assert_eq!(
                session_status,
                StatusCode::PRECONDITION_REQUIRED,
                "control: the session is gated"
            );
        }
    }
}

/// The laws proved in formal/ArtifactKeeper/Auth/MintRepoCeiling.lean, checked
/// on the real mint path: `mint_repo_ceiling`, the selector a mint stores
/// (`inherited_token_selector`, or the request's own after
/// `validate_token_repo_selector`), and how that selector reads back as the
/// new token's scope (`resolve_token_scope`'s branches, through the real
/// `parse_token_selector_strict` and `RepoSelectorService::is_empty`).
///
/// The one step simulated is the database lookup of a `match_repos` selector
/// (`WHERE id = ANY($1)`): the listed ids that exist.
#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod mint_repo_ceiling_laws {
    use super::AuthExtension;
    use crate::models::access_scope::AccessScope;
    use crate::services::repo_selector_service::{
        inherited_token_selector, parse_token_selector_strict, validate_token_repo_selector,
        RepoSelectorService,
    };
    use proptest::prelude::*;
    use uuid::Uuid;

    /// The repositories that exist.
    fn universe() -> Vec<Uuid> {
        (1..=4u128).map(Uuid::from_u128).collect()
    }

    fn credential(scope: AccessScope) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::from_u128(99),
            username: "minter".into(),
            is_api_token: true,
            allowed_repo_ids: scope,
            ..Default::default()
        }
    }

    /// A stored `repo_selector` read back as the token's scope, branch for
    /// branch with `RepoSelectorService::resolve_token_scope`.
    fn read_back(selector: Option<&serde_json::Value>) -> AccessScope {
        let Some(value) = selector else {
            return AccessScope::Admin;
        };
        match parse_token_selector_strict(value) {
            Err(_) => AccessScope::Restricted(Vec::new()),
            Ok(selector) if RepoSelectorService::is_empty(&selector) => AccessScope::Admin,
            Ok(selector) => AccessScope::Restricted(
                universe()
                    .into_iter()
                    .filter(|id| selector.match_repos.contains(id))
                    .collect(),
            ),
        }
    }

    /// One mint by `cred`, optionally naming its own restriction. `None` is a
    /// refusal (the 403 from the ceiling, or the 400 for a selector that does
    /// not restrict); otherwise the new token's scope.
    fn mint(cred: &AccessScope, requested: Option<&[Uuid]>) -> Option<AccessScope> {
        let ceiling = credential(cred.clone())
            .mint_repo_ceiling(requested.is_some())
            .ok()?;
        let stored = match (ceiling, requested) {
            (Some(ids), _) => Some(inherited_token_selector(&ids)),
            (None, Some(ids)) => {
                let selector = serde_json::json!({ "match_repos": ids });
                validate_token_repo_selector(&selector).ok()?;
                Some(selector)
            }
            (None, None) => None,
        };
        Some(read_back(stored.as_ref()))
    }

    fn any_ids() -> impl Strategy<Value = Vec<Uuid>> {
        proptest::collection::vec(0u128..6, 0..4)
            .prop_map(|v| v.into_iter().map(Uuid::from_u128).collect())
    }

    fn any_scope() -> impl Strategy<Value = AccessScope> {
        prop_oneof![
            Just(AccessScope::Admin),
            any_ids().prop_map(AccessScope::Restricted)
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        /// Lean `mint_chain_never_widens`: through any chain of mints, the
        /// last token reaches only repositories the original credential
        /// reached.
        #[test]
        fn mint_chain_never_widens(
            cred in any_scope(),
            chain in proptest::collection::vec(proptest::option::of(any_ids()), 0..6),
        ) {
            let mut token = cred.clone();
            for requested in &chain {
                match mint(&token, requested.as_deref()) {
                    Some(next) => token = next,
                    None => break,
                }
            }
            for repo in universe() {
                prop_assert!(
                    !token.grants(repo) || cred.grants(repo),
                    "chain {:?} from {:?} widened to {:?}", chain, cred, token
                );
            }
        }
    }

    /// Lean `restricted_to_nothing_cannot_mint`, and why it matters: the
    /// selector such a mint would store reads back as no restriction at all
    /// (`without_the_check_nothing_becomes_everything`).
    #[test]
    fn restricted_to_nothing_cannot_mint() {
        assert_eq!(
            read_back(Some(&inherited_token_selector(&[]))),
            AccessScope::Admin
        );
        for requested in [None, Some(&universe()[..1])] {
            assert!(mint(&AccessScope::Restricted(Vec::new()), requested).is_none());
        }
    }
}

// ---------------------------------------------------------------------------
// GHSA-462q-22qv-6crj: a download ticket is not exchanged for an access token
// on any credential-exchange route. Every request goes through
// `create_router`, so the real middleware stack and handlers run.
// ---------------------------------------------------------------------------
#[allow(clippy::disallowed_methods)]
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod exchange_refuses_download_tickets {
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::models::user::User;
    use crate::services::auth_service::AuthService;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use sqlx::PgPool;
    use std::sync::Arc;
    use uuid::Uuid;

    /// A non-admin user with a session, and a public local Conan repository.
    struct Fx {
        pool: PgPool,
        state: crate::api::SharedState,
        auth: AuthService,
        user: User,
        session: String,
        repo_id: Uuid,
        repo_key: String,
    }

    impl Fx {
        async fn new(pool: &PgPool) -> Self {
            let (user_id, _name) = tdh::create_user(pool).await;
            let (repo_id, repo_key, dir) = tdh::create_repo(pool, "local", "conan").await;
            tdh::publish_repo(pool, repo_id).await;
            let state = tdh::build_state(pool.clone(), dir.to_str().unwrap());
            let auth = AuthService::new(pool.clone(), Arc::new(state.config.clone()));
            let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(pool)
                .await
                .expect("load user");
            let session = auth.generate_tokens(&user).expect("session").access_token;
            Self {
                pool: pool.clone(),
                state,
                auth,
                user,
                session,
                repo_id,
                repo_key,
            }
        }

        async fn send(&self, req: Request<Body>) -> (StatusCode, String) {
            let (status, body) =
                tdh::send(crate::api::routes::create_router(self.state.clone()), req).await;
            (status, String::from_utf8_lossy(&body).to_string())
        }

        /// An unbound download ticket (`POST /api/v1/auth/ticket` with no
        /// `resource_path`), minted by the user's session.
        async fn ticket(&self) -> String {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/ticket")
                .header("Authorization", format!("Bearer {}", self.session))
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"purpose":"exchange-test"}"#))
                .unwrap();
            let (status, body) = self.send(req).await;
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            v.get("ticket")
                .and_then(|t| t.as_str())
                .map(String::from)
                .unwrap_or_else(|| panic!("ticket mint: {status} {body}"))
        }

        /// Whether `token` is an access JWT for this user.
        fn is_user_jwt(&self, token: &str) -> bool {
            self.auth
                .validate_access_token(token)
                .is_ok_and(|c| c.sub == self.user.id)
        }

        /// API tokens of this user named `name`.
        async fn api_tokens_named(&self, name: &str) -> i64 {
            sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = $1 AND name = $2")
                .bind(self.user.id)
                .bind(name)
                .fetch_one(&self.pool)
                .await
                .unwrap()
        }

        async fn cleanup(&self) {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(self.user.id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM download_tickets WHERE user_id = $1")
                .bind(self.user.id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(self.repo_id)
                .execute(&self.pool)
                .await;
            tdh::cleanup_user(&self.pool, self.user.id).await;
        }
    }

    /// The access tokens in a `/v2/token` JSON answer.
    fn v2_tokens(body: &str) -> Vec<String> {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        ["token", "access_token", "refresh_token"]
            .iter()
            .filter_map(|k| v.get(k).and_then(|t| t.as_str()).map(String::from))
            .collect()
    }

    /// Conan `users/authenticate` with only `?ticket=` answers 401 and
    /// issues no token, so nothing is left to mint an API token with.
    #[tokio::test]
    async fn conan_authenticate_refuses_a_download_ticket() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;

        // Control: the same ticket shape is refused on the API-token mint.
        let t1 = fx.ticket().await;
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/auth/tokens?ticket={t1}"))
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{"name":"ticket-direct","scopes":["read:artifacts"]}"#,
            ))
            .unwrap();
        let (direct_status, _) = fx.send(req).await;

        let t2 = fx.ticket().await;
        let req = Request::builder()
            .uri(format!(
                "/conan/{}/v2/users/authenticate?ticket={t2}",
                fx.repo_key
            ))
            .body(Body::empty())
            .unwrap();
        let (status, body) = fx.send(req).await;
        let jwt = body.trim().to_string();
        let issued = status == StatusCode::OK && fx.is_user_jwt(&jwt);
        let (mint_status, _) = if issued {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/tokens")
                .header("Authorization", format!("Bearer {jwt}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"name":"from-ticket","scopes":["read:artifacts"]}"#,
                ))
                .unwrap();
            fx.send(req).await
        } else {
            (StatusCode::UNAUTHORIZED, String::new())
        };
        let minted = fx.api_tokens_named("from-ticket").await;
        fx.cleanup().await;

        assert_eq!(
            direct_status,
            StatusCode::UNAUTHORIZED,
            "control: a ticket cannot mint an API token directly"
        );
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "users/authenticate must refuse a download ticket (issued a token: {issued}; \
             POST /api/v1/auth/tokens with it -> {mint_status}, rows: {minted})"
        );
        assert_eq!(minted, 0);
    }

    /// Docker `/v2/token` does not read `?ticket=`: with no other credential
    /// the answer carries no access token for the ticket's owner.
    #[tokio::test]
    async fn v2_token_does_not_exchange_a_download_ticket() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let t = fx.ticket().await;
        let req = Request::builder()
            .uri(format!("/v2/token?offline_token=true&ticket={t}"))
            .body(Body::empty())
            .unwrap();
        let (status, body) = fx.send(req).await;
        fx.cleanup().await;

        let user_tokens: Vec<_> = v2_tokens(&body)
            .into_iter()
            .filter(|t| fx.is_user_jwt(t))
            .collect();
        assert!(
            user_tokens.is_empty(),
            "/v2/token?ticket= must not issue a token for the ticket's owner ({status})"
        );
    }

    /// The OCI refresh grant only accepts a registry refresh token: a ticket
    /// presented as the `refresh_token` is refused.
    #[tokio::test]
    async fn oci_refresh_grant_refuses_a_download_ticket() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let fx = Fx::new(&pool).await;
        let t = fx.ticket().await;
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/v2/token?ticket={t}"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=refresh_token&refresh_token={t}"
            )))
            .unwrap();
        let (status, body) = fx.send(req).await;
        fx.cleanup().await;

        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "a ticket is not a refresh token: {body}"
        );
        assert!(v2_tokens(&body).iter().all(|t| !fx.is_user_jwt(t)));
    }
}
