//! Who is calling: the identity the authentication middleware attaches to a
//! request, and the scope and admin rules that belong to it.
//!
//! There is one such type. Request extensions are looked up by type, so a copy
//! would read as "not signed in" wherever the other one was inserted.

use uuid::Uuid;

use crate::error::AppError;
use crate::models::access_scope::AccessScope;
use crate::models::user::User;
use crate::services::auth_service::Claims;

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
            && crate::util::request_span::recorded_api_token() == Some(token_id);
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
        if crate::util::request_span::presented_exchanged_jwt() {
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
    pub fn mint_repo_ceiling(
        &self,
        requests_restriction: bool,
    ) -> crate::error::Result<Option<Vec<Uuid>>> {
        self.refuse_exchanged_jwt()?;
        match &self.allowed_repo_ids {
            AccessScope::Admin => Ok(None),
            AccessScope::Restricted(_) if requests_restriction => Err(AppError::Authorization(
                "A repository-restricted credential cannot set a repository restriction on \
                 the token it mints; the new token inherits the credential's own"
                    .to_string(),
            )),
            AccessScope::Restricted(ids) if ids.is_empty() => Err(AppError::Authorization(
                "The presenting credential is restricted to repositories that match nothing, \
                 so it cannot mint a token"
                    .to_string(),
            )),
            AccessScope::Restricted(ids) => Ok(Some(ids.clone())),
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
    pub(crate) fn with_scope_gated_admin(mut self) -> Self {
        self.is_admin = self.is_admin
            && self.has_scope("admin")
            && matches!(self.allowed_repo_ids, AccessScope::Admin);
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
        if matches!(self.allowed_repo_ids, AccessScope::Restricted(_)) {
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
        crate::util::request_span::record_session_families(claims.session_families());
        if claims.scopes.is_none() && !claims.session {
            crate::util::request_span::record_exchanged_jwt();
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
