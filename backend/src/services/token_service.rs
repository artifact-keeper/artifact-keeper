//! API Token Service.
//!
//! Provides token management functionality including creation, validation,
//! revocation, and listing of API tokens. This service can be used independently
//! or in conjunction with AuthService for comprehensive authentication needs.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::error::{AppError, Result};
use crate::models::api_token::ApiToken;
use crate::services::auth_service::AuthService;

/// Token validation result
#[derive(Debug, Clone, Serialize)]
pub struct TokenValidation {
    /// Whether the token is valid
    pub is_valid: bool,
    /// The user ID associated with the token
    pub user_id: Option<Uuid>,
    /// Token scopes
    pub scopes: Vec<String>,
    /// Time until expiration (None if no expiration)
    pub expires_in: Option<i64>,
    /// Error message if invalid
    pub error: Option<String>,
}

/// Request for creating a new API token
#[derive(Debug, Clone, Deserialize)]
pub struct CreateTokenRequest {
    /// Display name for the token
    pub name: String,
    /// Scopes/permissions for the token
    pub scopes: Vec<String>,
    /// Days until expiration (None for no expiration)
    pub expires_in_days: Option<i64>,
}

/// Token information (without the actual token value)
#[derive(Debug, Clone, Serialize)]
pub struct TokenInfo {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub is_expired: bool,
    pub is_revoked: bool,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_ip: Option<String>,
    pub last_used_user_agent: Option<String>,
}

impl From<ApiToken> for TokenInfo {
    fn from(token: ApiToken) -> Self {
        let is_expired = is_token_expired(token.expires_at);
        let is_revoked = is_token_revoked(token.revoked_at);

        Self {
            id: token.id,
            user_id: token.user_id,
            name: token.name,
            token_prefix: token.token_prefix,
            scopes: token.scopes,
            expires_at: token.expires_at,
            last_used_at: token.last_used_at,
            created_at: token.created_at,
            is_expired,
            is_revoked,
            revoked_at: token.revoked_at,
            last_used_ip: token.last_used_ip,
            last_used_user_agent: token.last_used_user_agent,
        }
    }
}

// ---------------------------------------------------------------------------
// Pure helper functions (no DB, testable in isolation)
// ---------------------------------------------------------------------------

/// The canonical list of allowed API token scopes.
pub(crate) const ALLOWED_SCOPES: &[&str] = &[
    "read:artifacts",
    "write:artifacts",
    "delete:artifacts",
    "promote:artifacts",
    // Lets a `promote:artifacts` token set `skip_policy_check`, the override
    // that is otherwise admin-only (#4203). Separate from `promote:artifacts`
    // so a routine promotion token never carries the override.
    "promote:skip-policy",
    "read:repositories",
    "write:repositories",
    "delete:repositories",
    "read:users",
    "write:users",
    "trigger:sync",
    // #3411: ingest security findings from an out-of-tree scanner. Dedicated
    // rather than folded into `write:artifacts`, because a credential that may
    // publish packages must not thereby be able to write the verdicts the
    // download gate, the promotion gate and the repository score read.
    "write:findings",
    // #5253: the MCP introspection worker's credential (claim jobs, post
    // results). Dedicated so no other token can feed observed capability
    // snapshots, and admin-only to mint.
    "mcp:introspect",
    "admin",
    "*",
];

/// Validate token scopes against the allowed scope list.
/// Returns Ok(()) if all scopes are valid, Err(message) otherwise.
///
/// An empty list is refused (GHSA-cq62-w9h8-9q63): a token's scopes are its
/// ceiling, so a token with none can do nothing an anonymous caller cannot,
/// and minting one is a mistake worth a 400 rather than a silent dud.
pub(crate) fn validate_scopes_pure(scopes: &[String]) -> std::result::Result<(), String> {
    if scopes.is_empty() {
        return Err("A token needs at least one scope".to_string());
    }
    for scope in scopes {
        if !ALLOWED_SCOPES.contains(&scope.as_str()) {
            return Err(format!(
                "Invalid scope: '{}'. Allowed scopes: {:?}",
                scope, ALLOWED_SCOPES
            ));
        }
    }
    Ok(())
}

/// Scopes that grant elevated, admin-class capabilities and may not be
/// embedded in a token issued by a non-admin caller. The restriction is
/// purely on token issuance — a non-admin can still hold such a token if
/// an admin minted it for them.
///
/// Includes:
///   * `admin`, `*` — short-circuit any scope check via
///     [`scopes_grant_access`]. A non-admin minting one of these would
///     have a token that satisfies every scope-only authorization gate
///     (anywhere the request is API-token-authenticated and the
///     authorization decision rests solely on the token's scope set).
///   * `delete:artifacts`, `delete:repositories` — destructive
///     scope-gated operations.
///   * `promote:artifacts` — promotes artifacts across repositories and
///     is a privileged release-management capability; only an admin may
///     mint a token that carries it (the holder still passes the tenant
///     and approval gates at promote time).
///   * `promote:skip-policy` — lets a promotion token switch off the promotion
///     policy checks with `skip_policy_check`; only an admin may grant that
///     override, so only an admin may mint a token that carries it.
///   * `write:users` — user-management write capability.
///   * `write:findings` — writes security verdicts that the download gate,
///     promotion gates and the repository score all read (#3411); a non-admin
///     minting one could suppress or manufacture a block.
///   * `trigger:sync` — triggers an upstream curation/RPM metadata sync for a
///     repository (#2357); privileged because it drives outbound fetches and
///     mutates the synced catalog, so only an admin may mint a token that
///     carries it (the holder still passes the per-repo tenant gate).
///
/// `write:artifacts` and `write:repositories` are deliberately NOT on
/// this list: artifact publishing is a routine non-admin action and
/// repository creation is sometimes delegated to non-admin users via
/// permission grants. If your deployment wants to lock those down,
/// add them in a follow-up alongside a configurable policy knob.
pub(crate) const ADMIN_ONLY_SCOPES: &[&str] = &[
    "admin",
    "*",
    "delete:artifacts",
    "delete:repositories",
    "promote:artifacts",
    "promote:skip-policy",
    "trigger:sync",
    "write:users",
    "write:findings",
    "mcp:introspect",
];

/// Enforce that a non-admin caller may not grant any admin-class scope
/// from [`ADMIN_ONLY_SCOPES`] to a token.
///
/// Returns `Ok(())` when the caller is admin, or when none of the
/// requested scopes are admin-class. Otherwise returns `Err` naming the
/// first admin-class scope encountered so the caller can produce an
/// actionable error message.
pub(crate) fn enforce_admin_only_scopes(
    scopes: &[String],
    caller_is_admin: bool,
) -> std::result::Result<(), String> {
    if caller_is_admin {
        return Ok(());
    }
    for scope in scopes {
        if ADMIN_ONLY_SCOPES.contains(&scope.as_str()) {
            return Err(format!(
                "Scope '{}' is admin-only and cannot be granted by a non-admin caller. \
                 Admin-only scopes: {:?}",
                scope, ADMIN_ONLY_SCOPES,
            ));
        }
    }
    Ok(())
}

/// Why a CI OIDC service account may not mint an API token for itself, or
/// `Ok(())` for any other account. Split from [`refuse_ci_account_mint`] so
/// the decision is testable without a database.
///
/// A CI OIDC exchange (any provider type) hands out a credential for the
/// mapping's `ci-...` service account that lives no longer than the CI
/// assertion it was exchanged for; a Kubernetes exchange is also pull-only
/// and has no refresh token. Letting that credential mint an API token would
/// turn it into a long-lived (with the default policy, never-expiring) one,
/// undoing both properties. The refusal is keyed on the account
/// (`users.auth_provider = 'ci'`) rather than on a claim of the presented
/// token, because the account is the only thing every exchanged credential
/// has in common: a GitHub/GitLab access token carries no CI-specific claim,
/// and the same account is reached through a Bearer, a Basic password or a
/// `/v2/token` re-mint. Admins can still issue tokens for a CI account
/// through the admin endpoints; this only refuses the account minting its own.
pub(crate) fn ci_account_mint_refusal(
    provider: Option<crate::models::user::AuthProvider>,
) -> std::result::Result<(), String> {
    match provider {
        Some(crate::models::user::AuthProvider::Ci) => Err(
            "A CI OIDC service account cannot mint API tokens; exchange a fresh CI token \
             at /api/v1/auth/ci/token instead"
                .to_string(),
        ),
        _ => Ok(()),
    }
}

/// Refuse (403) a self-service API-token mint when the caller is a CI OIDC
/// service account. See [`ci_account_mint_refusal`].
pub(crate) async fn refuse_ci_account_mint(db: &PgPool, user_id: Uuid) -> Result<()> {
    let provider: Option<crate::models::user::AuthProvider> =
        sqlx::query_scalar("SELECT auth_provider FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    ci_account_mint_refusal(provider).map_err(AppError::Authorization)
}

/// Determine if a token is expired given an optional expiration timestamp.
pub(crate) fn is_token_expired(expires_at: Option<DateTime<Utc>>) -> bool {
    expires_at.map(|exp| exp < Utc::now()).unwrap_or(false)
}

/// Determine if a token has been revoked.
pub(crate) fn is_token_revoked(revoked_at: Option<DateTime<Utc>>) -> bool {
    revoked_at.is_some()
}

/// Check if a set of scopes grants access for a required scope.
///
/// A held scope satisfies the requirement iff one of:
///   * it is the exact required scope (`write:artifacts` -> `write:artifacts`),
///   * it is `*` or `admin` (wildcard short-circuit),
///   * the required scope is colon-form (`action:resource`) and the held scope
///     is its bare action parent — a broad `write` covers the specific
///     `write:artifacts` (#2989).
///
/// The direction is deliberately broad-covers-specific ONLY. A held
/// colon-form scope never satisfies a bare requirement and never satisfies a
/// colon-form requirement for a *different* resource: `write:artifacts` does
/// NOT satisfy bare `write` (which still gates non-artifact writes such as
/// repository settings) and does NOT satisfy `write:repositories`. Widening
/// either of those directions would let a least-privilege resource token cross
/// into other resources.
pub(crate) fn scopes_grant_access(scopes: &[String], required_scope: &str) -> bool {
    // `*` / `admin` wildcard policy, in the #1316-canonical form (the
    // `check-no-legacy-admin-scope.sh` gate forbids `.any(...)` closures that
    // compare against "admin" and `== "*"` / `== "admin"` on one line).
    let has_admin_wildcard =
        scopes.iter().any(|s| s == "*") || scopes.contains(&"admin".to_string());
    if scopes.iter().any(|s| s == required_scope) || has_admin_wildcard {
        return true;
    }
    // Bare-parent satisfaction: held `write` covers required `write:artifacts`.
    match required_scope.split_once(':') {
        Some((parent, _resource)) => !parent.is_empty() && scopes.iter().any(|s| s == parent),
        None => false,
    }
}

/// API Token Service for managing programmatic access tokens.
///
/// This service provides a higher-level API for token management,
/// delegating core operations to AuthService while adding additional
/// functionality like listing, filtering, and bulk operations.
pub struct TokenService {
    db: PgPool,
    config: Arc<Config>,
}

impl TokenService {
    /// Create a new token service instance.
    pub fn new(db: PgPool, config: Arc<Config>) -> Self {
        Self { db, config }
    }

    /// List all tokens for a user.
    ///
    /// # Arguments
    /// * `user_id` - The user to list tokens for
    ///
    /// # Returns
    /// * `Ok(Vec<TokenInfo>)` - List of token information (without actual token values)
    pub async fn list_tokens(&self, user_id: Uuid) -> Result<Vec<TokenInfo>> {
        let tokens = sqlx::query_as::<_, ApiToken>(
            r#"
            SELECT id, user_id, name, token_hash, token_prefix, scopes,
                   expires_at, last_used_at, created_at,
                   created_by_user_id, description, repo_selector,
                   revoked_at, last_used_ip, last_used_user_agent
            FROM api_tokens
            WHERE user_id = $1 AND revoked_at IS NULL
            ORDER BY created_at DESC
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(tokens.into_iter().map(TokenInfo::from).collect())
    }

    /// Get a specific token by ID.
    ///
    /// # Arguments
    /// * `token_id` - The token ID
    /// * `user_id` - The user ID (for authorization)
    ///
    /// # Returns
    /// * `Ok(TokenInfo)` - Token information
    /// * `Err(AppError::NotFound)` - If token doesn't exist or belongs to another user
    pub async fn get_token(&self, token_id: Uuid, user_id: Uuid) -> Result<TokenInfo> {
        let token = sqlx::query_as::<_, ApiToken>(
            r#"
            SELECT id, user_id, name, token_hash, token_prefix, scopes,
                   expires_at, last_used_at, created_at,
                   created_by_user_id, description, repo_selector,
                   revoked_at, last_used_ip, last_used_user_agent
            FROM api_tokens
            WHERE id = $1 AND user_id = $2
            "#,
        )
        .bind(token_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("API token not found".to_string()))?;

        Ok(TokenInfo::from(token))
    }

    /// Revoke (delete) an API token.
    ///
    /// # Arguments
    /// * `token_id` - The token ID to revoke
    /// * `user_id` - The user ID (for authorization)
    ///
    /// # Returns
    /// * `Ok(())` - Token successfully revoked
    /// * `Err(AppError::NotFound)` - If token doesn't exist or belongs to another user
    pub async fn revoke_token(&self, token_id: Uuid, user_id: Uuid) -> Result<()> {
        let auth_service = AuthService::new(self.db.clone(), self.config.clone());
        auth_service.revoke_api_token(token_id, user_id).await
    }

    /// Revoke all tokens for a user.
    ///
    /// # Arguments
    /// * `user_id` - The user to revoke all tokens for
    ///
    /// # Returns
    /// * `Ok(u64)` - Number of tokens revoked
    pub async fn revoke_all_tokens(&self, user_id: Uuid) -> Result<u64> {
        // Fetch active token IDs before revoking so we can invalidate the
        // in-memory cache for each one.
        let token_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let result = sqlx::query(
            "UPDATE api_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        crate::services::auth_service::mark_api_tokens_revoked(&token_ids);
        // JWTs exchanged from the tokens carry their ids as their family.
        for id in &token_ids {
            crate::services::auth_service::mark_session_family_revoked(*id);
        }
        // Tokens these minted, including other users' (GHSA-756c-4f93-5cmr).
        // The roots are all of the user's tokens, revoked ones included, so a
        // cascade an earlier call did not finish is finished now.
        let roots: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM api_tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&self.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let descendants = crate::services::auth_service::revoke_descendants(
            &self.db,
            roots,
            Some(user_id),
            "parent_revoked",
        )
        .await?;

        Ok(result.rows_affected() + descendants.len() as u64)
    }

    /// Validate a token and return its details.
    ///
    /// This is useful for checking if a token is valid without performing
    /// full authentication.
    ///
    /// # Arguments
    /// * `token` - The full token string
    ///
    /// # Returns
    /// * `TokenValidation` - Validation result with details
    pub async fn validate_token(&self, token: &str) -> TokenValidation {
        let auth_service = AuthService::new(self.db.clone(), self.config.clone());

        match auth_service.validate_api_token(token).await {
            Ok(validation) => {
                // Get token details
                if let Some(prefix) = AuthService::api_token_prefix(token) {
                    if let Ok(Some(token_info)) = sqlx::query!(
                        // Live row first: a re-minted caller-supplied value
                        // shares its prefix with the revoked token (#5864).
                        "SELECT scopes, expires_at FROM api_tokens WHERE token_prefix = $1 \
                         ORDER BY revoked_at IS NOT NULL LIMIT 1",
                        prefix
                    )
                    .fetch_optional(&self.db)
                    .await
                    {
                        let expires_in = token_info
                            .expires_at
                            .map(|exp| (exp - Utc::now()).num_seconds())
                            .filter(|&s| s > 0);

                        return TokenValidation {
                            is_valid: true,
                            user_id: Some(validation.user.id),
                            scopes: token_info.scopes,
                            expires_in,
                            error: None,
                        };
                    }
                }

                TokenValidation {
                    is_valid: true,
                    user_id: Some(validation.user.id),
                    scopes: vec![],
                    expires_in: None,
                    error: None,
                }
            }
            Err(e) => TokenValidation {
                is_valid: false,
                user_id: None,
                scopes: vec![],
                expires_in: None,
                error: Some(e.to_string()),
            },
        }
    }

    /// Check if a token has a specific scope.
    ///
    /// # Arguments
    /// * `token` - The full token string
    /// * `required_scope` - The scope to check for
    ///
    /// # Returns
    /// * `Ok(bool)` - Whether the token has the scope
    pub async fn has_scope(&self, token: &str, required_scope: &str) -> Result<bool> {
        // `None` for a short token and for one whose byte 8 is inside a
        // multibyte character (#5525); `&token[..8]` panicked on the latter.
        let Some(prefix) = AuthService::api_token_prefix(token) else {
            return Err(AppError::Authentication("Invalid token format".to_string()));
        };
        let token_info = sqlx::query!(
            // Live row first, as in `validate_api_token` (#5864).
            "SELECT scopes FROM api_tokens WHERE token_prefix = $1 \
             ORDER BY revoked_at IS NOT NULL LIMIT 1",
            prefix
        )
        .fetch_optional(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::Authentication("Invalid token".to_string()))?;

        // Check if token has the required scope or wildcard
        Ok(scopes_grant_access(&token_info.scopes, required_scope))
    }

    /// Clean up expired tokens.
    ///
    /// This should be run periodically to remove expired tokens from the database.
    ///
    /// # Returns
    /// * `Ok(u64)` - Number of expired tokens deleted
    pub async fn cleanup_expired_tokens(&self) -> Result<u64> {
        let result = sqlx::query!(
            "DELETE FROM api_tokens WHERE expires_at IS NOT NULL AND expires_at < NOW()"
        )
        .execute(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(result.rows_affected())
    }

    /// Get token usage statistics for a user.
    ///
    /// # Arguments
    /// * `user_id` - The user to get statistics for
    ///
    /// # Returns
    /// * `Ok(TokenStats)` - Token statistics
    pub async fn get_token_stats(&self, user_id: Uuid) -> Result<TokenStats> {
        let stats = sqlx::query!(
            r#"
            SELECT
                COUNT(*)::bigint as "total!: i64",
                (COUNT(*) FILTER (WHERE expires_at IS NOT NULL AND expires_at < NOW()))::bigint as "expired!: i64",
                (COUNT(*) FILTER (WHERE last_used_at > NOW() - INTERVAL '24 hours'))::bigint as "used_last_24h!: i64",
                (COUNT(*) FILTER (WHERE last_used_at IS NULL))::bigint as "never_used!: i64"
            FROM api_tokens
            WHERE user_id = $1
            "#,
            user_id
        )
        .fetch_one(&self.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(TokenStats {
            total: stats.total,
            expired: stats.expired,
            used_last_24h: stats.used_last_24h,
            never_used: stats.never_used,
        })
    }
}

/// Token usage statistics
#[derive(Debug, Clone, Serialize)]
pub struct TokenStats {
    /// Total number of tokens
    pub total: i64,
    /// Number of expired tokens
    pub expired: i64,
    /// Number of tokens used in the last 24 hours
    pub used_last_24h: i64,
    /// Number of tokens never used
    pub never_used: i64,
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn only_a_ci_account_is_refused_a_mint() {
        use crate::models::user::AuthProvider;
        let refused = ci_account_mint_refusal(Some(AuthProvider::Ci)).unwrap_err();
        assert!(refused.contains("CI OIDC service account"), "{refused}");
        for provider in [
            AuthProvider::Local,
            AuthProvider::Ldap,
            AuthProvider::Saml,
            AuthProvider::Oidc,
        ] {
            assert_eq!(
                ci_account_mint_refusal(Some(provider)),
                Ok(()),
                "{provider:?}"
            );
        }
        // An unknown caller is left to the handler's own checks.
        assert_eq!(ci_account_mint_refusal(None), Ok(()));
    }

    /// GHSA-rcx4-wrm2-5m2r: every handler that mints an API token refuses a
    /// CI OIDC caller, or is admin-only. Two `/users` mint routes once
    /// skipped the refusal, so this reads every top-level function under
    /// `src/api` that calls a mint method and requires one of the two guards
    /// before the mint, in code rather than in a comment. A new mint route
    /// that forgets both fails here.
    ///
    /// It cannot pass vacuously: renaming a mint method or a guard fails the
    /// first checks, and finding fewer call sites than the five mint handlers
    /// of today (profile, auth, users, repository and service-account
    /// tokens) fails the count.
    #[test]
    fn every_api_token_mint_route_refuses_a_ci_caller() {
        const MINTS: [&str; 3] = [
            "generate_api_token",
            "generate_api_token_with_policy",
            "generate_api_token_with_value",
        ];
        const GUARDS: [&str; 2] = ["refuse_ci_account_mint(", ".require_admin()"];
        const KNOWN_SITES: usize = 5;

        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |rel: &str| {
            std::fs::read_to_string(manifest.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
        };
        // The names this test looks for still exist.
        let auth_service = read("src/services/auth_service.rs");
        for m in MINTS {
            assert!(
                auth_service.contains(&format!("pub async fn {m}(")),
                "mint method `{m}` not found: update this test"
            );
        }
        // Read the guard's definition from the production part of this
        // file, so the string in this test cannot satisfy the check.
        let token_service = read("src/services/token_service.rs");
        let production = token_service
            .split("#[cfg(test)]")
            .next()
            .expect("split always yields one part");
        assert!(production.contains("pub(crate) async fn refuse_ci_account_mint("));
        assert!(read("src/api/middleware/auth.rs").contains("pub fn require_admin(&self)"));

        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read src/api") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    rs_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        fn is_code(line: &str) -> bool {
            let t = line.trim_start();
            !(t.starts_with("//") || t.starts_with('*') || t.starts_with("/*"))
        }

        let mut files = Vec::new();
        rs_files(&manifest.join("src/api"), &mut files);
        let calls: Vec<String> = MINTS.iter().map(|m| format!(".{m}(")).collect();
        let (mut sites, mut unguarded) = (Vec::new(), Vec::new());
        for file in files {
            let src = std::fs::read_to_string(&file).expect("read source");
            let lines: Vec<&str> = src.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                if !is_code(line) || !calls.iter().any(|c| line.contains(c.as_str())) {
                    continue;
                }
                // The enclosing top-level (column 0) function. Test code is
                // nested in `mod` blocks and so never matches.
                let Some(start) = (0..=i).rev().find(|&j| {
                    let l = lines[j];
                    [
                        "pub async fn ",
                        "async fn ",
                        "pub(crate) async fn ",
                        "pub fn ",
                        "fn ",
                    ]
                    .iter()
                    .any(|p| l.starts_with(p))
                }) else {
                    continue;
                };
                if lines[start..i].iter().any(|l| l.starts_with('}')) {
                    continue; // the call is not inside that function
                }
                let site = format!("{}:{}", file.display(), i + 1);
                let guarded = lines[start..i]
                    .iter()
                    .filter(|l| is_code(l))
                    .any(|l| GUARDS.iter().any(|g| l.contains(g)));
                if !guarded {
                    unguarded.push(site.clone());
                }
                sites.push(site);
            }
        }
        assert!(
            sites.len() >= KNOWN_SITES,
            "expected at least {KNOWN_SITES} API-token mint call sites, found {sites:?}"
        );
        assert!(
            unguarded.is_empty(),
            "API-token mint without refuse_ci_account_mint or require_admin before it: \
             {unguarded:?}"
        );
    }

    #[tokio::test]
    async fn refuse_ci_account_mint_reads_the_account() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (local, _) = tdh::create_user(&pool).await;
        let (ci, _) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET auth_provider = 'ci' WHERE id = $1")
            .bind(ci)
            .execute(&pool)
            .await
            .unwrap();

        refuse_ci_account_mint(&pool, local)
            .await
            .expect("local mints");
        let err = refuse_ci_account_mint(&pool, ci).await.unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            axum::http::StatusCode::FORBIDDEN
        );
        refuse_ci_account_mint(&pool, Uuid::new_v4())
            .await
            .expect("no such account: left to the handler");

        tdh::cleanup_user(&pool, local).await;
        tdh::cleanup_user(&pool, ci).await;
    }

    fn validate_expiration_days(days: Option<i64>) -> std::result::Result<(), String> {
        if let Some(d) = days {
            if !(1..=365).contains(&d) {
                return Err("Token expiration must be between 1 and 365 days".to_string());
            }
        }
        Ok(())
    }

    fn compute_expiry(days: Option<i64>) -> Option<DateTime<Utc>> {
        days.map(|d| Utc::now() + Duration::days(d))
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn make_api_token(
        expires_at: Option<DateTime<Utc>>,
        last_used_at: Option<DateTime<Utc>>,
        scopes: Vec<String>,
    ) -> ApiToken {
        ApiToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            name: "test-token".to_string(),
            token_hash: "hash".to_string(),
            token_prefix: "abc12345".to_string(),
            scopes,
            expires_at,
            last_used_at,
            created_at: Utc::now(),
            created_by_user_id: None,
            description: None,
            repo_selector: None,
            revoked_at: None,
            last_used_ip: None,
            last_used_user_agent: None,
        }
    }

    // -----------------------------------------------------------------------
    // TokenInfo::from (existing tests + new ones)
    // -----------------------------------------------------------------------

    #[test]
    fn test_token_info_from_api_token() {
        let token = ApiToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            name: "test-token".to_string(),
            token_hash: "hash".to_string(),
            token_prefix: "abc12345".to_string(),
            scopes: vec!["read:artifacts".to_string()],
            expires_at: Some(Utc::now() + Duration::days(30)),
            last_used_at: None,
            created_at: Utc::now(),
            created_by_user_id: None,
            description: None,
            repo_selector: None,
            revoked_at: None,
            last_used_ip: None,
            last_used_user_agent: None,
        };

        let info = TokenInfo::from(token.clone());
        assert_eq!(info.id, token.id);
        assert_eq!(info.name, token.name);
        assert!(!info.is_expired);
    }

    #[test]
    fn test_expired_token_info() {
        let token = ApiToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            name: "expired-token".to_string(),
            token_hash: "hash".to_string(),
            token_prefix: "abc12345".to_string(),
            scopes: vec!["read:artifacts".to_string()],
            expires_at: Some(Utc::now() - Duration::days(1)),
            last_used_at: None,
            created_at: Utc::now() - Duration::days(30),
            created_by_user_id: None,
            description: None,
            repo_selector: None,
            revoked_at: None,
            last_used_ip: None,
            last_used_user_agent: None,
        };

        let info = TokenInfo::from(token);
        assert!(info.is_expired);
    }

    #[test]
    fn test_token_info_no_expiration_is_not_expired() {
        let token = make_api_token(None, None, vec!["*".to_string()]);
        let info = TokenInfo::from(token);
        assert!(!info.is_expired);
        assert!(info.expires_at.is_none());
    }

    #[test]
    fn test_token_info_preserves_all_fields() {
        let user_id = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let now = Utc::now();
        let last_used = now - Duration::hours(2);

        let token = ApiToken {
            id: token_id,
            user_id,
            name: "my-ci-token".to_string(),
            token_hash: "sha256hash".to_string(),
            token_prefix: "xy789012".to_string(),
            scopes: vec!["read:artifacts".to_string(), "write:artifacts".to_string()],
            expires_at: Some(now + Duration::days(90)),
            last_used_at: Some(last_used),
            created_at: now - Duration::days(10),
            created_by_user_id: None,
            description: None,
            repo_selector: None,
            revoked_at: None,
            last_used_ip: Some("192.168.1.1".to_string()),
            last_used_user_agent: Some("curl/7.88".to_string()),
        };

        let info = TokenInfo::from(token);
        assert_eq!(info.id, token_id);
        assert_eq!(info.user_id, user_id);
        assert_eq!(info.name, "my-ci-token");
        assert_eq!(info.token_prefix, "xy789012");
        assert_eq!(info.scopes.len(), 2);
        assert!(info.expires_at.is_some());
        assert!(info.last_used_at.is_some());
        assert!(!info.is_expired);
        assert!(!info.is_revoked);
        assert_eq!(info.last_used_ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(info.last_used_user_agent.as_deref(), Some("curl/7.88"));
    }

    #[test]
    fn test_token_info_just_expired() {
        // Token expired 1 second ago
        let token = make_api_token(
            Some(Utc::now() - Duration::seconds(1)),
            None,
            vec!["read:artifacts".to_string()],
        );
        let info = TokenInfo::from(token);
        assert!(info.is_expired);
    }

    #[test]
    fn test_token_info_empty_scopes() {
        let token = make_api_token(None, None, vec![]);
        let info = TokenInfo::from(token);
        assert!(info.scopes.is_empty());
    }

    // -----------------------------------------------------------------------
    // validate_scopes_pure (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_scopes_all_valid() {
        let scopes = vec![
            "read:artifacts".to_string(),
            "write:artifacts".to_string(),
            "admin".to_string(),
        ];
        assert!(validate_scopes_pure(&scopes).is_ok());
    }

    #[test]
    fn test_validate_scopes_wildcard() {
        let scopes = vec!["*".to_string()];
        assert!(validate_scopes_pure(&scopes).is_ok());
    }

    #[test]
    fn test_validate_scopes_invalid_scope() {
        let scopes = vec!["read:artifacts".to_string(), "hack:system".to_string()];
        let result = validate_scopes_pure(&scopes);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("hack:system"));
    }

    #[test]
    fn test_validate_scopes_empty_is_refused() {
        let scopes: Vec<String> = vec![];
        assert_eq!(
            validate_scopes_pure(&scopes),
            Err("A token needs at least one scope".to_string())
        );
    }

    #[test]
    fn test_validate_scopes_all_allowed_scopes() {
        let all: Vec<String> = ALLOWED_SCOPES.iter().map(|s| s.to_string()).collect();
        assert!(validate_scopes_pure(&all).is_ok());
    }

    #[test]
    fn test_validate_scopes_case_sensitive() {
        let scopes = vec!["Admin".to_string()];
        assert!(validate_scopes_pure(&scopes).is_err());
    }

    #[test]
    fn test_validate_scopes_partial_match_fails() {
        let scopes = vec!["read:artifact".to_string()]; // missing 's'
        assert!(validate_scopes_pure(&scopes).is_err());
    }

    #[test]
    fn test_validate_scopes_bare_action_parents_rejected() {
        // Bare action parents are NOT vocabulary. This is load-bearing (#2996):
        // `scopes_grant_access` treats a held bare parent as covering every
        // colon-form child of that action (#2989), so if bare `delete` were
        // mintable a non-admin could ride it into the admin-only
        // `delete:artifacts`. The mint-primitive backstop in
        // `generate_api_token` relies on these being rejected here.
        for bare in ["read", "write", "delete", "promote", "trigger"] {
            assert!(
                validate_scopes_pure(&[bare.to_string()]).is_err(),
                "bare action parent `{bare}` must not be valid scope vocabulary",
            );
        }
    }

    // -----------------------------------------------------------------------
    // Consistency invariant: mintability classification vs. grant semantics
    // -----------------------------------------------------------------------

    #[test]
    fn non_admin_mintable_scope_never_grants_an_admin_only_scope() {
        // For every scope a non-admin is allowed to MINT (vocabulary entry
        // that passes `enforce_admin_only_scopes` for a non-admin), that scope
        // must not grant ACCESS (via `scopes_grant_access`) to any admin-only
        // scope. This pins the interaction between the explicit
        // `ADMIN_ONLY_SCOPES` classification and the broad-covers-specific
        // parent rule (#2989): the invariant holds today because no bare
        // action parent is in `ALLOWED_SCOPES`. If a future change adds a
        // mintable scope that covers e.g. `delete:artifacts` (say, by adding
        // bare `delete` to the vocabulary without classifying it admin-only),
        // this test fails and forces a decision (#2996).
        for scope in ALLOWED_SCOPES {
            let one = vec![scope.to_string()];
            if enforce_admin_only_scopes(&one, false).is_ok() {
                for admin_only in ADMIN_ONLY_SCOPES {
                    assert!(
                        !scopes_grant_access(&one, admin_only),
                        "non-admin-mintable scope `{scope}` grants admin-only `{admin_only}`",
                    );
                }
            }
        }
    }

    #[test]
    fn every_bare_parent_of_an_admin_only_scope_is_unmintable() {
        // Companion invariant: for each colon-form ADMIN_ONLY scope, the bare
        // parent that would cover it under the #2989 parent rule must be
        // rejected by the mint vocabulary (or itself be admin-only). Otherwise
        // a non-admin could mint the bare parent and hold effective
        // admin-only authority without ever requesting the classified scope.
        for admin_only in ADMIN_ONLY_SCOPES {
            if let Some((parent, _resource)) = admin_only.split_once(':') {
                let bare = vec![parent.to_string()];
                let mintable_by_non_admin = validate_scopes_pure(&bare).is_ok()
                    && enforce_admin_only_scopes(&bare, false).is_ok();
                assert!(
                    !mintable_by_non_admin,
                    "bare parent `{parent}` of admin-only `{admin_only}` is mintable by a non-admin",
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // enforce_admin_only_scopes (privilege-escalation gate on token issuance)
    // -----------------------------------------------------------------------

    #[test]
    fn test_enforce_admin_only_scopes_admin_caller_always_allowed() {
        // An admin may grant any scope. Sanity-check across the full
        // ADMIN_ONLY_SCOPES list plus an arbitrary non-listed scope.
        for s in ADMIN_ONLY_SCOPES {
            let scopes = vec![(*s).to_string()];
            assert!(
                enforce_admin_only_scopes(&scopes, true).is_ok(),
                "admin must be allowed to grant {}",
                s
            );
        }
        let mixed = vec!["read:artifacts".to_string(), "admin".to_string()];
        assert!(enforce_admin_only_scopes(&mixed, true).is_ok());
    }

    #[test]
    fn test_enforce_admin_only_scopes_non_admin_blocked_on_each_admin_scope() {
        // Each ADMIN_ONLY_SCOPES entry, taken alone, must be refused.
        // Asserting each in turn pins the policy so a future change that
        // accidentally drops one (e.g. removes `delete:repositories`)
        // forces an explicit decision via this test.
        for s in ADMIN_ONLY_SCOPES {
            let scopes = vec![(*s).to_string()];
            let res = enforce_admin_only_scopes(&scopes, false);
            assert!(res.is_err(), "non-admin granting {} must be refused", s);
            assert!(
                res.as_ref().unwrap_err().contains(s),
                "error must name the offending scope ({})",
                s
            );
        }
    }

    #[test]
    fn test_enforce_admin_only_scopes_non_admin_with_safe_scopes_allowed() {
        // Routine non-admin scopes pass.
        let scopes = vec![
            "read:artifacts".to_string(),
            "write:artifacts".to_string(),
            "read:repositories".to_string(),
            "write:repositories".to_string(),
            "read:users".to_string(),
        ];
        assert!(enforce_admin_only_scopes(&scopes, false).is_ok());
    }

    #[test]
    fn test_enforce_admin_only_scopes_non_admin_with_admin_scope_mixed_in_blocked() {
        // A single admin-only entry anywhere in the list MUST trip the
        // refusal; a non-admin can't smuggle `admin` past us by burying
        // it among safe scopes.
        let scopes = vec![
            "read:artifacts".to_string(),
            "write:artifacts".to_string(),
            "admin".to_string(), // ← the smuggled one
        ];
        let res = enforce_admin_only_scopes(&scopes, false);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("admin"));
    }

    #[test]
    fn test_enforce_admin_only_scopes_non_admin_empty_scopes_allowed() {
        let scopes: Vec<String> = vec![];
        assert!(enforce_admin_only_scopes(&scopes, false).is_ok());
    }

    #[test]
    fn test_enforce_admin_only_scopes_wildcard_blocked_for_non_admin() {
        // `*` short-circuits `scopes_grant_access` to true on every
        // required-scope check, so it MUST be admin-only.
        let scopes = vec!["*".to_string()];
        let res = enforce_admin_only_scopes(&scopes, false);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains('*'));
    }

    #[test]
    fn test_validate_scopes_promote_artifacts_allowed() {
        // `promote:artifacts` is a first-class, grantable scope.
        let scopes = vec!["promote:artifacts".to_string()];
        assert!(validate_scopes_pure(&scopes).is_ok());
        assert!(ALLOWED_SCOPES.contains(&"promote:artifacts"));
    }

    #[test]
    fn test_promote_artifacts_scope_is_admin_only() {
        // Minting `promote:artifacts` is a privileged release-management
        // capability: an admin may grant it, a non-admin may not.
        assert!(ADMIN_ONLY_SCOPES.contains(&"promote:artifacts"));
        let scopes = vec!["promote:artifacts".to_string()];
        assert!(enforce_admin_only_scopes(&scopes, true).is_ok());
        let res = enforce_admin_only_scopes(&scopes, false);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("promote:artifacts"));
    }

    #[test]
    fn test_promote_skip_policy_scope_is_allowed_and_admin_only() {
        // The override scope is grantable, but only by an admin: a non-admin
        // minting it would hand themselves the admin-only override (#4203).
        let scopes = vec!["promote:skip-policy".to_string()];
        assert!(validate_scopes_pure(&scopes).is_ok());
        assert!(ADMIN_ONLY_SCOPES.contains(&"promote:skip-policy"));
        assert!(enforce_admin_only_scopes(&scopes, true).is_ok());
        let res = enforce_admin_only_scopes(&scopes, false);
        assert!(res.unwrap_err().contains("promote:skip-policy"));
    }

    // -----------------------------------------------------------------------
    // validate_expiration_days (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_expiration_days_valid() {
        assert!(validate_expiration_days(Some(1)).is_ok());
        assert!(validate_expiration_days(Some(30)).is_ok());
        assert!(validate_expiration_days(Some(365)).is_ok());
    }

    #[test]
    fn test_validate_expiration_days_invalid() {
        assert!(validate_expiration_days(Some(0)).is_err());
        assert!(validate_expiration_days(Some(-1)).is_err());
        assert!(validate_expiration_days(Some(366)).is_err());
        assert!(validate_expiration_days(Some(1000)).is_err());
    }

    #[test]
    fn test_validate_expiration_days_none_is_valid() {
        assert!(validate_expiration_days(None).is_ok());
    }

    // -----------------------------------------------------------------------
    // is_token_expired (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_token_expired_future() {
        assert!(!is_token_expired(Some(Utc::now() + Duration::days(30))));
    }

    #[test]
    fn test_is_token_expired_past() {
        assert!(is_token_expired(Some(Utc::now() - Duration::days(1))));
    }

    #[test]
    fn test_is_token_expired_none() {
        assert!(!is_token_expired(None));
    }

    #[test]
    fn test_is_token_expired_just_expired() {
        assert!(is_token_expired(Some(Utc::now() - Duration::seconds(1))));
    }

    // -----------------------------------------------------------------------
    // is_token_revoked (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_token_revoked_none() {
        assert!(!is_token_revoked(None));
    }

    #[test]
    fn test_is_token_revoked_some() {
        assert!(is_token_revoked(Some(Utc::now())));
    }

    #[test]
    fn test_is_token_revoked_past_timestamp() {
        assert!(is_token_revoked(Some(Utc::now() - Duration::days(30))));
    }

    // -----------------------------------------------------------------------
    // TokenInfo revocation fields
    // -----------------------------------------------------------------------

    #[test]
    fn test_token_info_revoked_token() {
        let revoked_at = Some(Utc::now() - Duration::hours(1));
        let mut token = make_api_token(None, None, vec!["read:artifacts".to_string()]);
        token.revoked_at = revoked_at;

        let info = TokenInfo::from(token);
        assert!(info.is_revoked);
        assert!(info.revoked_at.is_some());
    }

    #[test]
    fn test_token_info_active_token_not_revoked() {
        let token = make_api_token(None, None, vec!["read:artifacts".to_string()]);
        let info = TokenInfo::from(token);
        assert!(!info.is_revoked);
        assert!(info.revoked_at.is_none());
    }

    // -----------------------------------------------------------------------
    // scopes_grant_access (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_scopes_grant_access_exact_match() {
        let scopes = vec!["read:artifacts".to_string()];
        assert!(scopes_grant_access(&scopes, "read:artifacts"));
    }

    #[test]
    fn test_scopes_grant_access_wildcard() {
        let scopes = vec!["*".to_string()];
        assert!(scopes_grant_access(&scopes, "read:artifacts"));
        assert!(scopes_grant_access(&scopes, "write:repositories"));
    }

    #[test]
    fn test_scopes_grant_access_admin() {
        let scopes = vec!["admin".to_string()];
        assert!(scopes_grant_access(&scopes, "delete:artifacts"));
    }

    #[test]
    fn test_scopes_grant_access_no_match() {
        let scopes = vec!["read:artifacts".to_string()];
        assert!(!scopes_grant_access(&scopes, "write:artifacts"));
    }

    #[test]
    fn test_scopes_grant_access_empty_scopes() {
        let scopes: Vec<String> = vec![];
        assert!(!scopes_grant_access(&scopes, "read:artifacts"));
    }

    // -----------------------------------------------------------------------
    // #2989 bare-parent satisfaction matrix. Broad-covers-specific ONLY:
    // held bare `write` satisfies colon-form `write:*` requirements, but a
    // held colon-form scope satisfies neither a bare requirement nor a
    // colon-form requirement for a different resource.
    // -----------------------------------------------------------------------

    #[test]
    fn test_scopes_grant_access_bare_parent_satisfies_colon_required() {
        // held global `write` -> satisfies required `write:artifacts`
        let scopes = vec!["write".to_string()];
        assert!(scopes_grant_access(&scopes, "write:artifacts"));
        assert!(scopes_grant_access(&scopes, "write:repositories"));
        // ...but not a different action family.
        assert!(!scopes_grant_access(&scopes, "read:artifacts"));
        assert!(!scopes_grant_access(&scopes, "delete:artifacts"));
    }

    #[test]
    fn test_scopes_grant_access_colon_held_does_not_satisfy_bare_required() {
        // held `write:artifacts` must NOT satisfy bare `write` — bare `write`
        // still gates non-artifact writes (repo settings, groups, projects).
        let scopes = vec!["write:artifacts".to_string()];
        assert!(!scopes_grant_access(&scopes, "write"));
    }

    #[test]
    fn test_scopes_grant_access_colon_held_does_not_cross_resources() {
        // held `write:repositories` must NOT satisfy `write:artifacts` and
        // vice versa: specific never satisfies a different specific.
        let repo_write = vec!["write:repositories".to_string()];
        assert!(!scopes_grant_access(&repo_write, "write:artifacts"));
        let artifact_write = vec!["write:artifacts".to_string()];
        assert!(!scopes_grant_access(&artifact_write, "write:repositories"));
    }

    #[test]
    fn test_scopes_grant_access_read_never_satisfies_write() {
        for held in [vec!["read".to_string()], vec!["read:artifacts".to_string()]] {
            assert!(!scopes_grant_access(&held, "write"));
            assert!(!scopes_grant_access(&held, "write:artifacts"));
        }
    }

    #[test]
    fn test_scopes_grant_access_bare_read_satisfies_colon_read() {
        // Symmetric bare-parent rule for the read family.
        let scopes = vec!["read".to_string()];
        assert!(scopes_grant_access(&scopes, "read:artifacts"));
    }

    // -----------------------------------------------------------------------
    // compute_expiry (extracted pure function)
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_expiry_some() {
        let expiry = compute_expiry(Some(30));
        assert!(expiry.is_some());
        let diff = expiry.unwrap() - Utc::now();
        assert!(diff.num_days() >= 29 && diff.num_days() <= 30);
    }

    #[test]
    fn test_compute_expiry_none() {
        assert!(compute_expiry(None).is_none());
    }

    // -----------------------------------------------------------------------
    // TokenStats structure
    // -----------------------------------------------------------------------

    #[test]
    fn test_token_stats_serialization() {
        let stats = TokenStats {
            total: 10,
            expired: 2,
            used_last_24h: 5,
            never_used: 3,
        };
        let json = serde_json::to_value(&stats).unwrap();
        assert_eq!(json["total"], 10);
        assert_eq!(json["expired"], 2);
        assert_eq!(json["used_last_24h"], 5);
        assert_eq!(json["never_used"], 3);
    }

    // -----------------------------------------------------------------------
    // TokenValidation structure
    // -----------------------------------------------------------------------

    #[test]
    fn test_token_validation_serialization() {
        let valid = TokenValidation {
            is_valid: true,
            user_id: Some(Uuid::new_v4()),
            scopes: vec!["read:artifacts".to_string()],
            expires_in: Some(3600),
            error: None,
        };
        let json = serde_json::to_value(&valid).unwrap();
        assert_eq!(json["is_valid"], true);
        assert!(json["user_id"].is_string());
        assert!(json["error"].is_null());

        let invalid = TokenValidation {
            is_valid: false,
            user_id: None,
            scopes: vec![],
            expires_in: None,
            error: Some("Token expired".to_string()),
        };
        let json = serde_json::to_value(&invalid).unwrap();
        assert_eq!(json["is_valid"], false);
        assert!(json["user_id"].is_null());
        assert_eq!(json["error"], "Token expired");
    }

    // -----------------------------------------------------------------------
    // Token-minting endpoint surface pin (issue #1315, epic #1617 -> #1615)
    //
    // WHY THIS CONSTANT PIN IS LOAD-BEARING
    // -------------------------------------
    // Every token-minting HTTP handler ultimately calls the single mint
    // primitive `AuthService::generate_api_token`. Each such handler MUST,
    // before minting, refuse admin-class scopes from a non-admin caller --
    // either by funnelling the requested scopes through
    // `enforce_admin_only_scopes` (self-or-admin endpoints), or by gating the
    // whole handler behind `require_admin` (admin-only endpoints).
    //
    // PRs #1261 and #1306 patched the scope-content policy on each existing
    // endpoint individually. The structural risk #1315 guards against is that
    // a future, additional token-minting endpoint silently re-opens the
    // privilege-escalation hole because the author forgot the reject rule.
    //
    // This test re-derives the set of production token-minting handlers
    // straight from source (every `generate_api_token` call site in
    // `api/handlers`, excluding `#[cfg(test)]` modules) and asserts it equals
    // the reviewed `EXPECTED` set below. Adding a new token-minting endpoint
    // fails this test until `EXPECTED` is updated -- forcing a deliberate,
    // reviewed change. It also asserts each pinned handler still references its
    // required reject rule, so the guard cannot be quietly removed.
    //
    // This runs in `cargo test --lib` (no database needed) and is the Rust-side
    // companion to the CI grep gate at
    // `scripts/ci/check-token-mint-surface.sh`.
    // -----------------------------------------------------------------------

    /// Strip `#[cfg(test)]` module bodies so only production source remains.
    /// Mirrors the cfg(test)-skipping logic in the CI gate.
    fn strip_test_modules(src: &str) -> String {
        let mut out = String::new();
        let mut in_test = false;
        let mut test_depth: i32 = 0;
        let mut depth: i32 = 0;
        let mut pending_cfg_test = false;
        for line in src.lines() {
            let stripped = line.trim();
            let braces =
                |s: &str| -> i32 { s.matches('{').count() as i32 - s.matches('}').count() as i32 };
            if !in_test {
                if stripped.starts_with("#[cfg(test)]") {
                    pending_cfg_test = true;
                } else if pending_cfg_test && stripped.contains("mod ") {
                    if line.contains('{') {
                        in_test = true;
                        test_depth = depth;
                        depth += braces(line);
                        pending_cfg_test = false;
                        continue;
                    }
                } else if !stripped.is_empty()
                    && !stripped.starts_with("//")
                    && pending_cfg_test
                    && !stripped.contains("mod ")
                {
                    pending_cfg_test = false;
                }
            }
            if in_test {
                depth += braces(line);
                if depth <= test_depth {
                    in_test = false;
                }
                continue;
            }
            depth += braces(line);
            // Drop trailing line comments so a `// generate_api_token` note
            // never counts as a mint site.
            let code = line.split("//").next().unwrap_or("");
            out.push_str(code);
            out.push('\n');
        }
        out
    }

    #[test]
    fn token_mint_endpoint_surface_is_pinned() {
        use std::collections::BTreeMap;

        // The reviewed set: handler file -> required reject-rule marker.
        //   enforce_admin_only_scopes => self-or-admin endpoint that screens
        //                                requested scopes.
        //   require_admin             => admin-only endpoint (mint unreachable
        //                                by non-admins).
        // To add a token-minting endpoint, add it here in the same PR that
        // adds the route -- the deliberate review #1315 requires.
        let expected: BTreeMap<&str, &str> = BTreeMap::from([
            ("auth.rs", "enforce_admin_only_scopes"), // POST /api/v1/auth/tokens
            ("profile.rs", "enforce_admin_only_scopes"), // POST /api/v1/profile/access-tokens
            ("users.rs", "enforce_admin_only_scopes"), // POST /api/v1/users/:id/tokens
            ("repo_tokens.rs", "enforce_admin_only_scopes"), // POST /api/v1/repositories/:key/tokens
            ("service_accounts.rs", "require_admin"), // POST /api/v1/service-accounts/:id/tokens
        ]);

        let handlers_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/handlers");

        // Derive production mint sites straight from source.
        let mut found: BTreeMap<String, String> = BTreeMap::new();
        for entry in std::fs::read_dir(&handlers_dir).expect("read handlers dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("file name")
                .to_string();
            let raw = std::fs::read_to_string(&path).expect("read handler");
            let production = strip_test_modules(&raw);
            if production.contains("generate_api_token") {
                found.insert(name, raw);
            }
        }

        let found_names: Vec<&str> = found.keys().map(String::as_str).collect();
        let expected_names: Vec<&str> = expected.keys().copied().collect();
        assert_eq!(
            found_names, expected_names,
            "token-minting endpoint surface drift (#1315): the set of handlers \
             calling generate_api_token changed. If you added a new \
             token-minting endpoint, add it to `expected` here AND to \
             scripts/ci/check-token-mint-surface.sh, and ensure it enforces a \
             reject rule. If you removed one, drop it from both."
        );

        // Each pinned handler must still carry its required reject rule.
        for (name, raw) in &found {
            let marker = expected[name.as_str()];
            assert!(
                raw.contains(marker),
                "token-minting endpoint {name} is pinned to use `{marker}` but \
                 that reject rule is absent -- the privilege-escalation guard \
                 appears to have been removed or weakened (#1315)."
            );
        }
    }
}
