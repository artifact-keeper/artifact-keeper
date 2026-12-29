//! gRPC authentication and authorization interceptor.
//!
//! Validates JWT tokens from the `authorization` metadata field on all gRPC
//! requests. In addition to authentication (valid token, correct type), the
//! interceptor requires an effective admin. All current gRPC services (SBOM, CVE
//! History, Security Policy) are admin-only operations, matching the HTTP layer's
//! `admin_middleware` behaviour.
//!
//! "Effective admin" is the REST rule, taken from the same code
//! (`AuthExtension::from(Claims)`, `api/middleware/auth.rs`): a live admin user
//! presenting a credential whose scope ceiling grants the `admin` scope and that
//! is not restricted to some repositories (GHSA-vvc3, GHSA-8jr5, #3901).
//!
//! On top of the admin floor, the interceptor stamps the principal into the
//! request extensions as a [`GrpcPrincipal`]. Per-method authorization is then
//! enforced by each service method calling [`authorize_grpc_scope`] as its first
//! line, mirroring the REST layer's `AuthExtension::has_scope` / `require_scope`.
//! A method-agnostic tonic `Request<()>` interceptor cannot see the gRPC method
//! path, so the required scope must be selected per-method at the handler, not
//! in the interceptor.

use jsonwebtoken::{decode, DecodingKey};
use sqlx::PgPool;
use tonic::{Request, Status};

use crate::services::auth_service::Claims;

/// Authenticated principal stamped into the gRPC request extensions by the
/// interceptor. Carries the effective admin role and the token's action-scope
/// ceiling so per-method authorization ([`authorize_grpc_scope`]) can mirror the
/// REST `AuthExtension` without re-decoding the JWT.
#[derive(Clone, Debug)]
pub struct GrpcPrincipal {
    /// Effective admin: the live server-side role (re-derived from the DB when a
    /// pool is wired), and only if the token grants `admin` and is not
    /// restricted to some repositories.
    pub is_admin: bool,
    /// Action-scope ceiling copied from `Claims.scopes`. `None` = interactive/full
    /// token (no scope restriction); `Some(list)` = allowlist evaluated by
    /// `token_service::scopes_grant_access` (exact match | `*` | `admin`).
    pub scopes: Option<Vec<String>>,
    /// The token's subject.
    pub user_id: uuid::Uuid,
    /// The repositories the token is restricted to, from
    /// `Claims.allowed_repo_ids`.
    pub allowed_repo_ids: crate::models::access_scope::AccessScope,
}

/// Per-method scope authorizer for the gRPC plane. Mirrors REST's
/// `AuthExtension::has_scope` / `require_scope`: `None` scopes (interactive/full
/// token) pass everything; `Some(list)` delegates to the canonical
/// `token_service::scopes_grant_access` (exact | `*` | `admin`) so the two planes
/// share one wildcard policy and cannot drift.
///
/// A missing principal fails closed (`Unauthenticated`) — this only happens if a
/// method runs without the interceptor having stamped the extension.
#[allow(clippy::result_large_err)]
pub fn authorize_grpc_scope<T>(req: &Request<T>, required: &str) -> Result<(), Status> {
    let principal = req
        .extensions()
        .get::<GrpcPrincipal>()
        .ok_or_else(|| Status::unauthenticated("missing authenticated principal"))?;

    let allowed = match &principal.scopes {
        None => true,
        Some(scopes) => crate::services::token_service::scopes_grant_access(scopes, required),
    };

    if allowed {
        Ok(())
    } else {
        Err(Status::permission_denied(format!(
            "Token does not have required scope: {}",
            required
        )))
    }
}

/// gRPC auth interceptor that validates JWT Bearer tokens and enforces admin authorization.
#[derive(Clone)]
pub struct AuthInterceptor {
    decoding_key: DecodingKey,
    require_admin: bool,
    /// Optional DB pool. When `Some`, the interceptor consults the replica-safe
    /// credential-change watermark (#1173) so a credential change on a peer
    /// replica is honoured even on the gRPC plane. When `None` (e.g. in unit
    /// tests that don't have a DB) the interceptor falls back to the in-memory
    /// fast-path map only.
    db: Option<PgPool>,
}

impl AuthInterceptor {
    /// Create an interceptor that requires admin privileges (default for all
    /// current gRPC services).
    ///
    /// `db` is the shared PostgreSQL pool used for the replica-safe credential
    /// invalidation check. Pass the same pool the rest of the application
    /// uses; pass `None` only in tests that don't want a DB roundtrip.
    pub fn new(jwt_secret: &str, db: Option<PgPool>) -> Self {
        Self {
            decoding_key: DecodingKey::from_secret(jwt_secret.as_bytes()),
            require_admin: true,
            db,
        }
    }

    /// Create an interceptor that only requires authentication, not admin.
    /// Available for future gRPC services that should be accessible to all
    /// authenticated users.
    #[allow(dead_code)]
    pub fn new_auth_only(jwt_secret: &str, db: Option<PgPool>) -> Self {
        Self {
            decoding_key: DecodingKey::from_secret(jwt_secret.as_bytes()),
            require_admin: false,
            db,
        }
    }

    #[allow(clippy::result_large_err)]
    pub fn intercept(&self, req: Request<()>) -> Result<Request<()>, Status> {
        let token = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("Missing or invalid authorization token"))?;

        let validation = crate::services::auth_service::self_minted_validation();
        let mut token_data = decode::<Claims>(token, &self.decoding_key, &validation)
            .map_err(|e| Status::unauthenticated(format!("Invalid token: {}", e)))?;

        if token_data.claims.token_type != "access" {
            return Err(Status::unauthenticated("Invalid token type"));
        }
        // A per-scan token is valid only on the OCI pull routes, which enforce
        // its repository pin (GHSA-6cjp-mm5w-47wx).
        if crate::services::auth_service::refuse_scan_token(&token_data.claims).is_err() {
            return Err(Status::unauthenticated("Invalid token type"));
        }

        // Check whether the token has been invalidated (e.g. password change,
        // credential rotation). On replica deployments, fall through to the
        // DB-backed watermark so a change made on a peer replica is honoured
        // here too (#1173 / PR #1190 review). tonic interceptors are sync;
        // we run the async DB check via `block_in_place` which is safe on
        // the multi-threaded runtime tonic always uses.
        //
        // A failed lookup is answered `Unavailable`, as the session-family
        // check below is, never read as "not invalidated": the live-user
        // lookup after it can succeed on its own, so treating the error as
        // "valid" would let a token revoked by a password change, a password
        // reset or a 2FA change through (GHSA-jhj6-4g9j-35h4). REST does the
        // same (`validate_access_token_async` answers 503 or 401).
        let invalidated = if let Some(db) = &self.db {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(
                    crate::services::auth_service::is_token_invalidated_replica_safe(
                        db,
                        token_data.claims.sub,
                        token_data.claims.effective_iat_ms(),
                    ),
                )
            })
            .map_err(|e| {
                tracing::warn!(
                    user_id = %token_data.claims.sub,
                    error = %e,
                    "gRPC credential-change lookup failed; refusing the call"
                );
                Status::unavailable("Credential check unavailable, retry shortly")
            })?
        } else {
            // No DB pool wired (test mode) — fall back to in-memory only.
            crate::services::auth_service::is_token_invalidated(
                token_data.claims.sub,
                token_data.claims.effective_iat_ms(),
            )
        };
        if invalidated {
            return Err(Status::unauthenticated("Token has been revoked"));
        }

        // A signed-out session's access token is refused here as on the HTTP
        // path (#4883): the DB-backed family check when a pool is wired, the
        // in-memory one otherwise.
        for family_id in token_data.claims.session_families() {
            let revoked = match &self.db {
                Some(db) => tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(
                        crate::services::auth_service::is_session_family_revoked(db, family_id),
                    )
                })
                .map_err(|e| Status::unavailable(format!("Session lookup failed: {}", e)))?,
                None => {
                    crate::services::auth_service::is_session_family_revoked_in_cache(family_id)
                }
            };
            if revoked {
                return Err(Status::unauthenticated("Token has been revoked"));
            }
        }

        // Re-derive `is_admin` from the live server-side role. The JWT claim is
        // client-supplied and must not be the authorization source of truth: a
        // validly-signed token forged for a real low-priv subject with
        // `is_admin:true` must NOT be granted admin here either. When a DB pool
        // is wired we overwrite the claim with the live `users.is_admin`
        // (mirroring `validate_access_token_async`); a missing active row means
        // the subject is gone/deactivated and is rejected. In test mode
        // (`db = None`) there is no DB to consult, so we keep trusting the
        // claim, matching the in-memory invalidation fallback above.
        if let Some(db) = &self.db {
            let live_authz = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(
                    crate::services::auth_service::fetch_live_user_authz(db, token_data.claims.sub),
                )
            })
            .map_err(|e| Status::internal(format!("Authorization lookup failed: {}", e)))?;
            match live_authz {
                // A flagged account (forced, reset or expired password) may
                // only change its password, which is not a gRPC method. REST
                // answers it with 428 on every route but the recovery ones,
                // whatever the credential (GHSA-fhj2-x932-g4pv). A lookup
                // error already fails closed above.
                Some(authz) if authz.must_change_password => {
                    return Err(Status::failed_precondition(
                        "Password change required: rotate your password before continuing",
                    ));
                }
                Some(authz) => {
                    token_data.claims.is_admin = authz.is_admin;
                    token_data.claims.is_service_account = authz.is_service_account;
                }
                None => {
                    return Err(Status::unauthenticated(
                        "Token subject is no longer an active user",
                    ));
                }
            }
        }

        // The REST principal for these claims, so both planes make one decision:
        // this conversion applies the token's scope ceiling and repository
        // restriction to the live role (GHSA-vvc3, GHSA-8jr5).
        let auth = crate::api::middleware::auth::AuthExtension::from(token_data.claims);

        // Authorization: reject non-admin users when admin is required.
        // This mirrors the HTTP admin_middleware check.
        if self.require_admin && !auth.is_admin {
            return Err(Status::permission_denied("Admin access required"));
        }

        // Stamp the authenticated principal so each service method can enforce
        // its required scope via `authorize_grpc_scope`, mirroring REST's
        // `has_scope`.
        let mut req = req;
        req.extensions_mut().insert(GrpcPrincipal {
            is_admin: auth.is_admin,
            scopes: auth.scopes,
            user_id: auth.user_id,
            allowed_repo_ids: auth.allowed_repo_ids,
        });

        Ok(req)
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use uuid::Uuid;

    /// Shared builder for the test `Claims` values used across this module's
    /// token helpers. Keeping the (long) field list in one place avoids a
    /// copy-paste clone between `make_token` and `make_token_for_sub`.
    fn test_claims(sub: Uuid, is_admin: bool, token_type: &str, iat_ms: Option<i64>) -> Claims {
        Claims {
            sub,
            username: "testuser".to_string(),
            email: "test@example.com".to_string(),
            is_admin,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: chrono::Utc::now().timestamp(),
            iat_ms,
            exp: chrono::Utc::now().timestamp() + 3600,
            token_type: token_type.to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        }
    }

    fn make_token(jwt_secret: &str, is_admin: bool, token_type: &str) -> String {
        let claims = test_claims(Uuid::new_v4(), is_admin, token_type, None);
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(jwt_secret.as_bytes()),
        )
        .unwrap()
    }

    fn request_with_token(token: &str) -> Request<()> {
        let mut req = Request::new(());
        req.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", token).parse().unwrap(),
        );
        req
    }

    // -----------------------------------------------------------------------
    // Authentication tests (token validation)
    // -----------------------------------------------------------------------

    #[test]
    fn test_missing_authorization_header() {
        let interceptor = AuthInterceptor::new("secret", None);
        let req = Request::new(());
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("Missing"));
    }

    #[test]
    fn test_invalid_token() {
        let interceptor = AuthInterceptor::new("secret", None);
        let req = request_with_token("not-a-valid-jwt");
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("Invalid token"));
    }

    #[test]
    fn test_wrong_token_type_rejected() {
        let token = make_token("secret", true, "refresh");
        let interceptor = AuthInterceptor::new("secret", None);
        let req = request_with_token(&token);
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("Invalid token type"));
    }

    /// A per-scan token, even one minted for an admin identity, is refused:
    /// it is valid only on the OCI pull routes (GHSA-6cjp-mm5w-47wx).
    #[test]
    fn test_scan_token_rejected() {
        let mut claims = test_claims(Uuid::new_v4(), true, "access", None);
        claims.scan_pull_repo = Some("docker-private-a".to_string());
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        let interceptor = AuthInterceptor::new("secret", None);
        let err = interceptor
            .intercept(request_with_token(&token))
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("Invalid token type"));
    }

    #[test]
    fn test_wrong_secret_rejected() {
        let token = make_token("secret-a", true, "access");
        let interceptor = AuthInterceptor::new("secret-b", None);
        let req = request_with_token(&token);
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    // -----------------------------------------------------------------------
    // Authorization tests (admin check)
    // -----------------------------------------------------------------------

    #[test]
    fn test_admin_user_allowed() {
        let token = make_token("secret", true, "access");
        let interceptor = AuthInterceptor::new("secret", None);
        let req = request_with_token(&token);
        assert!(interceptor.intercept(req).is_ok());
    }

    #[test]
    fn test_non_admin_rejected_by_default() {
        let token = make_token("secret", false, "access");
        let interceptor = AuthInterceptor::new("secret", None);
        let req = request_with_token(&token);
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("Admin access required"));
    }

    #[test]
    fn test_non_admin_allowed_with_auth_only() {
        let token = make_token("secret", false, "access");
        let interceptor = AuthInterceptor::new_auth_only("secret", None);
        let req = request_with_token(&token);
        assert!(interceptor.intercept(req).is_ok());
    }

    #[test]
    fn test_auth_only_still_validates_token_type() {
        let token = make_token("secret", false, "refresh");
        let interceptor = AuthInterceptor::new_auth_only("secret", None);
        let req = request_with_token(&token);
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn test_auth_only_still_validates_token() {
        let interceptor = AuthInterceptor::new_auth_only("secret", None);
        let req = request_with_token("garbage");
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    // -----------------------------------------------------------------------
    // Token invalidation tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_revoked_token_rejected() {
        let user_id = Uuid::new_v4();
        // Issue the token in the past so invalidation timestamp is strictly later
        let iat = chrono::Utc::now().timestamp() - 10;
        let mut claims = test_claims(user_id, true, "access", Some(iat.saturating_mul(1000)));
        claims.iat = iat;
        claims.exp = iat + 3600;
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();

        // Invalidate the user's tokens (timestamp will be now, after iat)
        crate::services::auth_service::invalidate_user_tokens(user_id);

        let interceptor = AuthInterceptor::new("secret", None);
        let req = request_with_token(&token);
        let err = interceptor.intercept(req).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("revoked"));
    }

    // -----------------------------------------------------------------------
    // Admin authorization derives from the live DB role, not the JWT claim.
    // When a DB pool is wired the interceptor re-stamps is_admin from
    // `users.is_admin` before the require_admin gate, so a forged is_admin=true
    // token for a real low-priv subject is denied. DB-backed; skips silently
    // without DATABASE_URL. The interceptor runs the async DB lookup via
    // `block_in_place`, so this test needs a multi-thread runtime.
    // -----------------------------------------------------------------------

    fn make_token_for_sub(jwt_secret: &str, sub: Uuid, is_admin: bool) -> String {
        let mut claims = test_claims(
            sub,
            is_admin,
            "access",
            Some(chrono::Utc::now().timestamp_millis()),
        );
        claims.username = "forged".to_string();
        claims.email = "forged@test.local".to_string();
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(jwt_secret.as_bytes()),
        )
        .unwrap()
    }

    async fn insert_user(pool: &PgPool, is_admin: bool) -> Uuid {
        let id = Uuid::new_v4();
        let username = format!("grpc_{}", &id.to_string()[..8]);
        // `privileges_changed_at` (migration 131, DEFAULT NOW()) is part of
        // the credential-change watermark; backdate it with the other
        // credential columns or tokens minted right after this insert race
        // the watermark and intermittently fail validation under load.
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, failed_login_attempts, password_changed_at, \
             privileges_changed_at, created_at, updated_at) \
             VALUES ($1, $2, $3, 'unused', 'local', $4, true, 0, \
             NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds', \
             NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds')",
        )
        .bind(id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .bind(is_admin)
        .execute(pool)
        .await
        .expect("insert user");
        id
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_grpc_forged_admin_denied_when_db_role_is_non_admin() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        // Make sure the in-memory invalidation cache doesn't short-circuit.
        let low_id = insert_user(&pool, false).await;

        let interceptor = AuthInterceptor::new("secret", Some(pool.clone()));
        let forged = make_token_for_sub("secret", low_id, true);
        let err = interceptor
            .intercept(request_with_token(&forged))
            .unwrap_err();
        assert_eq!(
            err.code(),
            tonic::Code::PermissionDenied,
            "a forged is_admin=true token for a non-admin DB user must be denied"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(low_id)
            .execute(&pool)
            .await;
    }

    /// #5153: the principal is stamped from the token itself. The service tests
    /// insert a `GrpcPrincipal` by hand, so this is what ties them to a real request.
    #[test]
    fn test_intercept_stamps_the_subject_and_repository_restriction() {
        let sub = Uuid::new_v4();
        let repo = Uuid::new_v4();
        let mut claims = test_claims(sub, true, "access", None);
        claims.allowed_repo_ids = Some(vec![repo]);
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .expect("token");
        let mut req = Request::new(());
        req.metadata_mut().insert(
            "authorization",
            format!("Bearer {token}").parse().expect("metadata"),
        );
        // Below the admin gate: a restricted token is not an admin.
        let stamped = AuthInterceptor::new_auth_only("secret", None)
            .intercept(req)
            .expect("a valid token");
        let principal = stamped
            .extensions()
            .get::<GrpcPrincipal>()
            .expect("the principal is stamped");
        assert_eq!(principal.user_id, sub);
        assert_eq!(
            principal.allowed_repo_ids,
            crate::models::access_scope::AccessScope::Restricted(vec![repo])
        );

        // No restriction on the token: none on the principal.
        let unrestricted = encode(
            &Header::default(),
            &test_claims(sub, true, "access", None),
            &EncodingKey::from_secret(b"secret"),
        )
        .expect("token");
        let mut req = Request::new(());
        req.metadata_mut().insert(
            "authorization",
            format!("Bearer {unrestricted}").parse().expect("metadata"),
        );
        let stamped = AuthInterceptor::new("secret", None)
            .intercept(req)
            .expect("a valid admin token");
        assert_eq!(
            stamped
                .extensions()
                .get::<GrpcPrincipal>()
                .expect("stamped")
                .allowed_repo_ids,
            crate::models::access_scope::AccessScope::Admin
        );
    }

    // -----------------------------------------------------------------------
    // authorize_grpc_scope: per-method scope enforcement (mirror of REST
    // AuthExtension::has_scope). Pure, no DB.
    // -----------------------------------------------------------------------

    fn request_with_principal(scopes: Option<Vec<String>>) -> Request<()> {
        let mut req = Request::new(());
        req.extensions_mut().insert(GrpcPrincipal {
            is_admin: true,
            scopes,
            user_id: Uuid::nil(),
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
        });
        req
    }

    #[test]
    fn test_authorize_scope_none_passes_everything() {
        // Interactive / full token (scopes = None) mirrors REST: allowed on any scope.
        let req = request_with_principal(None);
        assert!(authorize_grpc_scope(&req, "read:artifacts").is_ok());
        assert!(authorize_grpc_scope(&req, "write:artifacts").is_ok());
        assert!(authorize_grpc_scope(&req, "delete:artifacts").is_ok());
        assert!(authorize_grpc_scope(&req, "write:repositories").is_ok());
    }

    #[test]
    fn test_authorize_scope_read_only_denied_on_writes() {
        let req = request_with_principal(Some(vec!["read:artifacts".to_string()]));
        assert!(authorize_grpc_scope(&req, "read:artifacts").is_ok());

        for required in ["write:artifacts", "delete:artifacts", "write:repositories"] {
            let err = authorize_grpc_scope(&req, required).unwrap_err();
            assert_eq!(err.code(), tonic::Code::PermissionDenied);
            assert!(err.message().contains(required));
        }
    }

    #[test]
    fn test_authorize_scope_wildcard_passes_everything() {
        let req = request_with_principal(Some(vec!["*".to_string()]));
        assert!(authorize_grpc_scope(&req, "read:artifacts").is_ok());
        assert!(authorize_grpc_scope(&req, "delete:artifacts").is_ok());
        assert!(authorize_grpc_scope(&req, "write:repositories").is_ok());
    }

    #[test]
    fn test_authorize_scope_admin_wildcard_passes_everything() {
        let req = request_with_principal(Some(vec!["admin".to_string()]));
        assert!(authorize_grpc_scope(&req, "read:artifacts").is_ok());
        assert!(authorize_grpc_scope(&req, "delete:artifacts").is_ok());
        assert!(authorize_grpc_scope(&req, "write:repositories").is_ok());
    }

    #[test]
    fn test_authorize_scope_missing_principal_fails_closed() {
        let req = Request::new(());
        let err = authorize_grpc_scope(&req, "read:artifacts").unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    fn signed(claims: &Claims) -> String {
        encode(
            &Header::default(),
            claims,
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap()
    }

    fn scoped_admin_claims(scopes: &[&str]) -> Claims {
        let mut claims = test_claims(Uuid::new_v4(), true, "access", None);
        claims.scopes = Some(scopes.iter().map(|s| s.to_string()).collect());
        claims
    }

    #[test]
    fn test_intercept_stamps_principal_scopes() {
        // Below the admin gate (an auth-only interceptor), the token's ceiling
        // is carried so per-method enforcement sees it.
        let claims = scoped_admin_claims(&["read:artifacts"]);
        let interceptor = AuthInterceptor::new_auth_only("secret", None);
        let req = interceptor
            .intercept(request_with_token(&signed(&claims)))
            .expect("authenticated token should pass");
        let principal = req
            .extensions()
            .get::<GrpcPrincipal>()
            .expect("principal stamped");
        assert_eq!(
            principal.scopes,
            Some(vec!["read:artifacts".to_string()]),
            "the token's scope ceiling must be carried into the request"
        );
        // And it enforces: read passes, write denied.
        assert!(authorize_grpc_scope(&req, "read:artifacts").is_ok());
        assert_eq!(
            authorize_grpc_scope(&req, "write:artifacts")
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
    }

    // -----------------------------------------------------------------------
    // GHSA-vvc3 and GHSA-8jr5 on this plane: a token's scope and its repository
    // restriction bind ahead of admin, decided by the same code as REST.
    // -----------------------------------------------------------------------

    #[test]
    fn test_narrow_scoped_admin_token_is_not_an_admin() {
        let interceptor = AuthInterceptor::new("secret", None);
        for scope in [
            "read:artifacts",
            "write:artifacts",
            "delete:artifacts",
            "read:repositories",
            "write:repositories",
            "delete:repositories",
        ] {
            let token = signed(&scoped_admin_claims(&[scope]));
            let err = interceptor
                .intercept(request_with_token(&token))
                .expect_err(scope);
            assert_eq!(err.code(), tonic::Code::PermissionDenied, "{scope}");
            assert!(err.message().contains("Admin access required"), "{scope}");
        }
        let empty = signed(&scoped_admin_claims(&[]));
        assert!(interceptor.intercept(request_with_token(&empty)).is_err());
    }

    #[test]
    fn test_admin_scope_and_session_tokens_stay_admin() {
        let interceptor = AuthInterceptor::new("secret", None);
        for token in [
            signed(&scoped_admin_claims(&["admin"])),
            signed(&scoped_admin_claims(&["*"])),
            signed(&test_claims(Uuid::new_v4(), true, "access", None)),
        ] {
            let req = interceptor
                .intercept(request_with_token(&token))
                .expect("a full admin credential passes");
            assert!(req.extensions().get::<GrpcPrincipal>().unwrap().is_admin);
        }
    }

    #[test]
    fn test_ceiling_does_not_lift_a_non_admin() {
        let mut claims = scoped_admin_claims(&["admin"]);
        claims.is_admin = false;
        let err = AuthInterceptor::new("secret", None)
            .intercept(request_with_token(&signed(&claims)))
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn test_repository_restricted_admin_token_is_not_an_admin() {
        let interceptor = AuthInterceptor::new("secret", None);
        for scopes in [None, Some("admin"), Some("*")] {
            for repos in [vec![Uuid::new_v4()], vec![]] {
                let mut claims = test_claims(Uuid::new_v4(), true, "access", None);
                claims.scopes = scopes.map(|s| vec![s.to_string()]);
                claims.allowed_repo_ids = Some(repos);
                let err = interceptor
                    .intercept(request_with_token(&signed(&claims)))
                    .expect_err("a repository-restricted token is not an admin");
                assert_eq!(err.code(), tonic::Code::PermissionDenied, "{scopes:?}");
            }
        }
    }

    /// With a live pool the ceiling applies to the database role, not the claim.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_grpc_ceiling_applies_to_the_live_role() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let admin_id = insert_user(&pool, true).await;
        let interceptor = AuthInterceptor::new("secret", Some(pool.clone()));

        let mut claims = test_claims(
            admin_id,
            false,
            "access",
            Some(chrono::Utc::now().timestamp_millis()),
        );
        claims.scopes = Some(vec!["read:artifacts".to_string()]);
        let narrow = interceptor.intercept(request_with_token(&signed(&claims)));
        claims.scopes = Some(vec!["admin".to_string()]);
        let full = interceptor.intercept(request_with_token(&signed(&claims)));

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await;
        assert_eq!(
            narrow.unwrap_err().code(),
            tonic::Code::PermissionDenied,
            "a live admin's narrow token is not an admin"
        );
        assert!(full.is_ok(), "a live admin's admin-scoped token is");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_grpc_real_admin_allowed_with_db() {
        let url = match std::env::var("DATABASE_URL") {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool = match PgPool::connect(&url).await {
            Ok(p) => p,
            Err(_) => return,
        };
        let admin_id = insert_user(&pool, true).await;

        let interceptor = AuthInterceptor::new("secret", Some(pool.clone()));
        // Even a token claiming is_admin=false is re-stamped to the DB truth.
        let token = make_token_for_sub("secret", admin_id, false);
        assert!(
            interceptor.intercept(request_with_token(&token)).is_ok(),
            "a real DB admin must be allowed (is_admin re-stamped from the DB)"
        );

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await;
    }

    /// A signed-out session's access token is refused on gRPC too (#4883);
    /// another session's token is not.
    #[test]
    fn test_4883_signed_out_session_rejected() {
        let interceptor = AuthInterceptor::new("secret", None);
        let token_for = |family_id: Uuid| {
            let mut claims = test_claims(Uuid::new_v4(), true, "access", None);
            claims.family_id = Some(family_id);
            encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret("secret".as_bytes()),
            )
            .unwrap()
        };
        let (signed_out, other) = (Uuid::new_v4(), Uuid::new_v4());
        crate::services::auth_service::mark_session_family_revoked(signed_out);

        let err = interceptor
            .intercept(request_with_token(&token_for(signed_out)))
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(interceptor
            .intercept(request_with_token(&token_for(other)))
            .is_ok());
    }

    /// A JWT exchanged from a signed-out session or a revoked API token (its
    /// `root_family_id`) is refused on gRPC too (GHSA-r977-7gg9-r3gc).
    #[test]
    fn exchanged_jwt_of_a_revoked_root_rejected() {
        let interceptor = AuthInterceptor::new("secret", None);
        let token_for = |root: Uuid| {
            let mut claims = test_claims(Uuid::new_v4(), true, "access", None);
            claims.family_id = Some(Uuid::new_v4());
            claims.root_family_id = Some(root);
            encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret("secret".as_bytes()),
            )
            .unwrap()
        };
        let (revoked, live) = (Uuid::new_v4(), Uuid::new_v4());
        crate::services::auth_service::mark_session_family_revoked(revoked);

        let err = interceptor
            .intercept(request_with_token(&token_for(revoked)))
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(interceptor
            .intercept(request_with_token(&token_for(live)))
            .is_ok());
    }

    // -----------------------------------------------------------------------
    // Forced password change (GHSA-fhj2-x932-g4pv). A login session of an
    // account flagged `must_change_password` (forced, reset or expired) is
    // refused on gRPC as REST answers it with 428. DB-backed; no-op without
    // DATABASE_URL.
    // -----------------------------------------------------------------------

    /// A local user with a known password, `password_changed_at` set
    /// `changed_days_ago` days back. Returns the id and username.
    async fn insert_login_user(
        pool: &PgPool,
        is_admin: bool,
        must_change_password: bool,
        changed_days_ago: i64,
        password: &str,
    ) -> (Uuid, String) {
        let id = Uuid::new_v4();
        let username = format!("grpc_pw_{}", id.simple());
        let hash = crate::services::auth_service::AuthService::hash_password(password)
            .await
            .expect("hash");
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, \
             is_admin, is_active, must_change_password, failed_login_attempts, \
             password_changed_at, privileges_changed_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, 'local', $5, true, $6, 0, \
             NOW() - make_interval(days => $7::int), NOW() - INTERVAL '60 seconds', \
             NOW() - INTERVAL '60 seconds', NOW() - INTERVAL '60 seconds')",
        )
        .bind(id)
        .bind(&username)
        .bind(format!("{username}@test.local"))
        .bind(hash)
        .bind(is_admin)
        .bind(must_change_password)
        .bind(changed_days_ago as i32)
        .execute(pool)
        .await
        .expect("insert login user");
        (id, username)
    }

    /// The access token of a password login, through the real login path.
    async fn login_access_token(
        pool: &PgPool,
        config: crate::config::Config,
        username: &str,
        password: &str,
    ) -> String {
        let svc = crate::services::auth_service::AuthService::new(
            pool.clone(),
            std::sync::Arc::new(config),
        );
        svc.authenticate(username, password)
            .await
            .expect("password login issues a session")
            .1
            .access_token
    }

    async fn delete_user(pool: &PgPool, id: Uuid) {
        let _ = sqlx::query("DELETE FROM refresh_token_jti WHERE user_id = $1")
            .bind(id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forced_password_change_admin_session_refused_until_changed() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let config = crate::config::Config::test_config();
        let password = "Correct!Horse9Battery";
        let (admin, admin_name) = insert_login_user(&pool, true, true, 1, password).await;
        let (plain, plain_name) = insert_login_user(&pool, false, false, 1, password).await;
        let interceptor = AuthInterceptor::new(&config.jwt_secret, Some(pool.clone()));

        let token = login_access_token(&pool, config.clone(), &admin_name, password).await;
        let flagged = interceptor.intercept(request_with_token(&token));
        sqlx::query("UPDATE users SET must_change_password = false WHERE id = $1")
            .bind(admin)
            .execute(&pool)
            .await
            .expect("clear flag");
        let cleared = interceptor.intercept(request_with_token(&token));
        let plain_token = login_access_token(&pool, config.clone(), &plain_name, password).await;
        let non_admin = interceptor.intercept(request_with_token(&plain_token));
        delete_user(&pool, admin).await;
        delete_user(&pool, plain).await;

        let err = flagged.expect_err("a flagged admin's login session is refused");
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
        assert!(
            err.message().contains("Password change required"),
            "{err:?}"
        );
        assert!(
            cleared.is_ok(),
            "control: accepted once the flag is cleared"
        );
        assert_eq!(
            non_admin.expect_err("control: a non-admin").code(),
            tonic::Code::PermissionDenied
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_password_admin_session_refused() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let config = crate::config::Config {
            password_expiry_days: 90,
            ..crate::config::Config::test_config()
        };
        let password = "Correct!Horse9Battery";
        let (admin, admin_name) = insert_login_user(&pool, true, false, 400, password).await;
        let interceptor = AuthInterceptor::new(&config.jwt_secret, Some(pool.clone()));

        let token = login_access_token(&pool, config.clone(), &admin_name, password).await;
        let flag: bool = sqlx::query_scalar("SELECT must_change_password FROM users WHERE id = $1")
            .bind(admin)
            .fetch_one(&pool)
            .await
            .expect("flag");
        let result = interceptor.intercept(request_with_token(&token));
        delete_user(&pool, admin).await;

        assert!(flag, "setup: the login flagged the expired password");
        assert_eq!(
            result
                .expect_err("an expired admin's login session is refused")
                .code(),
            tonic::Code::FailedPrecondition
        );
    }

    /// Every gRPC method is admin-only, like the REST admin routes, which
    /// answer a flagged account with 428 whatever the credential. So a
    /// scope-carrying access token (exchanged from an API token) of a flagged
    /// account is refused too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flagged_account_scoped_token_refused() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let (admin, _) = insert_login_user(&pool, true, true, 1, "Correct!Horse9Battery").await;
        let mut claims = test_claims(
            admin,
            true,
            "access",
            Some(chrono::Utc::now().timestamp_millis()),
        );
        claims.scopes = Some(vec!["*".to_string()]);
        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret("secret".as_bytes()),
        )
        .unwrap();
        let interceptor = AuthInterceptor::new("secret", Some(pool.clone()));
        let flagged = interceptor.intercept(request_with_token(&token));
        sqlx::query("UPDATE users SET must_change_password = false WHERE id = $1")
            .bind(admin)
            .execute(&pool)
            .await
            .expect("clear flag");
        let cleared = interceptor.intercept(request_with_token(&token));
        delete_user(&pool, admin).await;

        assert_eq!(
            flagged.expect_err("refused").code(),
            tonic::Code::FailedPrecondition
        );
        assert!(
            cleared.is_ok(),
            "control: accepted once the flag is cleared"
        );
    }

    // -----------------------------------------------------------------------
    // GHSA-jhj6-4g9j-35h4: a failed credential-change (watermark) lookup
    // refuses the call instead of reading as "not invalidated". Each test runs
    // on its own database (`try_isolated_pool`) and compares the gRPC
    // interceptor with the REST `auth_middleware` on the same token.
    // -----------------------------------------------------------------------
    mod watermark_lookup_error {
        use super::*;
        use axum::http::StatusCode;
        use axum::{routing::any, Router};
        use std::sync::Arc;
        use tower::ServiceExt;

        fn secret() -> String {
            crate::config::Config::test_config().jwt_secret
        }

        fn token(sub: Uuid) -> String {
            let claims = test_claims(
                sub,
                true,
                "access",
                Some(chrono::Utc::now().timestamp_millis()),
            );
            encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(secret().as_bytes()),
            )
            .unwrap()
        }

        /// `ACCEPTED`, or the status code and message.
        fn grpc(pool: &PgPool, token: &str) -> String {
            match AuthInterceptor::new(&secret(), Some(pool.clone()))
                .intercept(request_with_token(token))
            {
                Ok(_) => "ACCEPTED".to_string(),
                Err(s) => format!("{:?} {}", s.code(), s.message()),
            }
        }

        fn code(outcome: &str) -> &str {
            outcome.split(' ').next().unwrap_or("")
        }

        async fn rest(pool: &PgPool, token: &str) -> String {
            let svc = Arc::new(crate::services::auth_service::AuthService::new(
                pool.clone(),
                Arc::new(crate::config::Config::test_config()),
            ));
            let app = Router::new()
                .route("/api/v1/repositories", any(|| async { "ok" }))
                .layer(axum::middleware::from_fn_with_state(
                    svc,
                    crate::api::middleware::auth::auth_middleware,
                ));
            let req = axum::http::Request::builder()
                .uri("/api/v1/repositories")
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap();
            let status = app.oneshot(req).await.unwrap().status();
            if status == StatusCode::OK {
                "ACCEPTED".to_string()
            } else {
                status.to_string()
            }
        }

        async fn sql(pool: &PgPool, q: &str) {
            sqlx::query(sqlx::AssertSqlSafe(q.to_string()))
                .execute(pool)
                .await
                .unwrap_or_else(|e| panic!("{q}: {e}"));
        }

        /// The next check reads the database, not this process's cache.
        fn uncached(id: Uuid) {
            crate::services::auth_service::forget_cached_credential_watermark(id);
        }

        /// An admin whose token was issued before a password change made on
        /// another replica (only the database knows about it). Returns the
        /// user id and the token, with the fresh and revoked controls checked.
        async fn revoked_admin(pool: &PgPool) -> (Uuid, String) {
            let id = insert_user(pool, true).await;
            let tok = token(id);
            uncached(id);
            assert_eq!(grpc(pool, &tok), "ACCEPTED", "control: fresh token, gRPC");
            uncached(id);
            assert_eq!(
                rest(pool, &tok).await,
                "ACCEPTED",
                "control: fresh token, REST"
            );
            // Later than the token, past the 2 s clock-skew allowance.
            sql(
                pool,
                &format!(
                    "UPDATE users SET password_changed_at = NOW() + INTERVAL '3 seconds' \
                     WHERE id = '{id}'"
                ),
            )
            .await;
            uncached(id);
            assert_eq!(
                code(&grpc(pool, &tok)),
                "Unauthenticated",
                "control: revoked, gRPC"
            );
            uncached(id);
            assert_eq!(
                rest(pool, &tok).await,
                "401 Unauthorized",
                "control: revoked, REST"
            );
            (id, tok)
        }

        /// The watermark read fails (one of its columns is missing) while
        /// the live-user lookup that follows still works.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_failed_watermark_read_refuses_a_revoked_token() {
            let Some(iso) = crate::testing::try_isolated_pool().await else {
                return;
            };
            let pool = iso.pool.clone();
            let (id, tok) = revoked_admin(&pool).await;

            sql(
                &pool,
                "ALTER TABLE users RENAME COLUMN privileges_changed_at TO hidden_for_test",
            )
            .await;
            uncached(id);
            let lookup = crate::services::auth_service::is_token_invalidated_replica_safe(
                &pool,
                id,
                chrono::Utc::now().timestamp_millis(),
            )
            .await;
            uncached(id);
            let broken = grpc(&pool, &tok);
            uncached(id);
            let broken_rest = rest(&pool, &tok).await;
            sql(
                &pool,
                "ALTER TABLE users RENAME COLUMN hidden_for_test TO privileges_changed_at",
            )
            .await;
            uncached(id);
            let restored = grpc(&pool, &tok);
            eprintln!(
                "watermark read failing: gRPC {broken:?}, REST {broken_rest:?}; \
                 restored: gRPC {restored:?}"
            );

            assert!(lookup.is_err(), "the watermark read must fail here");
            assert_eq!(code(&broken), "Unavailable", "gRPC: {broken}");
            assert_ne!(broken_rest, "ACCEPTED");
            assert_eq!(code(&restored), "Unauthenticated", "control: {restored}");
        }

        /// The watermark read times out on a saturated pool and the next
        /// read gets the connection back. One connection, 300 ms acquire
        /// timeout; a holder keeps it for 450 ms.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_saturated_pool_refuses_a_revoked_token() {
            let Some(iso) = crate::testing::try_isolated_pool().await else {
                return;
            };
            let (id, tok) = revoked_admin(&iso.pool).await;
            let small = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(std::time::Duration::from_millis(300))
                .connect_with((*iso.pool.connect_options()).clone())
                .await
                .unwrap();
            let hold = |p: PgPool| async move {
                let c = p.acquire().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(450)).await;
                drop(c);
            };

            uncached(id);
            let h = tokio::spawn(hold(small.clone()));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let busy = grpc(&small, &tok);
            h.await.unwrap();

            uncached(id);
            let h = tokio::spawn(hold(small.clone()));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let busy_rest = rest(&small, &tok).await;
            h.await.unwrap();

            uncached(id);
            let idle = grpc(&small, &tok);
            eprintln!(
                "pool saturated during the watermark read: gRPC {busy:?}, REST {busy_rest:?}; \
                 idle: gRPC {idle:?}"
            );

            assert_eq!(code(&busy), "Unavailable", "gRPC: {busy}");
            assert_eq!(busy_rest, "503 Service Unavailable");
            assert_eq!(code(&idle), "Unauthenticated", "control: {idle}");
        }
    }
}
