//! Setup mode middleware that locks the API until the admin password is changed.

use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::api::AppState;

/// Middleware that blocks most API requests when setup is required.
///
/// When `state.setup_required` is true, only health/readiness checks,
/// auth endpoints (login, refresh), the password-change endpoint, and
/// the setup status endpoint are allowed. Everything else gets a 403
/// with instructions on how to complete setup.
pub async fn setup_guard(
    State(state): State<Arc<AppState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if !state.setup_required.load(Ordering::Relaxed) {
        return next.run(request).await;
    }

    let path = request.uri().path();

    let is_oci_v2 = super::oci_errors::is_oci_v2_path(path);
    let is_allowed = matches!(
        path,
        "/health"
            | "/healthz"
            | "/ready"
            | "/readyz"
            | "/livez"
            | "/metrics"
            | "/api/v1/setup/status"
    ) || path.starts_with("/api/v1/auth")
        || (path.starts_with("/api/v1/users/") && path.ends_with("/password"));

    if is_allowed {
        return next.run(request).await;
    }

    // This replica still believes setup is pending and would block the
    // request. Re-check the authoritative DB state first: the password
    // change may have been served by a DIFFERENT replica, which cleared
    // only its own in-process flag. Without this re-check every other
    // replica stayed locked (403 SETUP_REQUIRED) until it was restarted
    // (#2492). `setup_still_required` latches the flag to false on
    // confirmation, so the extra query happens at most until the first
    // confirmation and never once setup is known to be complete.
    if !state.setup_still_required().await {
        return next.run(request).await;
    }

    // #3284: a refusal on the OCI surface must be the distribution-spec
    // error envelope, not the REST body below — docker cannot render the
    // REST shape, so an unconfigured instance reported a `docker login`
    // failure with no usable message.
    if is_oci_v2 {
        return super::oci_errors::oci_denied_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            "initial setup is required: change the admin password via the API to unlock the registry",
        );
    }

    // Block everything else
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "SETUP_REQUIRED",
            "message": "Initial setup is required. Change the admin password to unlock the API.",
            "instructions": [
                "1. Read the generated password by exec'ing into the artifact-keeper backend container and running: cat /data/storage/admin.password",
                "   - Docker:     docker exec artifact-keeper-backend cat /data/storage/admin.password && echo",
                "   - Kubernetes: kubectl exec deploy/artifact-keeper-backend -- cat /data/storage/admin.password",
                "2. Login: POST /api/v1/auth/login with {\"username\":\"admin\",\"password\":\"<from-file>\"}",
                "3. Change password: POST /api/v1/users/<id>/password with {\"new_password\":\"<your-password>\"}",
                "4. The API will unlock automatically after the password is changed.",
                "If the password file is missing, restart the container. A new password will be generated automatically.",
                "This flow needs an ACTIVE built-in admin: a deactivated admin cannot log in. For SSO-only deployments set SKIP_ADMIN_PROVISIONING=true and restart to skip the built-in admin and this gate."
            ]
        })),
    )
        .into_response()
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    /// #3284: while setup is pending, a refusal on `/v2` must be the
    /// distribution-spec error envelope so `docker login` renders a usable
    /// message; REST routes keep the instructional SETUP_REQUIRED body.
    #[tokio::test]
    async fn setup_guard_emits_oci_envelope_on_v2_and_rest_shape_elsewhere() {
        // Own database: the gate is keyed on the built-in `admin` username
        // (#4634), which the shared unit-test database may already hold.
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        // Seed the DB-side condition `setup_still_required` re-checks: the
        // built-in admin account must still change its password.
        let admin = crate::api::BUILTIN_ADMIN_USERNAME;
        sqlx::query(
            "INSERT INTO users (username, email, password_hash, is_admin, must_change_password, \
                                setup_pending) \
             VALUES ($1, $2, 'x', true, true, true)",
        )
        .bind(admin)
        .bind(format!("{admin}@test.local"))
        .execute(&pool)
        .await
        .expect("seed admin");

        let dir = std::env::temp_dir().join(format!("ak-setup-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state =
            crate::api::handlers::test_db_helpers::build_state(pool.clone(), dir.to_str().unwrap());
        state
            .setup_required
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let app = axum::Router::new()
            .fallback(|| async { StatusCode::OK })
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                setup_guard,
            ));

        let send = |app: axum::Router, uri: &'static str| async move {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let (status, bytes) = crate::api::handlers::test_db_helpers::send(app, req).await;
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            )
        };

        let (status, body) = send(app.clone(), "/v2/").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body["errors"][0]["code"], "DENIED",
            "OCI surface must get the spec envelope, got: {body}"
        );
        assert!(body.get("error").is_none());

        let (status, body) = send(app.clone(), "/api/v1/repositories").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body["error"], "SETUP_REQUIRED",
            "REST surface keeps the instructional body"
        );

        let _ = sqlx::query("DELETE FROM users WHERE username = $1")
            .bind(admin)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #3723: a deactivated built-in admin cannot log in (local auth filters
    /// on `is_active`), so a pending `must_change_password` on it must not
    /// keep the gate armed. The DB re-check is what every replica consults
    /// before refusing a request, so it has to agree with login.
    #[tokio::test]
    async fn setup_still_required_ignores_inactive_admin_3723() {
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let admin = crate::api::BUILTIN_ADMIN_USERNAME;
        sqlx::query(
            "INSERT INTO users (username, email, password_hash, is_admin, must_change_password, \
                                setup_pending, is_active) \
             VALUES ($1, $2, 'x', true, true, true, false)",
        )
        .bind(admin)
        .bind(format!("{admin}@test.local"))
        .execute(&pool)
        .await
        .expect("seed inactive admin");

        let dir = std::env::temp_dir().join(format!("ak-setup-3723-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state =
            crate::api::handlers::test_db_helpers::build_state(pool.clone(), dir.to_str().unwrap());

        state.setup_required.store(true, Ordering::Relaxed);
        let inactive_still_required = state.setup_still_required().await;
        let latched_off = !state.setup_required.load(Ordering::Relaxed);

        // Control: the same row, active, still gates.
        sqlx::query("UPDATE users SET is_active = true WHERE username = $1")
            .bind(admin)
            .execute(&pool)
            .await
            .expect("reactivate admin");
        state.setup_required.store(true, Ordering::Relaxed);
        let active_still_required = state.setup_still_required().await;

        // Clean up BEFORE asserting: a leaked local pending admin poisons
        // every later run of the bin-side provisioning test on this DB.
        let _ = sqlx::query("DELETE FROM users WHERE username = $1")
            .bind(admin)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            !inactive_still_required,
            "a deactivated admin cannot complete the flow, so it must not keep the gate armed"
        );
        assert!(
            latched_off,
            "the re-check latches the flag off once the DB says nothing is pending"
        );
        assert!(
            active_still_required,
            "an active admin with a pending password change still gates"
        );
    }

    /// #3723, through the real router: with the built-in admin deactivated
    /// and still flagged `must_change_password`, an SSO admin's authenticated
    /// `GET /api/v1/users` must reach the handler rather than the setup 403
    /// -- that listing is how they would find the admin's id to unlock it,
    /// and on `main` it was gated along with everything else.
    #[tokio::test]
    async fn setup_guard_passes_authenticated_request_with_inactive_admin_3723() {
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let admin = crate::api::BUILTIN_ADMIN_USERNAME;
        sqlx::query(
            "INSERT INTO users (username, email, password_hash, is_admin, must_change_password, \
                                setup_pending, is_active) \
             VALUES ($1, $2, 'x', true, true, true, false)",
        )
        .bind(admin)
        .bind(format!("{admin}@test.local"))
        .execute(&pool)
        .await
        .expect("seed inactive admin");

        // The caller: an OIDC-provisioned admin (federated, no local password).
        let sso_id = uuid::Uuid::new_v4();
        let sso_name = format!("setup-3723-oidc-{}", sso_id.simple());
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, external_id, \
                                is_admin, is_active) \
             VALUES ($1, $2, $3, NULL, 'oidc', $4, true, true)",
        )
        .bind(sso_id)
        .bind(&sso_name)
        .bind(format!("{sso_name}@test.local"))
        .bind(format!("oidc|{sso_id}"))
        .execute(&pool)
        .await
        .expect("seed oidc admin");

        let dir = std::env::temp_dir().join(format!("ak-setup-3723-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state =
            crate::api::handlers::test_db_helpers::build_state(pool.clone(), dir.to_str().unwrap());
        state.setup_required.store(true, Ordering::Relaxed);

        let bearer = crate::api::handlers::test_db_helpers::bearer_for(&state, sso_id).await;
        let app = crate::api::routes::create_router(state);
        let mut req = crate::api::handlers::test_db_helpers::get("/api/v1/users".to_string());
        req.headers_mut()
            .insert("authorization", bearer.parse().expect("bearer header"));
        let (status, bytes) = crate::api::handlers::test_db_helpers::send(app, req).await;
        let body = String::from_utf8_lossy(&bytes).into_owned();

        // Clean up BEFORE asserting (see the sibling test).
        let _ = sqlx::query("DELETE FROM users WHERE username = $1 OR id = $2")
            .bind(admin)
            .bind(sso_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            !body.contains("SETUP_REQUIRED"),
            "the setup gate must not block an authenticated admin when the built-in admin \
             is deactivated, got {status}: {body}"
        );
        assert_eq!(status, StatusCode::OK, "body: {body}");
    }

    /// Seed a local admin named `name` that still has to change the password it
    /// was provisioned with, and the given `is_active`, returning its id.
    /// Callers delete it by id.
    async fn seed_pending_local_admin(
        pool: &sqlx::PgPool,
        name: &str,
        is_active: bool,
    ) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        let name = name.to_owned();
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, \
                                must_change_password, setup_pending, is_active) \
             VALUES ($1, $2, $3, 'x', 'local', true, true, true, $4)",
        )
        .bind(id)
        .bind(&name)
        .bind(format!("{name}@test.local"))
        .bind(is_active)
        .execute(pool)
        .await
        .expect("seed pending local admin");
        id
    }

    /// Seed an OIDC-provisioned admin (federated, no local password).
    async fn seed_oidc_admin(pool: &sqlx::PgPool) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        let name = format!("setup-3723-oidc-{}", id.simple());
        sqlx::query(
            "INSERT INTO users (id, username, email, password_hash, auth_provider, external_id, \
                                is_admin, is_active) \
             VALUES ($1, $2, $3, NULL, 'oidc', $4, true, true)",
        )
        .bind(id)
        .bind(&name)
        .bind(format!("{name}@test.local"))
        .bind(format!("oidc|{id}"))
        .execute(pool)
        .await
        .expect("seed oidc admin");
        id
    }

    fn json_request(method: &str, uri: String, bearer: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", bearer)
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// #3723 follow-up: once the gate is latched off for a deactivated admin,
    /// reactivating that admin (`PATCH /api/v1/users/{id}` with
    /// `is_active: true`) recreates the row that arms the gate. The latch
    /// must re-arm on that replica at once, so the very next gated request
    /// is refused again, rather than only at the next restart.
    #[tokio::test]
    async fn setup_guard_rearms_when_pending_admin_is_reactivated_3723() {
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let admin_id =
            seed_pending_local_admin(&pool, crate::api::BUILTIN_ADMIN_USERNAME, false).await;
        let sso_id = seed_oidc_admin(&pool).await;

        let dir = std::env::temp_dir().join(format!("ak-setup-3723-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state =
            crate::api::handlers::test_db_helpers::build_state(pool.clone(), dir.to_str().unwrap());
        // The post-fix steady state: nothing pending, latch off.
        state.setup_required.store(false, Ordering::Relaxed);

        let bearer = crate::api::handlers::test_db_helpers::bearer_for(&state, sso_id).await;
        let app = crate::api::routes::create_router(state);
        let (reactivate_status, _) = crate::api::handlers::test_db_helpers::send(
            app.clone(),
            json_request(
                "PATCH",
                format!("/api/v1/users/{admin_id}"),
                &bearer,
                r#"{"is_active": true}"#,
            ),
        )
        .await;
        let mut req =
            crate::api::handlers::test_db_helpers::get("/api/v1/repositories".to_string());
        req.headers_mut()
            .insert("authorization", bearer.parse().expect("bearer header"));
        let (status, bytes) = crate::api::handlers::test_db_helpers::send(app, req).await;
        let body = String::from_utf8_lossy(&bytes).into_owned();

        // Clean up BEFORE asserting: the reactivated row is an active pending
        // admin, i.e. exactly what arms the gate for every other test.
        let _ = sqlx::query("DELETE FROM users WHERE id = $1 OR id = $2")
            .bind(admin_id)
            .bind(sso_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            reactivate_status,
            StatusCode::OK,
            "reactivation itself succeeds"
        );
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "the next gated request must be refused again after reactivation, got: {body}"
        );
        assert!(
            body.contains("SETUP_REQUIRED"),
            "setup body expected, got: {body}"
        );
    }

    /// #3723 follow-up: with the gate latched off, an ACTIVE admin still
    /// flagged `must_change_password` must not be able to use admin routes
    /// before rotating -- `admin_middleware` has to apply the same 428 that
    /// `auth_middleware` does. Measured on the pre-fix branch: 200, the
    /// pending admin deactivated itself through an admin mutation.
    #[tokio::test]
    async fn admin_route_refuses_pending_admin_with_428_when_gate_latched_off_3723() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        let admin_name = format!("setup-3723-admin-{}", uuid::Uuid::new_v4().simple());
        let admin_id = seed_pending_local_admin(&pool, &admin_name, true).await;

        let dir = std::env::temp_dir().join(format!("ak-setup-3723-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state =
            crate::api::handlers::test_db_helpers::build_state(pool.clone(), dir.to_str().unwrap());
        state.setup_required.store(false, Ordering::Relaxed);

        let bearer = crate::api::handlers::test_db_helpers::bearer_for(&state, admin_id).await;
        let app = crate::api::routes::create_router(state);
        let (status, bytes) = crate::api::handlers::test_db_helpers::send(
            app,
            json_request(
                "PATCH",
                format!("/api/v1/users/{admin_id}"),
                &bearer,
                r#"{"is_active": false}"#,
            ),
        )
        .await;
        let body = String::from_utf8_lossy(&bytes).into_owned();

        // Clean up BEFORE asserting (active pending admin, see above).
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            status,
            StatusCode::PRECONDITION_REQUIRED,
            "a pending admin must be 428'd on an admin route, got {status}: {body}"
        );
    }

    /// #4634: the gate belongs to the built-in `admin` alone. Other admins
    /// created with a temporary password and not yet logged in must neither
    /// keep an armed gate up once `admin` has rotated, nor arm it themselves.
    #[tokio::test]
    async fn setup_still_required_tracks_only_builtin_admin_4634() {
        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let dir = std::env::temp_dir().join(format!("ak-setup-4634-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state =
            crate::api::handlers::test_db_helpers::build_state(pool.clone(), dir.to_str().unwrap());

        // Built-in admin rotated; two other admins still hold a temporary
        // password.
        let admin = crate::api::BUILTIN_ADMIN_USERNAME;
        sqlx::query(
            "INSERT INTO users (username, email, password_hash, auth_provider, is_admin, \
                                must_change_password) \
             VALUES ($1, $2, 'x', 'local', true, false)",
        )
        .bind(admin)
        .bind(format!("{admin}@test.local"))
        .execute(&pool)
        .await
        .expect("seed built-in admin");
        let other_a = seed_pending_local_admin(&pool, "pending-a-4634", true).await;
        let other_b = seed_pending_local_admin(&pool, "pending-b-4634", true).await;

        state.setup_required.store(true, Ordering::Relaxed);
        let others_only_required = state.setup_still_required().await;
        let latched_off = !state.setup_required.load(Ordering::Relaxed);

        // Control: the same state with `admin` itself pending still gates.
        sqlx::query(
            "UPDATE users SET must_change_password = true, setup_pending = true \
             WHERE username = $1",
        )
        .bind(admin)
        .execute(&pool)
        .await
        .expect("flag built-in admin");
        state.setup_required.store(true, Ordering::Relaxed);
        let builtin_still_required = state.setup_still_required().await;

        let _ = sqlx::query("DELETE FROM users WHERE id = $1 OR id = $2")
            .bind(other_a)
            .bind(other_b)
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            !others_only_required,
            "pending non-built-in admins must not hold the gate once `admin` has rotated"
        );
        assert!(latched_off, "the re-check latches the flag off");
        assert!(
            builtin_still_required,
            "a pending built-in admin still gates"
        );
    }

    /// #7430: the real router over a database of its own, with a session of an
    /// SSO admin. The gate is open; the built-in admin is up to the test.
    struct Instance {
        iso: crate::testing::IsolatedDb,
        state: crate::api::SharedState,
        app: axum::Router,
        sso: String,
        _dir: tempfile::TempDir,
    }

    const PASSWORD_7430: &str = "Provisioned-7430!x";

    impl Instance {
        async fn setup() -> Option<Self> {
            use crate::api::handlers::test_db_helpers as tdh;
            let iso = crate::testing::try_isolated_pool().await?;
            let dir = tempfile::tempdir().expect("tempdir");
            let storage = dir.path().to_str().expect("utf-8 path");
            let state = tdh::build_state_with(iso.pool.clone(), storage, |config| {
                config.password_expiry_days = 30;
                config.rate_limit_enabled = false;
            });
            let sso = tdh::bearer_for(&state, seed_oidc_admin(&iso.pool).await).await;
            Some(Self {
                iso,
                app: crate::api::routes::create_router(state.clone()),
                state,
                sso,
                _dir: dir,
            })
        }

        /// Replace the built-in admin by one with these two columns, whose
        /// password is 40 days old.
        async fn seed_admin(&self, must_change: bool, marker: Option<bool>) -> uuid::Uuid {
            let hash = crate::services::auth_service::AuthService::hash_password(PASSWORD_7430)
                .await
                .expect("hash");
            sqlx::query("DELETE FROM users WHERE username = 'admin'")
                .execute(&self.iso.pool)
                .await
                .expect("remove admin");
            sqlx::query_scalar(
                "INSERT INTO users (username, email, password_hash, auth_provider, is_admin, \
                                    must_change_password, setup_pending, password_changed_at) \
                 VALUES ('admin', 'admin@test.local', $1, 'local', true, $2, $3, \
                         NOW() - INTERVAL '40 days') \
                 RETURNING id",
            )
            .bind(hash)
            .bind(must_change)
            .bind(marker)
            .fetch_one(&self.iso.pool)
            .await
            .expect("seed admin")
        }

        async fn send(&self, method: &str, uri: String, bearer: &str, body: &str) -> StatusCode {
            let request = json_request(method, uri, bearer, body);
            crate::api::handlers::test_db_helpers::send(self.app.clone(), request)
                .await
                .0
        }
    }

    #[tokio::test]
    async fn setup_still_required_needs_flag_and_marker_7430() {
        let Some(t) = Instance::setup().await else {
            return;
        };
        for (must_change, marker, required) in [
            (true, Some(true), true),
            // Reset, forced or expired after setup.
            (true, Some(false), false),
            // The same, restored from a backup without the column.
            (true, None, false),
            // Finished through a replica on the previous release.
            (false, Some(true), false),
        ] {
            t.seed_admin(must_change, marker).await;
            t.state.setup_required.store(true, Ordering::Relaxed);
            let answer = t.state.setup_still_required().await;
            assert_eq!(answer, required, "{must_change} {marker:?}");
            let latch = t.state.setup_required.load(Ordering::Relaxed);
            assert_eq!(latch, required, "{must_change} {marker:?}: latch");
        }
    }

    #[tokio::test]
    async fn password_handlers_keep_the_marker_only_for_a_pending_setup_7430() {
        let Some(t) = Instance::setup().await else {
            return;
        };
        let new_password = format!(
            r#"{{"current_password": "{PASSWORD_7430}", "new_password": "Chosen-7430!x"}}"#
        );
        let sign_in = format!(r#"{{"username": "admin", "password": "{PASSWORD_7430}"}}"#);
        for (action, must_change, marker, after) in [
            // During setup.
            ("change", true, Some(true), (false, Some(false))),
            ("reset", true, Some(true), (true, Some(false))),
            ("force", true, Some(true), (true, Some(true))),
            // After setup, with the marker left behind.
            ("reset", false, Some(true), (true, Some(false))),
            ("force", false, Some(true), (true, Some(false))),
            ("expire", false, Some(true), (true, Some(false))),
            // After setup, and restored from a backup without the column.
            ("force", true, Some(false), (true, Some(false))),
            ("force", true, None, (true, None)),
        ] {
            let id = t.seed_admin(must_change, marker).await;
            let (uri, body) = match action {
                "change" => ("/api/v1/users/me/password".into(), new_password.as_str()),
                "reset" => (format!("/api/v1/users/{id}/password/reset"), ""),
                "force" => (format!("/api/v1/users/{id}/force-password-change"), ""),
                _ => ("/api/v1/auth/login".into(), sign_in.as_str()),
            };
            let bearer = if action == "change" {
                crate::api::handlers::test_db_helpers::bearer_for(&t.state, id).await
            } else {
                t.sso.clone()
            };
            let status = t.send("POST", uri, &bearer, body).await;
            assert_eq!(status, StatusCode::OK, "{action}");
            let row: (bool, Option<bool>) = sqlx::query_as(
                "SELECT must_change_password, setup_pending FROM users WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&t.iso.pool)
            .await
            .expect("read admin");
            assert_eq!(row, after, "{action} from {must_change} {marker:?}");
        }
    }

    /// The counterpart of `..._rearms_when_pending_admin_is_reactivated_3723`:
    /// a password reset while the admin is deactivated ends its setup.
    #[tokio::test]
    async fn setup_guard_stays_open_when_a_reset_admin_is_reactivated_7430() {
        let Some(t) = Instance::setup().await else {
            return;
        };
        let id = seed_pending_local_admin(&t.iso.pool, "admin", false).await;
        for (method, path, body) in [
            ("POST", format!("/api/v1/users/{id}/password/reset"), ""),
            (
                "PATCH",
                format!("/api/v1/users/{id}"),
                r#"{"is_active": true}"#,
            ),
            ("GET", "/api/v1/repositories".to_string(), ""),
        ] {
            let status = t.send(method, path.clone(), &t.sso, body).await;
            assert_eq!(status, StatusCode::OK, "{method} {path}");
        }
        assert!(!t.state.setup_required.load(Ordering::Relaxed));
    }

    /// If the database cannot say whether setup is pending, reactivating the
    /// admin arms the gate rather than leaving it open.
    #[tokio::test]
    async fn setup_guard_rearms_when_the_marker_cannot_be_read_7430() {
        let Some(t) = Instance::setup().await else {
            return;
        };
        let id = seed_pending_local_admin(&t.iso.pool, "admin", false).await;
        sqlx::query("ALTER TABLE users DROP COLUMN setup_pending")
            .execute(&t.iso.pool)
            .await
            .expect("break the lookup");
        let path = format!("/api/v1/users/{id}");
        let status = t
            .send("PATCH", path, &t.sso, r#"{"is_active": true}"#)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(t.state.setup_required.load(Ordering::Relaxed));
    }
}
