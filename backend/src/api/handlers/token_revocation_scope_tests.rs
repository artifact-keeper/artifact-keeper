//! GHSA-448r-gfhx-96g2: revoking an API token is bounded by the presenting
//! credential, on each of the four routes that revoke one of the caller's own
//! tokens. Every request goes through `create_router` with really minted
//! credentials.

// The whole module is a `#[cfg(test)] mod` block so that
// `scripts/ci/check-token-mint-surface.sh` (#1315) recognises its
// `generate_api_token` calls as test-only.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::middleware::request_span::with_request_span;
    use crate::api::SharedState;
    use crate::services::auth_service::AuthService;

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        user: Uuid,
    }

    impl Rig {
        async fn new() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (user, _) = tdh::create_user(&pool).await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            Some(Self { pool, state, user })
        }

        async fn token(&self, scopes: &[&str]) -> (String, Uuid) {
            let auth = AuthService::new(self.pool.clone(), Arc::new(self.state.config.clone()));
            let (token, id) = auth
                .generate_api_token(
                    self.user,
                    &format!("t-{}", Uuid::new_v4()),
                    scopes.iter().map(|s| s.to_string()).collect(),
                    Some(1),
                )
                .await
                .expect("mint token");
            (format!("Bearer {token}"), id)
        }

        /// The four routes that revoke `token` of this rig's user.
        fn routes(&self, token: Uuid) -> [String; 4] {
            [
                format!("/api/v1/auth/tokens/{token}"),
                format!("/api/v1/profile/access-tokens/{token}"),
                format!("/api/v1/users/{}/tokens/{token}", self.user),
                format!("/api/v1/users/me/tokens/{token}"),
            ]
        }

        /// `DELETE uri` inside a request scope, as `correlation_id_middleware`
        /// gives every production request.
        async fn delete(&self, bearer: &str, uri: &str) -> StatusCode {
            let req = Request::builder()
                .method("DELETE")
                .uri(uri)
                .header("authorization", bearer)
                .body(Body::empty())
                .expect("request");
            let app = crate::api::routes::create_router(self.state.clone());
            with_request_span(tracing::Span::none(), tdh::send(app, req))
                .await
                .0
        }

        async fn is_live(&self, token: Uuid) -> bool {
            sqlx::query_scalar("SELECT revoked_at IS NULL FROM api_tokens WHERE id = $1")
                .bind(token)
                .fetch_one(&self.pool)
                .await
                .expect("token row")
        }

        async fn teardown(self) {
            for sql in [
                "DELETE FROM api_tokens WHERE user_id = $1",
                "DELETE FROM audit_log WHERE user_id = $1",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(self.user)
                    .execute(&self.pool)
                    .await;
            }
            tdh::cleanup_user(&self.pool, self.user).await;
        }
    }

    /// A read-only token, a publish token, and a token restricted to some
    /// repositories (even one carrying the account scope) are refused on every
    /// route, and the other token stays live.
    #[tokio::test]
    async fn a_scoped_token_cannot_revoke_its_owners_other_tokens() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let (_, victim) = rig.token(&["read:artifacts", "write:artifacts"]).await;
        let (read_only, _) = rig.token(&["read:artifacts", "read:repositories"]).await;
        let (publish, _) = rig.token(&["write:artifacts"]).await;
        let (restricted, restricted_id) = rig.token(&["write:users"]).await;
        crate::services::repo_selector_service::store_token_selector(
            &rig.pool,
            restricted_id,
            &crate::services::repo_selector_service::inherited_token_selector(&[Uuid::new_v4()]),
        )
        .await
        .expect("store selector");

        let mut wrong = Vec::new();
        for (who, bearer) in [
            ("read-only", &read_only),
            ("publish", &publish),
            ("repository-restricted", &restricted),
        ] {
            for uri in rig.routes(victim) {
                let status = rig.delete(bearer, &uri).await;
                if status != StatusCode::FORBIDDEN {
                    wrong.push(format!("{who}: DELETE {uri} -> {status}"));
                }
            }
            // A token that does not exist answers the same.
            let missing = rig.routes(Uuid::new_v4());
            let status = rig.delete(bearer, &missing[0]).await;
            if status != StatusCode::FORBIDDEN {
                wrong.push(format!("{who}: DELETE a missing token -> {status}"));
            }
        }
        let live = rig.is_live(victim).await;
        rig.teardown().await;

        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        assert!(live, "the other token must stay live");
    }

    /// Unchanged: a session revokes any of the user's tokens, a token revokes
    /// itself, and a token with the account scope revokes another.
    #[tokio::test]
    async fn sessions_account_tokens_and_self_revocation_still_work() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let session = tdh::bearer_for(&rig.state, rig.user).await;
        let (account, _) = rig.token(&["write:users"]).await;
        let mut wrong = Vec::new();
        for route in 0..4 {
            let (_, by_session) = rig.token(&["read:artifacts"]).await;
            let (_, by_account) = rig.token(&["read:artifacts"]).await;
            let (own, own_id) = rig.token(&["read:artifacts"]).await;
            for (who, bearer, target) in [
                ("session", &session, by_session),
                ("account token", &account, by_account),
                ("the token itself", &own, own_id),
            ] {
                let uri = rig.routes(target)[route].clone();
                let status = rig.delete(bearer, &uri).await;
                if status != StatusCode::OK || rig.is_live(target).await {
                    wrong.push(format!("{who}: DELETE {uri} -> {status}"));
                }
            }
        }
        rig.teardown().await;
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
