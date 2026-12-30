//! GHSA-v8qm-gcx3-v24j: `GET /api/v1/events/stream` follows the state of the
//! credential that opened it. Every request goes through `create_router` with
//! really minted credentials. Under test the credential is checked again every
//! two seconds instead of thirty.

// The whole module is a `#[cfg(test)] mod` block so that
// `scripts/ci/check-token-mint-surface.sh` (#1315) recognises its
// `generate_api_token` calls as test-only.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::{Body, BodyDataStream};
    use axum::http::{Request, StatusCode};
    use futures::StreamExt;
    use tower::ServiceExt;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;
    use crate::services::auth_service::AuthService;
    use crate::services::event_bus::DomainEvent;

    /// Longer than one credential check under test.
    const PAST_A_CHECK: Duration = Duration::from_secs(3);

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        user: Uuid,
    }

    impl Rig {
        /// A user who is an administrator.
        async fn new() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (user, _) = tdh::create_user(&pool).await;
            let rig = Self {
                state: tdh::build_state(pool.clone(), "/tmp"),
                pool,
                user,
            };
            rig.set_admin(true).await;
            Some(rig)
        }

        async fn set_admin(&self, admin: bool) {
            sqlx::query("UPDATE users SET is_admin = $2 WHERE id = $1")
                .bind(self.user)
                .bind(admin)
                .execute(&self.pool)
                .await
                .expect("set is_admin");
        }

        fn auth_service(&self) -> AuthService {
            AuthService::new(self.pool.clone(), Arc::new(self.state.config.clone()))
        }

        /// Open the stream and read its first event.
        async fn open(&self, query: &str, bearer: Option<&str>) -> BodyDataStream {
            let mut req = Request::builder().uri(format!("/api/v1/events/stream{query}"));
            if let Some(bearer) = bearer {
                req = req.header("authorization", bearer);
            }
            let response = crate::api::routes::create_router(self.state.clone())
                .oneshot(req.body(Body::empty()).expect("request"))
                .await
                .expect("infallible");
            assert_eq!(response.status(), StatusCode::OK);
            let mut stream = response.into_body().into_data_stream();
            let first = tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("the stream answers")
                .expect("a first event")
                .expect("readable body");
            assert!(String::from_utf8_lossy(&first).contains("connected"));
            stream
        }

        /// A download ticket of this user, bound to no path.
        async fn ticket(&self, bearer: &str) -> String {
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/auth/ticket")
                .header("authorization", bearer)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"purpose":"stream"}"#))
                .expect("request");
            let app = crate::api::routes::create_router(self.state.clone());
            let (status, body) = tdh::send(app, req).await;
            assert_eq!(status, StatusCode::OK, "mint ticket");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
            body["ticket"].as_str().expect("ticket").to_string()
        }

        /// Publish an event only an administrator may see, with its actor.
        fn publish(&self) {
            self.state.event_bus.publish(DomainEvent::now(
                "group.updated",
                Uuid::new_v4(),
                Some("secret-actor".to_string()),
            ));
        }

        async fn teardown(self) {
            for sql in [
                "DELETE FROM download_tickets WHERE user_id = $1",
                "DELETE FROM api_tokens WHERE user_id = $1",
            ] {
                let _ = sqlx::query(sql).bind(self.user).execute(&self.pool).await;
            }
            tdh::cleanup_user(&self.pool, self.user).await;
        }
    }

    /// What the stream still sends, for up to one second, and whether it ended.
    async fn rest(mut stream: BodyDataStream) -> (String, bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut seen = String::new();
        loop {
            match tokio::time::timeout_at(deadline, stream.next()).await {
                Ok(Some(Ok(chunk))) => seen.push_str(&String::from_utf8_lossy(&chunk)),
                Ok(_) => return (seen, true),
                Err(_) => return (seen, false),
            }
        }
    }

    /// A revoked API token, a deactivated owner and a spent download ticket no
    /// longer hold a stream open, and events published after the check do not
    /// reach them.
    #[tokio::test]
    async fn a_stream_ends_when_its_credential_no_longer_admits() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let auth = rig.auth_service();
        let (token, token_id) = auth
            .generate_api_token(
                rig.user,
                &format!("t-{}", Uuid::new_v4()),
                vec!["admin".to_string()],
                Some(1),
            )
            .await
            .expect("mint token");
        let login = tdh::bearer_for(&rig.state, rig.user).await;
        let ticket = rig.ticket(&login).await;
        let by_token = rig.open("", Some(&format!("Bearer {token}"))).await;
        let by_ticket = rig.open(&format!("?ticket={ticket}"), None).await;

        auth.revoke_api_token(token_id, rig.user)
            .await
            .expect("revoke token");
        tokio::time::sleep(PAST_A_CHECK).await;
        rig.publish();
        let (after_revoke, revoke_ended) = rest(by_token).await;
        let (after_ticket, ticket_ended) = rest(by_ticket).await;

        let by_login = rig.open("", Some(&login)).await;
        sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
            .bind(rig.user)
            .execute(&rig.pool)
            .await
            .expect("deactivate");
        tokio::time::sleep(PAST_A_CHECK).await;
        rig.publish();
        let (after_deactivation, deactivation_ended) = rest(by_login).await;
        rig.teardown().await;

        for (name, seen, ended) in [
            ("revoked token", after_revoke, revoke_ended),
            ("download ticket", after_ticket, ticket_ended),
            ("deactivated owner", after_deactivation, deactivation_ended),
        ] {
            assert!(!seen.contains("group.updated"), "{name} received: {seen}");
            assert!(ended, "{name}: the stream must end");
        }
    }

    /// An administrator who is demoted keeps a stream, but no longer receives
    /// administrator events or the names of actors.
    #[tokio::test]
    async fn a_demoted_administrator_stops_receiving_administrator_events() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let login = tdh::bearer_for(&rig.state, rig.user).await;
        let stream = rig.open("", Some(&login)).await;
        rig.set_admin(false).await;
        tokio::time::sleep(PAST_A_CHECK).await;
        rig.publish();
        rig.state.event_bus.publish(DomainEvent::now(
            "user.updated",
            rig.user,
            Some("secret-actor".to_string()),
        ));
        let (seen, ended) = rest(stream).await;
        rig.teardown().await;

        assert!(!seen.contains("group.updated"), "{seen}");
        assert!(!seen.contains("secret-actor"), "{seen}");
        assert!(seen.contains("user.updated"), "its own event: {seen}");
        assert!(!ended, "the login itself is still valid");
    }

    /// Unchanged: a credential that stays valid keeps its stream across checks.
    #[tokio::test]
    async fn a_valid_credential_keeps_its_stream_across_checks() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let login = tdh::bearer_for(&rig.state, rig.user).await;
        let stream = rig.open("", Some(&login)).await;
        tokio::time::sleep(PAST_A_CHECK).await;
        rig.publish();
        let (seen, ended) = rest(stream).await;
        rig.teardown().await;

        assert!(seen.contains("group.updated"), "{seen}");
        assert!(seen.contains("secret-actor"), "{seen}");
        assert!(!ended);
    }
}
