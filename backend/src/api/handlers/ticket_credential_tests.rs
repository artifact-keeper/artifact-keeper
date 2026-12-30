//! GHSA-232w-gqv5-g79g: a download ticket ends with the credential that minted
//! it. Tickets are minted at `POST /api/v1/auth/ticket` and redeemed on the
//! download route, through `create_router` with really minted credentials and
//! inside a request scope, as `correlation_id_with_proxies_middleware` gives
//! every production request.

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
    use crate::models::access_scope::AccessScope;
    use crate::services::auth_config_service::{AuthConfigService, TicketMinter};
    use crate::services::auth_service::AuthService;

    const PATH: &str = "ticket/file.bin";

    struct Rig {
        fx: tdh::Fixture,
        auth: AuthService,
    }

    impl Rig {
        /// A private repository with one artifact, and a user who may read it.
        async fn new() -> Option<Self> {
            let fx = tdh::Fixture::setup("local", "generic").await?;
            let info =
                tdh::make_repo_info(fx.repo_id, &fx.repo_key, &fx.storage_dir, "local", None);
            tdh::seed_artifact(
                &fx.state,
                &fx.pool,
                &info,
                PATH,
                PATH,
                "file.bin",
                "1",
                "application/octet-stream",
                axum::body::Bytes::from_static(b"bytes"),
                fx.user_id,
            )
            .await;
            let auth = AuthService::new(fx.pool.clone(), Arc::new(fx.state.config.clone()));
            Some(Self { fx, auth })
        }

        async fn token(&self) -> (String, Uuid) {
            let (token, id) = self
                .auth
                .generate_api_token(
                    self.fx.user_id,
                    &format!("t-{}", Uuid::new_v4()),
                    vec!["read:artifacts".to_string()],
                    Some(1),
                )
                .await
                .expect("mint token");
            (format!("Bearer {token}"), id)
        }

        async fn send(
            &self,
            method: &str,
            bearer: Option<&str>,
            uri: &str,
            body: serde_json::Value,
        ) -> (StatusCode, serde_json::Value) {
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json");
            if let Some(bearer) = bearer {
                req = req.header("authorization", bearer);
            }
            let app = crate::api::routes::create_router(self.fx.state.clone());
            let req = req.body(Body::from(body.to_string())).expect("request");
            let (status, body) =
                with_request_span(tracing::Span::none(), tdh::send(app, req)).await;
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        fn download(&self) -> String {
            format!("/api/v1/repositories/{}/download/{PATH}", self.fx.repo_key)
        }

        async fn ticket(&self, bearer: &str) -> String {
            let body = serde_json::json!({"purpose": "download", "resource_path": self.download()});
            let (status, body) = self
                .send("POST", Some(bearer), "/api/v1/auth/ticket", body)
                .await;
            assert_eq!(status, StatusCode::OK, "mint ticket: {body}");
            body["ticket"].as_str().expect("ticket").to_string()
        }

        async fn redeem(&self, ticket: &str) -> StatusCode {
            let uri = format!("{}?ticket={ticket}", self.download());
            self.send("GET", None, &uri, serde_json::Value::Null)
                .await
                .0
        }

        /// Whether the read that does not consume accepts the ticket.
        async fn peek(&self, ticket: &str) -> bool {
            AuthConfigService::peek_download_ticket(&self.fx.pool, ticket)
                .await
                .is_ok()
        }

        async fn teardown(self) {
            for sql in [
                "DELETE FROM download_tickets WHERE user_id = $1",
                "DELETE FROM api_tokens WHERE user_id = $1",
            ] {
                let _ = sqlx::query(sql)
                    .bind(self.fx.user_id)
                    .execute(&self.fx.pool)
                    .await;
            }
            self.fx.teardown().await;
        }
    }

    /// A ticket minted before its API token was revoked, expired or deleted, or
    /// before its session signed out, reads nothing afterwards. The tickets of
    /// another credential of the same user are not affected.
    #[tokio::test]
    async fn a_ticket_ends_with_the_credential_that_minted_it() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let user = rig.fx.user_id;

        let (bearer, id) = rig.token().await;
        let revoked = rig.ticket(&bearer).await;
        rig.auth.revoke_api_token(id, user).await.expect("revoke");

        let (bearer, id) = rig.token().await;
        let expired = rig.ticket(&bearer).await;
        sqlx::query("UPDATE api_tokens SET expires_at = NOW() - INTERVAL '1 second' WHERE id = $1")
            .bind(id)
            .execute(&rig.fx.pool)
            .await
            .expect("expire token");

        let (bearer, id) = rig.token().await;
        let deleted = rig.ticket(&bearer).await;
        sqlx::query("DELETE FROM api_tokens WHERE id = $1")
            .bind(id)
            .execute(&rig.fx.pool)
            .await
            .expect("delete token");

        let (other, _) = rig.token().await;
        let unaffected = rig.ticket(&other).await;

        let login = tdh::bearer_for(&rig.fx.state, user).await;
        let signed_out = rig.ticket(&login).await;
        let (logout, _) = rig
            .send(
                "POST",
                Some(&login),
                "/api/v1/auth/logout",
                serde_json::json!({}),
            )
            .await;

        let got = [
            ("revoked token", rig.redeem(&revoked).await),
            ("expired token", rig.redeem(&expired).await),
            ("deleted token", rig.redeem(&deleted).await),
            ("signed-out session", rig.redeem(&signed_out).await),
        ];
        let control = rig.redeem(&unaffected).await;
        rig.teardown().await;

        assert_eq!(logout, StatusCode::OK);
        for (name, status) in got {
            assert_ne!(status, StatusCode::OK, "{name}: its ticket still reads");
        }
        assert_eq!(control, StatusCode::OK, "the ticket of a live token reads");
    }

    /// Unchanged: the tickets of a live API token and of a live session read once.
    #[tokio::test]
    async fn the_ticket_of_a_live_credential_reads_once() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let (token, _) = rig.token().await;
        let login = tdh::bearer_for(&rig.fx.state, rig.fx.user_id).await;
        let mut got = Vec::new();
        for bearer in [&token, &login] {
            let ticket = rig.ticket(bearer).await;
            got.push((rig.redeem(&ticket).await, rig.redeem(&ticket).await));
        }
        rig.teardown().await;
        for (first, second) in got {
            assert_eq!(first, StatusCode::OK);
            assert_ne!(second, StatusCode::OK, "single use");
        }
    }

    /// The read that does not consume the ticket applies the same check: it
    /// refuses the tickets of a revoked token and of a signed-out session. The
    /// ticket of a live token passes it, repeatedly, and still redeems once.
    #[tokio::test]
    async fn a_peek_refuses_the_ticket_of_an_ended_credential() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let user = rig.fx.user_id;

        let (bearer, id) = rig.token().await;
        let revoked = rig.ticket(&bearer).await;
        let login = tdh::bearer_for(&rig.fx.state, user).await;
        let signed_out = rig.ticket(&login).await;
        let (live, _) = rig.token().await;
        let live = rig.ticket(&live).await;

        let before = (rig.peek(&revoked).await, rig.peek(&signed_out).await);
        rig.auth.revoke_api_token(id, user).await.expect("revoke");
        let (logout, _) = rig
            .send(
                "POST",
                Some(&login),
                "/api/v1/auth/logout",
                serde_json::json!({}),
            )
            .await;
        let after = (rig.peek(&revoked).await, rig.peek(&signed_out).await);

        let control = (rig.peek(&live).await, rig.peek(&live).await);
        let redeemed = rig.redeem(&live).await;
        let spent = rig.peek(&live).await;
        rig.teardown().await;

        assert_eq!(logout, StatusCode::OK);
        assert_eq!(before, (true, true), "live credentials");
        assert_eq!(after, (false, false), "(revoked token, signed-out session)");
        assert_eq!(control, (true, true), "a peek does not consume");
        assert_eq!(redeemed, StatusCode::OK);
        assert!(!spent, "a consumed ticket is gone");
    }

    /// The ticket on a Terraform module's `X-Terraform-Get` location (#7339) is
    /// bound to the credential that asked for the location, for the `HEAD`
    /// that keeps the ticket as for the `GET` that uses it: after the API token
    /// is revoked, or the session signs out, neither authenticates.
    #[tokio::test]
    async fn a_module_archive_ticket_ends_with_the_credential_that_minted_it() {
        let Some(fx) = tdh::Fixture::setup("local", "terraform").await else {
            return;
        };
        let auth = AuthService::new(fx.pool.clone(), Arc::new(fx.state.config.clone()));
        let rig = Rig { fx, auth };
        let user = rig.fx.user_id;
        let module = format!(
            "/terraform/{}/v1/modules/dtf/net/aws/1.0.0",
            rig.fx.repo_key
        );
        // Through the production router: the status and the advertised location.
        let ask =
            |method: &'static str, bearer: Option<String>, uri: String, body: &'static [u8]| {
                let app = crate::api::routes::create_router(rig.fx.state.clone());
                async move {
                    let mut req = Request::builder().method(method).uri(uri);
                    if let Some(bearer) = bearer {
                        req = req.header("authorization", bearer);
                    }
                    let req = req.body(Body::from(body)).expect("request");
                    let (status, _, headers) =
                        with_request_span(tracing::Span::none(), tdh::send_with_headers(app, req))
                            .await;
                    let location = headers
                        .get("X-Terraform-Get")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    (status, location)
                }
            };

        let login = tdh::bearer_for(&rig.fx.state, user).await;
        let (published, _) = ask(
            "PUT",
            Some(login.clone()),
            module.clone(),
            b"\x1f\x8b module bytes",
        )
        .await;
        let (revoked_bearer, revoked_id) = rig.token().await;
        let (live_bearer, _) = rig.token().await;
        let mut locations = Vec::new();
        for bearer in [&revoked_bearer, &login, &live_bearer] {
            let doc = format!("{module}/download");
            locations.push(ask("GET", Some(bearer.clone()), doc, b"").await.1);
        }
        let mut before = Vec::new();
        for location in &locations {
            before.push(ask("HEAD", None, location.clone(), b"").await.0);
        }

        rig.auth
            .revoke_api_token(revoked_id, user)
            .await
            .expect("revoke");
        let (logout, _) = rig
            .send(
                "POST",
                Some(&login),
                "/api/v1/auth/logout",
                serde_json::json!({}),
            )
            .await;
        let mut after = Vec::new();
        for location in &locations {
            let head = ask("HEAD", None, location.clone(), b"").await.0;
            let get = ask("GET", None, location.clone(), b"").await.0;
            let again = ask("GET", None, location.clone(), b"").await.0;
            after.push((head, get, again));
        }
        rig.teardown().await;

        assert_eq!(published, StatusCode::CREATED);
        assert_eq!(logout, StatusCode::OK);
        for location in &locations {
            assert!(location.contains("&ticket="), "no ticket in {location:?}");
        }
        assert_eq!(before, [StatusCode::OK; 3], "live credentials");
        for (name, (head, get, _)) in ["revoked token", "signed-out session"].iter().zip(&after) {
            assert_ne!(*head, StatusCode::OK, "{name}: HEAD still authenticates");
            assert_ne!(*get, StatusCode::OK, "{name}: GET still reads");
        }
        let (head, get, again) = after[2];
        assert_eq!((head, get), (StatusCode::OK, StatusCode::OK), "live token");
        assert_ne!(again, StatusCode::OK, "single use");
    }

    /// A family of the minting access token can be the id of an API token, which
    /// is how a token from a credential exchange names its root. The ticket then
    /// ends with that API token, next to the token's own session.
    #[tokio::test]
    async fn a_ticket_ends_with_every_family_of_its_access_token() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let user = rig.fx.user_id;
        let mut got = Vec::new();
        for ended in [false, true] {
            let (_, root) = rig.token().await;
            let ticket = AuthConfigService::create_download_ticket(
                &rig.fx.pool,
                user,
                &AccessScope::Admin,
                &TicketMinter {
                    session_family_ids: vec![Uuid::new_v4(), root],
                    credential_iat_ms: Some(chrono::Utc::now().timestamp_millis()),
                    ..TicketMinter::default()
                },
                "download",
                Some(&rig.download()),
            )
            .await
            .expect("mint ticket");
            if ended {
                rig.auth.revoke_api_token(root, user).await.expect("revoke");
            }
            got.push(rig.peek(&ticket).await);
        }
        rig.teardown().await;
        assert_eq!(got, [true, false], "(live root, revoked root)");
    }

    /// A JWT that `/v2/token` exchanged for an API token names that token as its
    /// root (GHSA-r977-7gg9-r3gc). A ticket minted with the JWT ends with it.
    #[tokio::test]
    async fn a_ticket_of_an_exchanged_jwt_ends_with_the_api_token_behind_it() {
        use base64::Engine as _;
        let Some(rig) = Rig::new().await else {
            return;
        };
        let mut got = Vec::new();
        for revoke in [false, true] {
            let (bearer, id) = rig.token().await;
            let pair = format!(
                "{}:{}",
                rig.fx.username,
                bearer.trim_start_matches("Bearer ")
            );
            let basic = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(pair)
            );
            let (status, body) = rig
                .send("GET", Some(&basic), "/v2/token", serde_json::Value::Null)
                .await;
            assert_eq!(status, StatusCode::OK, "exchange: {body}");
            let jwt = format!("Bearer {}", body["token"].as_str().expect("jwt"));
            let ticket = rig.ticket(&jwt).await;
            if revoke {
                rig.auth
                    .revoke_api_token(id, rig.fx.user_id)
                    .await
                    .expect("revoke");
            }
            got.push(rig.redeem(&ticket).await);
        }
        rig.teardown().await;
        assert_eq!(got[0], StatusCode::OK, "the ticket of a live token reads");
        assert_ne!(got[1], StatusCode::OK, "the API token was revoked");
    }
}
