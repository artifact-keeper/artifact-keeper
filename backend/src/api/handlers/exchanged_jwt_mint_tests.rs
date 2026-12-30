//! GHSA-vjh7-jmh2-45xr: the short-lived JWT of a registry login cannot be
//! turned into an API token that never expires. Every credential here comes
//! from the real endpoint, through `create_router`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::handlers::test_db_helpers as tdh;
use crate::services::auth_service::AuthService;

const PASSWORD: &str = "Correct-Horse-Battery-2026";

struct Rig {
    fx: tdh::Fixture,
}

impl Rig {
    async fn new() -> Option<Self> {
        let fx = tdh::Fixture::setup("local", "docker").await?;
        let hash = AuthService::hash_password(PASSWORD)
            .await
            .expect("hash password");
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(fx.user_id)
            .bind(hash)
            .execute(&fx.pool)
            .await
            .expect("store password hash");
        Some(Self { fx })
    }

    async fn post(
        &self,
        uri: &str,
        bearer: Option<&str>,
        content_type: &str,
        body: String,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", content_type);
        if let Some(token) = bearer {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let app = crate::api::routes::create_router(self.fx.state.clone());
        let req = req.body(Body::from(body)).expect("request");
        let (status, body) = tdh::send(app, req).await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// `POST /v2/token` with an OAuth2 form.
    async fn registry_token(&self, form: String) -> Value {
        let (status, body) = self
            .post("/v2/token", None, "application/x-www-form-urlencoded", form)
            .await;
        assert_eq!(status, StatusCode::OK, "/v2/token: {body}");
        body
    }

    /// Sign in at `POST /api/v1/auth/login`.
    async fn login(&self) -> Value {
        let body = json!({"username": self.fx.username, "password": PASSWORD});
        let (status, body) = self
            .post(
                "/api/v1/auth/login",
                None,
                "application/json",
                body.to_string(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "login: {body}");
        body
    }

    /// Mint a token without an expiry on each self-service route; the statuses.
    async fn mint(&self, bearer: &str) -> Vec<StatusCode> {
        let mut statuses = Vec::new();
        for uri in [
            "/api/v1/auth/tokens".to_string(),
            "/api/v1/profile/access-tokens".to_string(),
            format!("/api/v1/users/{}/tokens", self.fx.user_id),
        ] {
            let body = json!({
                "name": format!("t-{}", Uuid::new_v4()),
                "scopes": ["read:artifacts"],
            });
            let (status, _) = self
                .post(&uri, Some(bearer), "application/json", body.to_string())
                .await;
            statuses.push(status);
        }
        statuses
    }

    async fn api_tokens(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = $1")
            .bind(self.fx.user_id)
            .fetch_one(&self.fx.pool)
            .await
            .expect("count API tokens")
    }

    async fn teardown(self) {
        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(self.fx.user_id)
            .execute(&self.fx.pool)
            .await;
        self.fx.teardown().await;
    }
}

fn text<'a>(body: &'a Value, field: &str) -> &'a str {
    body[field]
        .as_str()
        .unwrap_or_else(|| panic!("no {field} in {body}"))
}

/// A stored `docker login` credential buys pulls and pushes, not a permanent
/// API token: neither the JWT of the login nor one from the refresh grant.
#[tokio::test]
async fn a_registry_login_jwt_cannot_mint_an_api_token() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let login = rig
        .registry_token(format!(
            "grant_type=password&username={}&password={PASSWORD}&access_type=offline",
            rig.fx.username
        ))
        .await;
    let refreshed = rig
        .registry_token(format!(
            "grant_type=refresh_token&refresh_token={}",
            text(&login, "refresh_token")
        ))
        .await;

    let mut results = Vec::new();
    for (name, body) in [("login", &login), ("refresh grant", &refreshed)] {
        results.push((name, rig.mint(text(body, "access_token")).await));
    }
    let stored = rig.api_tokens().await;
    rig.teardown().await;
    for (name, statuses) in results {
        assert_eq!(statuses, [StatusCode::FORBIDDEN; 3], "JWT of the {name}");
    }
    assert_eq!(stored, 0, "no API token was stored");
}

/// Control: a session from the login endpoint still mints, also after its
/// tokens were rotated.
#[tokio::test]
async fn a_login_session_still_mints_api_tokens() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let login = rig.login().await;
    let auth = AuthService::new(
        rig.fx.pool.clone(),
        std::sync::Arc::new(rig.fx.state.config.clone()),
    );
    let (_, rotated) = auth
        .refresh_tokens(text(&login, "refresh_token"))
        .await
        .expect("rotate the session");

    let first = rig.mint(text(&login, "access_token")).await;
    let after_rotation = rig.mint(&rotated.access_token).await;
    rig.teardown().await;
    for (name, statuses) in [("login", first), ("rotation", after_rotation)] {
        assert!(
            statuses.iter().all(|s| s.is_success()),
            "session after {name}: {statuses:?}"
        );
    }
}

/// A session from before the `session` claim cannot mint, and a refresh does not
/// change that: only a new sign-in does.
#[tokio::test]
async fn a_session_from_before_the_claim_must_sign_in_again() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let auth = AuthService::new(
        rig.fx.pool.clone(),
        std::sync::Arc::new(rig.fx.state.config.clone()),
    );
    let user = auth.load_active_user(rig.fx.user_id).await.expect("user");
    // `generate_tokens` omits the claim, as every sign-in did before.
    let old = auth.generate_tokens(&user).expect("old session");
    auth.persist_refresh_jti_from_pair(&old, user.id)
        .await
        .expect("store the refresh token");
    let (_, renewed) = auth
        .refresh_tokens(&old.refresh_token)
        .await
        .expect("the old session still refreshes");
    let login = rig.login().await;

    let before = rig.mint(&old.access_token).await;
    let after = rig.mint(&renewed.access_token).await;
    let signed_in = rig.mint(text(&login, "access_token")).await;
    rig.teardown().await;
    assert_eq!(before, [StatusCode::FORBIDDEN; 3], "before the refresh");
    assert_eq!(after, [StatusCode::FORBIDDEN; 3], "after the refresh");
    assert!(
        signed_in.iter().all(|s| s.is_success()),
        "after a new sign-in: {signed_in:?}"
    );
}
