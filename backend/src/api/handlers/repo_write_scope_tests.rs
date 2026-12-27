//! GHSA-mfpm-mr8c-8jfc: a token's own scopes bind a repository mutation ahead
//! of its owner's grant, on the environment, conda warm and proxy rescan
//! routes. Every request goes through `create_router` with really minted
//! credentials of a user who owns both repositories.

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
    use crate::api::SharedState;

    const CARGO_LOCK: &str = "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n";

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        user: Uuid,
        generic: (Uuid, String),
        conda: (Uuid, String),
        dirs: Vec<std::path::PathBuf>,
    }

    impl Rig {
        async fn new() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (user, _) = tdh::create_user(&pool).await;
            let (g, g_key, g_dir) = tdh::create_repo(&pool, "local", "generic").await;
            let (c, c_key, c_dir) = tdh::create_repo(&pool, "remote", "conda").await;
            for repo in [g, c] {
                tdh::grant_repo_role(&pool, repo, user, "repository-owner").await;
            }
            let state = tdh::build_state(pool.clone(), "/tmp");
            Some(Self {
                pool,
                state,
                user,
                generic: (g, g_key),
                conda: (c, c_key),
                dirs: vec![g_dir, c_dir],
            })
        }

        async fn token(&self, scopes: &[&str]) -> String {
            let auth = crate::services::auth_service::AuthService::new(
                self.pool.clone(),
                Arc::new(self.state.config.clone()),
            );
            let (token, _) = auth
                .generate_api_token(
                    self.user,
                    &format!("t-{}", Uuid::new_v4()),
                    scopes.iter().map(|s| s.to_string()).collect(),
                    Some(1),
                )
                .await
                .expect("mint token");
            format!("Bearer {token}")
        }

        async fn send(
            &self,
            method: &str,
            bearer: &str,
            uri: &str,
            body: &str,
        ) -> (StatusCode, String) {
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", bearer);
            if !body.is_empty() {
                req = req.header("content-type", "application/json");
            }
            let app = crate::api::routes::create_router(self.state.clone());
            let (status, bytes) = tdh::send(
                app,
                req.body(Body::from(body.to_string())).expect("request"),
            )
            .await;
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }

        /// Store an environment as `bearer`; its status and id.
        async fn ingest(&self, bearer: &str, name: &str) -> (StatusCode, Option<Uuid>) {
            let uri = format!(
                "/api/v1/repositories/{}/environments?filename=Cargo.lock&name={name}",
                self.generic.1
            );
            let (status, body) = self.send("POST", bearer, &uri, CARGO_LOCK).await;
            let id = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["id"].as_str().and_then(|id| id.parse().ok()));
            (status, id)
        }

        fn environment(&self, id: Uuid) -> String {
            format!("/api/v1/repositories/{}/environments/{id}", self.generic.1)
        }

        fn warm(&self) -> String {
            format!("/api/v1/conda/{}/warm", self.conda.1)
        }

        fn rescan(&self) -> String {
            format!(
                "/api/v1/repositories/{}/security/proxy-scans/rescan",
                self.generic.1
            )
        }

        /// A pending warm job of `environment` on the conda Remote.
        async fn warm_job(&self, environment: Uuid) -> Uuid {
            sqlx::query_scalar(
                "INSERT INTO conda_warm_jobs (repository_id, environment_id, requested_by) \
                 VALUES ($1, $2, $3) RETURNING id",
            )
            .bind(self.conda.0)
            .bind(environment)
            .bind(self.user)
            .fetch_one(&self.pool)
            .await
            .expect("seed a warm job")
        }

        async fn job_status(&self, job: Uuid) -> String {
            sqlx::query_scalar("SELECT status FROM conda_warm_jobs WHERE id = $1")
                .bind(job)
                .fetch_one(&self.pool)
                .await
                .expect("warm job")
        }

        async fn teardown(self) {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(self.user)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM audit_log WHERE user_id = $1")
                .bind(self.user)
                .execute(&self.pool)
                .await;
            for repo in [self.conda.0, self.generic.0] {
                tdh::cleanup(&self.pool, repo, self.user).await;
            }
            for dir in self.dirs {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// A `read:artifacts` token of an owner is refused with 403 on every mutation,
    /// a `write:artifacts` one on the delete, and nothing changes.
    #[tokio::test]
    async fn a_token_without_the_scope_cannot_mutate_through_its_owners_grant() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let session = tdh::bearer_for(&rig.state, rig.user).await;
        let read = rig.token(&["read:artifacts", "read:repositories"]).await;
        let write = rig.token(&["write:artifacts"]).await;
        let (seeded, env) = rig.ingest(&session, "seeded").await;
        let env = env.expect("the session stores an environment");
        let job = rig.warm_job(env).await;

        let start = format!(r#"{{"environmentId":"{env}"}}"#);
        let mut got = vec![
            ("ingest", rig.ingest(&read, "by-read").await.0),
            (
                "delete environment (read)",
                rig.send("DELETE", &read, &rig.environment(env), "").await.0,
            ),
            (
                "delete environment (write)",
                rig.send("DELETE", &write, &rig.environment(env), "")
                    .await
                    .0,
            ),
            (
                "start warm",
                rig.send("POST", &read, &rig.warm(), &start).await.0,
            ),
            (
                "cancel warm",
                rig.send("DELETE", &read, &format!("{}/{job}", rig.warm()), "")
                    .await
                    .0,
            ),
            (
                "rescan",
                rig.send("POST", &read, &rig.rescan(), r#"{"path":"a/b"}"#)
                    .await
                    .0,
            ),
        ];
        let environments: i64 =
            sqlx::query_scalar("SELECT count(*) FROM environments WHERE repository_id = $1")
                .bind(rig.generic.0)
                .fetch_one(&rig.pool)
                .await
                .expect("count environments");
        let job_status = rig.job_status(job).await;
        rig.teardown().await;

        assert_eq!(seeded, StatusCode::CREATED);
        got.retain(|(_, status)| *status != StatusCode::FORBIDDEN);
        assert!(got.is_empty(), "expected 403, got {got:?}");
        assert_eq!(environments, 1, "only the seeded environment is stored");
        assert_eq!(job_status, "pending", "the warm job is not cancelled");
    }

    /// Unchanged: a token that carries the scope, and a session, get past the
    /// authorization of every route, and a read-only token still lists warm jobs.
    #[tokio::test]
    async fn a_token_with_the_scope_still_works() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let session = tdh::bearer_for(&rig.state, rig.user).await;
        let read = rig.token(&["read:artifacts", "read:repositories"]).await;
        let write = rig.token(&["read:artifacts", "write:artifacts"]).await;
        let delete = rig.token(&["read:artifacts", "delete:artifacts"]).await;

        let (ingest, env) = rig.ingest(&write, "by-write").await;
        let env = env.expect("a write token stores an environment");
        let job = rig.warm_job(env).await;
        let job_uri = format!("{}/{job}", rig.warm());
        let listed = rig.send("GET", &read, &rig.warm(), "").await.0;
        let shown = rig.send("GET", &read, &job_uri, "").await.0;
        let cancel = rig.send("DELETE", &write, &job_uri, "").await.0;
        // No object is cached at the path: past the gates, the answer is 404.
        let rescan = rig
            .send("POST", &write, &rig.rescan(), r#"{"path":"a/b"}"#)
            .await;
        let by_session = rig.ingest(&session, "by-session").await.0;
        let removed = rig
            .send("DELETE", &delete, &rig.environment(env), "")
            .await
            .0;
        rig.teardown().await;

        assert_eq!(ingest, StatusCode::CREATED);
        assert_eq!(listed, StatusCode::OK, "a read token lists warm jobs");
        assert_eq!(shown, StatusCode::OK, "a read token reads a warm job");
        assert_eq!(cancel, StatusCode::NO_CONTENT);
        assert_eq!(rescan.0, StatusCode::NOT_FOUND, "{}", rescan.1);
        assert!(
            rescan.1.contains("No proxy-cached artifact"),
            "the rescan reached the catalog lookup: {}",
            rescan.1
        );
        assert_eq!(by_session, StatusCode::CREATED);
        assert_eq!(removed, StatusCode::NO_CONTENT);
    }
}
