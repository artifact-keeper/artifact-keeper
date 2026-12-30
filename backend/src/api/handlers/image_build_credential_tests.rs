//! GHSA-9g9h-4hm3-qrq5: the push credential of an image build keeps the
//! repository restriction of the credential that started the build. Builds are
//! started through `create_router`; a stand-in `buildctl` records the
//! `config.json` it is given and then waits, so the credential can be used
//! while it is live.

// The whole module is a `#[cfg(test)] mod` block so that
// `scripts/ci/check-token-mint-surface.sh` (#1315) recognises its
// `generate_api_token` calls as test-only.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::Engine;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::auth_service::AuthService;
    use crate::services::repo_selector_service::{inherited_token_selector, store_token_selector};

    const REGISTRY: &str = "registry.invalid:5000";
    const BUILD_TIMEOUT_SECS: i64 = 60;

    /// A developer on two private docker repositories: `fx` (the build target) and
    /// `other` (where the base image is said to be).
    struct Rig {
        fx: tdh::Fixture,
        other_id: Uuid,
        other_key: String,
        other_dir: PathBuf,
        work: tempfile::TempDir,
    }

    impl Rig {
        async fn new() -> Option<Self> {
            let fx = tdh::Fixture::setup("local", "docker").await?;
            let (other_id, other_key, other_dir) =
                tdh::create_repo(&fx.pool, "local", "docker").await;
            tdh::grant_repo_access(&fx.pool, other_id, fx.user_id).await;

            let work = tempfile::tempdir().expect("work dir");
            let dir = work.path().display();
            let buildctl = work.path().join("buildctl");
            std::fs::write(
                &buildctl,
                format!(
                    "#!/bin/sh\n\
                     cp \"$DOCKER_CONFIG/config.json\" '{dir}/partial'\n\
                     mv '{dir}/partial' '{dir}/config.json'\n\
                     while [ ! -e '{dir}/done' ]; do sleep 0.1; done\n"
                ),
            )
            .expect("write buildctl");
            std::fs::set_permissions(&buildctl, std::fs::Permissions::from_mode(0o755))
                .expect("chmod buildctl");

            // Process-global, but nextest runs each test in its own process.
            std::env::set_var("AK_BUILDKIT_ADDR", "tcp://buildkit.invalid:1234");
            std::env::set_var("AK_IMAGE_BUILD_PUSH_REGISTRY", REGISTRY);
            std::env::set_var("AK_IMAGE_BUILD_ADMIN_ONLY", "false");
            std::env::set_var(
                "AK_IMAGE_BUILD_TIMEOUT_SECS",
                BUILD_TIMEOUT_SECS.to_string(),
            );
            std::env::set_var("AK_BUILDCTL_PATH", &buildctl);
            std::env::remove_var("AK_IMAGE_BUILD_BASE_ALLOWLIST");
            Some(Self {
                fx,
                other_id,
                other_key,
                other_dir,
                work,
            })
        }

        async fn send(
            &self,
            method: &str,
            bearer: &str,
            uri: String,
            body: serde_json::Value,
        ) -> (StatusCode, serde_json::Value) {
            let app = crate::api::routes::create_router(self.fx.state.clone());
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", bearer)
                .body(Body::from(body.to_string()))
                .expect("request");
            let (status, body) = tdh::send(app, req).await;
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        async fn read_repo(&self, bearer: &str, key: &str) -> StatusCode {
            let uri = format!("/api/v1/repositories/{key}");
            self.send("GET", bearer, uri, serde_json::Value::Null)
                .await
                .0
        }

        /// Start a build into the target on a base image in the other repository;
        /// the build id and the push credential `buildctl` got, still live.
        async fn start_build(&self, bearer: &str) -> (Uuid, String) {
            let uri = format!("/api/v1/repositories/{}/image-builds", self.fx.repo_key);
            let base = format!("{REGISTRY}/{}/base:1", self.other_key);
            let body = serde_json::json!({
                "image": "team/app", "tag": "1", "spec": { "base_image": base },
            });
            let (status, body) = self.send("POST", bearer, uri, body).await;
            assert_eq!(status, StatusCode::ACCEPTED, "start build: {body}");
            let id = body["id"].as_str().expect("build id");
            let id = Uuid::parse_str(id).expect("build id is a UUID");

            let config = self.work.path().join("config.json");
            for _ in 0..200 {
                if config.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let config = std::fs::read(&config).expect("buildctl was given a config.json");
            let config: serde_json::Value = serde_json::from_slice(&config).expect("config JSON");
            let basic = config["auths"][REGISTRY]["auth"].as_str().expect("auth");
            let basic = base64::engine::general_purpose::STANDARD
                .decode(basic)
                .expect("base64");
            let basic = String::from_utf8(basic).expect("UTF-8");
            let (_, token) = basic.split_once(':').expect("user:token");
            (id, format!("Bearer {token}"))
        }

        /// Let `buildctl` exit and wait until the build has ended.
        async fn finish_build(&self, id: Uuid) {
            std::fs::write(self.work.path().join("done"), b"").expect("release buildctl");
            for _ in 0..200 {
                let ended: bool = sqlx::query_scalar(
                    "SELECT finished_at IS NOT NULL FROM image_builds WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&self.fx.pool)
                .await
                .expect("build row");
                if ended {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("the build did not end");
        }

        async fn teardown(self) {
            for (sql, id) in [
                (
                    "DELETE FROM image_builds WHERE repository_id = $1",
                    self.fx.repo_id,
                ),
                ("DELETE FROM api_tokens WHERE user_id = $1", self.fx.user_id),
                (
                    "DELETE FROM role_assignments WHERE repository_id = $1",
                    self.other_id,
                ),
                ("DELETE FROM repositories WHERE id = $1", self.other_id),
            ] {
                let _ = sqlx::query(sql).bind(id).execute(&self.fx.pool).await;
            }
            let _ = std::fs::remove_dir_all(&self.other_dir);
            self.fx.teardown().await;
        }
    }

    /// A token restricted to the target repository starts the build: the push
    /// credential reaches the target and not the owner's other repository.
    #[tokio::test]
    async fn the_push_credential_keeps_the_restriction_of_the_starting_token() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let auth = AuthService::new(rig.fx.pool.clone(), Arc::new(rig.fx.state.config.clone()));
        let (token, token_id) = auth
            .generate_api_token(
                rig.fx.user_id,
                "restricted",
                vec!["read:artifacts".to_string(), "write:artifacts".to_string()],
                Some(1),
            )
            .await
            .expect("mint token");
        store_token_selector(
            &rig.fx.pool,
            token_id,
            &inherited_token_selector(&[rig.fx.repo_id]),
        )
        .await
        .expect("restrict token");
        let starting = format!("Bearer {token}");
        assert_eq!(
            rig.read_repo(&starting, &rig.fx.repo_key).await,
            StatusCode::OK,
            "control: the starting token reads the target"
        );
        assert_eq!(
            rig.read_repo(&starting, &rig.other_key).await,
            StatusCode::NOT_FOUND,
            "control: the starting token does not read the other repository"
        );

        let (build, push) = rig.start_build(&starting).await;
        let target = rig.read_repo(&push, &rig.fx.repo_key).await;
        let other = rig.read_repo(&push, &rig.other_key).await;
        rig.finish_build(build).await;
        assert_eq!(target, StatusCode::OK, "push credential on the target");
        assert_eq!(
            other,
            StatusCode::NOT_FOUND,
            "push credential on the other repository"
        );
        rig.teardown().await;
    }

    /// A session has no restriction, so its build can still pull a base image from
    /// another repository of the user. The credential expires shortly after the
    /// build timeout and is revoked when the build ends.
    #[tokio::test]
    async fn the_push_credential_of_a_session_build_is_short_lived() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let session = tdh::bearer_for(&rig.fx.state, rig.fx.user_id).await;
        let (build, push) = rig.start_build(&session).await;
        let target = rig.read_repo(&push, &rig.fx.repo_key).await;
        let other = rig.read_repo(&push, &rig.other_key).await;
        let seconds_left: f64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM expires_at - NOW())::float8 FROM api_tokens WHERE name = $1",
        )
        .bind(format!("image-build {build}"))
        .fetch_one(&rig.fx.pool)
        .await
        .expect("push token row");
        rig.finish_build(build).await;
        let revoked: bool =
            sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM api_tokens WHERE name = $1")
                .bind(format!("image-build {build}"))
                .fetch_one(&rig.fx.pool)
                .await
                .expect("push token row");

        assert_eq!(target, StatusCode::OK, "push credential on the target");
        assert_eq!(other, StatusCode::OK, "push credential on the base image");
        assert!(
            seconds_left > BUILD_TIMEOUT_SECS as f64 && seconds_left < 3600.0,
            "expires in {seconds_left} s"
        );
        assert!(revoked, "revoked when the build ended");
        rig.teardown().await;
    }
}
