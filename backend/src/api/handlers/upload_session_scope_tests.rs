//! GHSA-vp6w-f6jv-g8pc: a repository-restricted token reaches only the chunked
//! upload sessions of its own repositories, although every session belongs to
//! the token's owner. Every request goes through `create_router` with really
//! minted credentials.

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
    use crate::services::repo_selector_service::{inherited_token_selector, store_token_selector};

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        user: Uuid,
        /// The repository the restricted token is minted for.
        allowed: (Uuid, String),
        /// Another repository its owner may write.
        other: (Uuid, String),
        dirs: Vec<std::path::PathBuf>,
        /// `Bearer` value of the owner's token restricted to `allowed`.
        token: String,
    }

    impl Rig {
        async fn new() -> Option<Self> {
            let pool = tdh::try_pool().await?;
            let (user, _) = tdh::create_user(&pool).await;
            let (a, a_key, a_dir) = tdh::create_repo(&pool, "local", "generic").await;
            let (b, b_key, b_dir) = tdh::create_repo(&pool, "local", "generic").await;
            for repo in [a, b] {
                tdh::grant_repo_role(&pool, repo, user, "repository-owner").await;
            }
            let state = tdh::build_state(pool.clone(), "/tmp");
            let (token, id) = crate::services::auth_service::AuthService::new(
                pool.clone(),
                Arc::new(state.config.clone()),
            )
            .generate_api_token(
                user,
                &format!("t-{}", Uuid::new_v4()),
                ["read:artifacts", "write:artifacts", "delete:artifacts"]
                    .map(String::from)
                    .to_vec(),
                Some(1),
            )
            .await
            .expect("mint token");
            store_token_selector(&pool, id, &inherited_token_selector(&[a]))
                .await
                .expect("restrict token");
            Some(Self {
                pool,
                state,
                user,
                allowed: (a, a_key),
                other: (b, b_key),
                dirs: vec![a_dir, b_dir],
                token: format!("Bearer {token}"),
            })
        }

        /// An open session of the owner in `repo` whose only chunk is `chunk`
        /// (`pending` or `completed`).
        async fn session(&self, repo: &(Uuid, String), chunk: &str) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO upload_sessions \
                     (id, user_id, repository_id, repository_key, artifact_path, \
                      total_size, chunk_size, total_chunks, completed_chunks, \
                      bytes_received, checksum_sha256, temp_file_path, status, \
                      staged_in_storage, staging_storage_backend, staging_storage_path) \
                 SELECT $1, $2, $3, $4, 'secret/path.bin', 4, 1048576, 1, 1, 4, $5, \
                        'upload-staging', 'in_progress', TRUE, \
                        r.storage_backend, r.storage_path \
                 FROM repositories r WHERE r.id = $3",
            )
            .bind(id)
            .bind(self.user)
            .bind(repo.0)
            .bind(&repo.1)
            .bind("0".repeat(64))
            .execute(&self.pool)
            .await
            .expect("seed session");
            sqlx::query(
                "INSERT INTO upload_chunks (session_id, chunk_index, byte_offset, byte_length, status) \
                 VALUES ($1, 0, 0, 4, $2)",
            )
            .bind(id)
            .bind(chunk)
            .execute(&self.pool)
            .await
            .expect("seed chunk");
            id
        }

        async fn send(
            &self,
            method: &str,
            bearer: &str,
            session: Uuid,
            suffix: &str,
        ) -> (StatusCode, String) {
            let req = Request::builder()
                .method(method)
                .uri(format!("/api/v1/uploads/{session}{suffix}"))
                .header("authorization", bearer)
                .header("prefer", "respond-async")
                .header("content-range", "bytes 0-3/4")
                .body(Body::empty())
                .expect("request");
            let app = crate::api::routes::create_router(self.state.clone());
            let (status, body) = tdh::send(app, req).await;
            (status, String::from_utf8_lossy(&body).into_owned())
        }

        /// The session's status and whether a completion lease was ever taken.
        async fn row(&self, session: Uuid) -> (String, bool) {
            sqlx::query_as(
                "SELECT status, committing_expires_at IS NOT NULL FROM upload_sessions WHERE id = $1",
            )
            .bind(session)
            .fetch_one(&self.pool)
            .await
            .expect("session row")
        }

        async fn teardown(self) {
            for sql in [
                "DELETE FROM upload_sessions WHERE user_id = $1",
                "DELETE FROM api_tokens WHERE user_id = $1",
            ] {
                let _ = sqlx::query(sql).bind(self.user).execute(&self.pool).await;
            }
            for repo in [self.allowed.0, self.other.0] {
                tdh::cleanup(&self.pool, repo, self.user).await;
            }
            for dir in self.dirs {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// Status, chunk, asynchronous completion and cancel of a session in another
    /// repository all answer exactly what an unknown session answers, also once
    /// the session has expired, and change nothing.
    #[tokio::test]
    async fn a_restricted_token_cannot_reach_a_session_of_another_repository() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let live = rig.session(&rig.other, "completed").await;
        let expired = rig.session(&rig.other, "completed").await;
        sqlx::query(
            "UPDATE upload_sessions SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
        )
        .bind(expired)
        .execute(&rig.pool)
        .await
        .expect("expire session");

        let mut got = Vec::new();
        for (method, suffix) in [
            ("GET", ""),
            ("PATCH", ""),
            ("PUT", "/complete"),
            ("DELETE", ""),
        ] {
            let unknown = rig.send(method, &rig.token, Uuid::new_v4(), suffix).await;
            for session in [live, expired] {
                let answer = rig.send(method, &rig.token, session, suffix).await;
                got.push((method, answer, unknown.clone()));
            }
        }
        let rows = [rig.row(live).await, rig.row(expired).await];
        rig.teardown().await;

        for (method, answer, unknown) in got {
            assert_eq!(unknown.0, StatusCode::NOT_FOUND, "{method} unknown session");
            assert_eq!(answer, unknown, "{method} must read as an unknown session");
            assert!(!answer.1.contains("secret/path.bin"), "{}", answer.1);
        }
        for row in rows {
            assert_eq!(
                row,
                ("in_progress".to_string(), false),
                "neither cancelled nor leased"
            );
        }
    }

    /// Unchanged: the same token drives the sessions of its own repository, and
    /// the owner's unrestricted login session reaches every one of them.
    #[tokio::test]
    async fn a_token_and_a_login_still_reach_their_own_sessions() {
        let Some(rig) = Rig::new().await else {
            return;
        };
        let login = tdh::bearer_for(&rig.state, rig.user).await;
        let mut got = Vec::new();
        for (bearer, repo) in [(&rig.token, &rig.allowed), (&login, &rig.other)] {
            // A pending chunk: the completion passes the gate and stops there.
            let session = rig.session(repo, "pending").await;
            got.push((
                rig.send("GET", bearer, session, "").await.0,
                rig.send("PUT", bearer, session, "/complete").await,
                rig.send("DELETE", bearer, session, "").await.0,
                rig.row(session).await.0,
            ));
        }
        rig.teardown().await;

        for (status, complete, cancel, row) in got {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(complete.0, StatusCode::BAD_REQUEST, "{}", complete.1);
            assert!(
                complete.1.contains("not all chunks completed"),
                "{}",
                complete.1
            );
            assert_eq!(cancel, StatusCode::NO_CONTENT);
            assert_eq!(row, "cancelled");
        }
    }
}
