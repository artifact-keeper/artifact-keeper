//! An artifact, repository or catalog row the caller may not read answers
//! exactly like one that does not exist, on the routes that looked the
//! resource up, or refused it, before or apart from the existence-hiding
//! gate (#4498, #5458).
//!
//! Router-level: every request goes through `create_router`, so the auth
//! middleware and the handlers' gates are the production ones. Each case
//! compares the WHOLE response (status and body bytes) for the hidden
//! resource against the response for an id or key that names nothing, as a
//! signed-in user without a grant and as an API token scoped to another
//! repository.

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use std::sync::Arc;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;
    use crate::services::auth_service::AuthService;

    /// `(method, uri template, JSON body)`; `{id}` is the artifact id,
    /// `{key}` the repository key and `{check}` the id of a quality check.
    const CASES: &[(&str, &str, Option<&str>)] = &[
        ("GET", "/api/v1/artifacts/{id}/labels", None),
        (
            "PUT",
            "/api/v1/artifacts/{id}/labels",
            Some(r#"{"labels":[]}"#),
        ),
        (
            "POST",
            "/api/v1/artifacts/{id}/labels/env",
            Some(r#"{"value":"x"}"#),
        ),
        ("DELETE", "/api/v1/artifacts/{id}/labels/env", None),
        ("GET", "/api/v1/artifacts/{id}/package-analysis", None),
        ("GET", "/api/v1/security/artifacts/{id}/scans", None),
        ("GET", "/api/v1/quality/health/artifacts/{id}", None),
        (
            "POST",
            "/api/v1/sbom",
            Some(r#"{"artifact_id":"{id}","format":"no-such-format"}"#),
        ),
        ("GET", "/api/v1/quality/health/repositories/{key}", None),
        ("GET", "/api/v1/security/scans?artifact_id={id}", None),
        ("GET", "/api/v1/quality/checks/{check}", None),
        ("GET", "/api/v1/quality/checks/{check}/issues", None),
    ];

    /// The answer of a scan listing without a scan the caller may see. The two
    /// scan listings give it for a missing id, so they give it for a hidden
    /// artifact as well; every other case refuses.
    const EMPTY_LIST: &[u8] = br#"{"items":[],"total":0}"#;

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        repo_id: Uuid,
        repo_key: String,
        other_repo: Uuid,
        artifact: Uuid,
        check: Uuid,
        reader: Uuid,
        outsider: Uuid,
    }

    impl Rig {
        /// A private repository holding one artifact with a health score, a
        /// quality check and a scan, a reader of it, a user with no grant, and
        /// a second repository for the out-of-scope token.
        async fn new(pool: sqlx::PgPool) -> Self {
            let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "generic").await;
            let (other_repo, _, _) = tdh::create_repo(&pool, "local", "generic").await;
            let (reader, _) = tdh::create_user(&pool).await;
            let (outsider, _) = tdh::create_user(&pool).await;
            tdh::grant_repo_role(&pool, repo_id, reader, "reader").await;
            let path = format!("exist/{}", Uuid::new_v4());
            let artifact: Uuid = sqlx::query_scalar(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, 'exist', '1.0', 1, 'deadbeef', 'application/octet-stream', $2) \
                 RETURNING id",
            )
            .bind(repo_id)
            .bind(&path)
            .fetch_one(&pool)
            .await
            .expect("seed artifact");
            // A score, so the artifact health lookup finds a row and only the
            // gate can refuse.
            sqlx::query(
                "INSERT INTO artifact_health_scores (artifact_id, health_score) VALUES ($1, 90)",
            )
            .bind(artifact)
            .execute(&pool)
            .await
            .expect("seed health score");
            let check: Uuid = sqlx::query_scalar(
                "INSERT INTO quality_check_results \
                     (artifact_id, repository_id, check_type, status) \
                 VALUES ($1, $2, 'metadata', 'completed') RETURNING id",
            )
            .bind(artifact)
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("seed quality check");
            // A scan, so an empty scan listing is the gate's doing.
            sqlx::query(
                "INSERT INTO scan_results \
                     (artifact_id, repository_id, scan_type, status, completed_at) \
                 VALUES ($1, $2, 'dependency', 'completed', NOW())",
            )
            .bind(artifact)
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("seed scan");
            let state = tdh::build_state(pool.clone(), dir.to_str().expect("utf8"));
            Self {
                pool,
                state,
                repo_id,
                repo_key,
                other_repo,
                artifact,
                check,
                reader,
                outsider,
            }
        }

        /// An API token of `owner` with read and write scopes, pinned to
        /// `repo` the way `create_repo_token` pins one.
        async fn repo_token(&self, owner: Uuid, repo: Uuid) -> String {
            let (token, id) =
                AuthService::new(self.pool.clone(), Arc::new(self.state.config.clone()))
                    .generate_api_token(
                        owner,
                        "exist-scoped",
                        ["read:artifacts", "write:artifacts", "read:repositories"]
                            .map(String::from)
                            .to_vec(),
                        None,
                    )
                    .await
                    .expect("mint API token");
            sqlx::query("UPDATE api_tokens SET repository_restricted = true WHERE id = $1")
                .bind(id)
                .execute(&self.pool)
                .await
                .expect("mark restricted");
            sqlx::query("INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)")
                .bind(id)
                .bind(repo)
                .execute(&self.pool)
                .await
                .expect("pin token");
            format!("Bearer {token}")
        }

        async fn send(
            &self,
            bearer: &str,
            method: &str,
            uri: &str,
            body: Option<String>,
        ) -> (StatusCode, Bytes) {
            let app = crate::api::routes::create_router(self.state.clone());
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", bearer);
            if body.is_some() {
                req = req.header("content-type", "application/json");
            }
            let body = body.map(Body::from).unwrap_or_else(Body::empty);
            tdh::send(app, req.body(body).expect("request")).await
        }

        /// The response to `case` for artifact `id` and repository `key`. A
        /// check id is the artifact's own check, or `id` when that names
        /// nothing.
        async fn call(
            &self,
            bearer: &str,
            case: &(&str, &str, Option<&str>),
            id: Uuid,
            key: &str,
        ) -> (StatusCode, Bytes) {
            let check = if id == self.artifact { self.check } else { id };
            let fill = |t: &str| {
                t.replace("{id}", &id.to_string())
                    .replace("{key}", key)
                    .replace("{check}", &check.to_string())
            };
            self.send(bearer, case.0, &fill(case.1), case.2.map(fill))
                .await
        }

        async fn teardown(self) {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
                .bind(self.reader)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM scan_results WHERE artifact_id = $1")
                .bind(self.artifact)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM artifact_health_scores WHERE artifact_id = $1")
                .bind(self.artifact)
                .execute(&self.pool)
                .await;
            tdh::cleanup(&self.pool, self.repo_id, self.reader).await;
            tdh::cleanup(&self.pool, self.other_repo, self.outsider).await;
        }
    }

    /// A grant-less user and a token scoped to another repository cannot
    /// tell the private repository's artifact (or the repository) from an id
    /// (or key) that names nothing: same status, same body bytes.
    #[tokio::test]
    async fn unreadable_artifact_answers_like_a_missing_one() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let outsider = tdh::bearer_for(&rig.state, rig.outsider).await;
        let out_of_scope = rig.repo_token(rig.reader, rig.other_repo).await;
        let missing_id = Uuid::new_v4();
        let missing_key = format!("ph-exist-missing-{}", Uuid::new_v4());

        let mut leaks = Vec::new();
        for (who, bearer) in [
            ("no grant", &outsider),
            ("token scoped elsewhere", &out_of_scope),
        ] {
            for case in CASES {
                let hidden = rig.call(bearer, case, rig.artifact, &rig.repo_key).await;
                let missing = rig.call(bearer, case, missing_id, &missing_key).await;
                let empty_list = case.1.starts_with("/api/v1/security/")
                    && hidden.0 == StatusCode::OK
                    && hidden.1 == EMPTY_LIST;
                assert!(
                    hidden.0 != StatusCode::OK || empty_list,
                    "{who}: {} {} served the hidden resource",
                    case.0,
                    case.1
                );
                if hidden != missing {
                    leaks.push(format!(
                        "{who}: {} {}: hidden {} {:?} vs missing {} {:?}",
                        case.0,
                        case.1,
                        hidden.0,
                        String::from_utf8_lossy(&hidden.1),
                        missing.0,
                        String::from_utf8_lossy(&missing.1),
                    ));
                }
            }
        }
        rig.teardown().await;
        assert!(
            leaks.is_empty(),
            "an unreadable resource must answer exactly like a missing one:\n{}",
            leaks.join("\n")
        );
    }

    /// The two scan listings answer a hidden artifact, a missing id and the
    /// id of a proxy-cached object alike in status, body and headers, for
    /// every paging value and filter. A proxy-cached object is listed under an
    /// id without an artifact row, and the web UI asks for its scans, so the
    /// common answer is the empty list and not a `404`.
    #[tokio::test]
    async fn scan_listings_of_an_unreadable_artifact_are_the_empty_list() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let (remote, remote_key, _) = tdh::create_repo(&rig.pool, "remote", "generic").await;
        tdh::grant_repo_role(&rig.pool, remote, rig.reader, "reader").await;
        let cached = crate::api::handlers::repositories::cached_artifact_id(
            &remote_key,
            "pkg/cached-1.0.tgz",
        );
        let outsider = tdh::bearer_for(&rig.state, rig.outsider).await;
        let reader = tdh::bearer_for(&rig.state, rig.reader).await;
        let missing = Uuid::new_v4();

        let mut answers = Vec::new();
        for (route, sep) in [
            ("/api/v1/security/artifacts/{id}/scans", '?'),
            ("/api/v1/security/scans?artifact_id={id}", '&'),
        ] {
            for query in [
                "",
                "page=2&per_page=5",
                "page=0",
                "status=completed&scan_type=dependency",
                "scan_type=no-such-type",
            ] {
                let mut of = Vec::new();
                for (bearer, id) in [
                    (&outsider, missing),
                    (&outsider, rig.artifact),
                    (&reader, cached),
                ] {
                    let mut uri = route.replace("{id}", &id.to_string());
                    if !query.is_empty() {
                        uri.push(sep);
                        uri.push_str(query);
                    }
                    let app = crate::api::routes::create_router(rig.state.clone());
                    let req = Request::builder()
                        .uri(&uri)
                        .header("authorization", bearer)
                        .body(Body::empty())
                        .expect("request");
                    let (status, body, mut headers) = tdh::send_with_headers(app, req).await;
                    // Of the request, not of the artifact.
                    headers.remove("x-correlation-id");
                    headers.remove("x-ratelimit-remaining");
                    of.push((status, body, headers));
                }
                answers.push((route, query, of));
            }
        }
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(remote)
            .execute(&rig.pool)
            .await;
        rig.teardown().await;

        for (route, query, of) in answers {
            if matches!(query, "" | "page=2&per_page=5") {
                assert_eq!(of[0].0, StatusCode::OK, "{route} {query}");
                assert_eq!(of[0].1, EMPTY_LIST, "{route} {query}");
            }
            assert_eq!(of[1], of[0], "{route} {query}: hidden vs missing");
            assert_eq!(of[2], of[0], "{route} {query}: proxy-cached vs missing");
        }
    }

    /// The control: the reader sees the same artifact, and a write it may
    /// not make keeps the `403`, since a reader already knows it exists.
    #[tokio::test]
    async fn reader_sees_the_artifact_and_keeps_the_write_refusal() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let reader = tdh::bearer_for(&rig.state, rig.reader).await;
        let id = rig.artifact;
        for case in [CASES[0], CASES[5], CASES[6], CASES[9], CASES[10], CASES[11]] {
            let (status, body) = rig.call(&reader, &case, id, &rig.repo_key).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "reader: {} {}: {}",
                case.0,
                case.1,
                String::from_utf8_lossy(&body)
            );
            // The label list is empty too, but rightly: the rig has no label.
            if case.1.starts_with("/api/v1/security/") {
                assert_ne!(body, EMPTY_LIST, "reader: {} {}", case.0, case.1);
            }
        }
        for case in [CASES[2], CASES[3]] {
            let (status, body) = rig.call(&reader, &case, id, &rig.repo_key).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "reader: {} {}: {}",
                case.0,
                case.1,
                String::from_utf8_lossy(&body)
            );
        }
        rig.teardown().await;
    }

    /// A token scoped to another repository may not file approval requests
    /// on a public Remote MCP registry it can browse; a token scoped to the
    /// registry may. The out-of-scope request must change nothing.
    #[tokio::test]
    async fn out_of_scope_token_cannot_request_mcp_approval() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let (mcp_repo, mcp_key, _) = tdh::create_repo(&rig.pool, "remote", "mcp").await;
        sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
            .bind(mcp_repo)
            .execute(&rig.pool)
            .await
            .expect("make public");
        let row: Uuid = sqlx::query_scalar(
            "INSERT INTO curation_packages (staging_repo_id, remote_repo_id, format, \
             package_name, version, upstream_path, status, metadata) \
             VALUES ($1, $1, 'mcp', 'io.example/exist', '*', 'io.example/exist', 'pending', '{}') \
             RETURNING id",
        )
        .bind(mcp_repo)
        .fetch_one(&rig.pool)
        .await
        .expect("seed catalog row");
        let uri = format!("/api/v1/repositories/{mcp_key}/mcp/catalog/{row}/request-approval");
        let note = Some(r#"{"note":"need it"}"#.to_string());

        let out_of_scope = rig.repo_token(rig.reader, rig.other_repo).await;
        let (status, body) = rig.send(&out_of_scope, "POST", &uri, note.clone()).await;
        let after_refusal: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT metadata->'approvalRequests' FROM curation_packages WHERE id = $1",
        )
        .bind(row)
        .fetch_one(&rig.pool)
        .await
        .expect("read catalog row");
        let in_scope = rig.repo_token(rig.reader, mcp_repo).await;
        let (ok_status, ok_body) = rig.send(&in_scope, "POST", &uri, note).await;

        let _ = sqlx::query("DELETE FROM curation_packages WHERE staging_repo_id = $1")
            .bind(mcp_repo)
            .execute(&rig.pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(mcp_repo)
            .execute(&rig.pool)
            .await;
        rig.teardown().await;

        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "token scoped elsewhere: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            after_refusal, None,
            "the refused request must not be recorded"
        );
        assert_eq!(
            ok_status,
            StatusCode::OK,
            "token scoped to the registry: {}",
            String::from_utf8_lossy(&ok_body)
        );
    }
}
