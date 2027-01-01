//! GHSA-gj2p-hv3v-g2cr: the REST routes of the SBOM, license-policy,
//! scan-policy, approval and promotion family hold a credential to what it
//! was granted.
//!
//! Router-level: every request goes through `create_router`, with a session
//! JWT or an API token that was really minted and stored, so the auth
//! middleware decides what the principal is (in particular, a
//! repository-restricted token is never an admin, GHSA-8jr5-m466-gr96). One
//! test per claim:
//!
//! * a token's own action scope binds SBOM writes ahead of its owner's grant;
//! * a repository's license policy, scan policy and scan config are read by
//!   those who can read the repository, and a global policy is not read by a
//!   repository-restricted credential;
//! * a token minted with a selector naming a repository its owner cannot
//!   read lists nothing of that repository;
//! * filing an approval request takes a scope that writes, and a private
//!   source the caller cannot read answers like a missing key;
//! * promoting from a private source the caller cannot read answers like a
//!   missing key, and a public target takes a grant;
//! * a repository-restricted token carrying the `admin` scope is refused by
//!   every admin route of the family with one answer, whatever it names.

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use serde_json::{json, Value};
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;

    const READ: &[&str] = &["read:artifacts", "read:repositories"];

    /// One private repository with an artifact, an SBOM, a license policy, a
    /// scan policy and a scan config.
    struct Repo {
        id: Uuid,
        key: String,
        artifact: Uuid,
        sbom: Uuid,
        license_policy: Uuid,
        scan_policy: Uuid,
    }

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        /// Private `local`; `member` owns it.
        hidden: Repo,
        /// Private `staging`; `member` owns it.
        staging: Repo,
        /// Private `local` with NO license policy of its own; `member` owns it.
        release: Repo,
        /// Public `local`; nobody holds a grant on it.
        open: Repo,
        /// Private `local` of another format, to fail the promotion shape check.
        misshaped: Repo,
        global_license: Uuid,
        global_scan: Uuid,
        /// `repository-owner` on `hidden`, `staging` and `release`.
        member: Uuid,
        /// No grant anywhere.
        stranger: Uuid,
        /// `users.is_admin`, no role assignment.
        admin: Uuid,
    }

    async fn seed_repo(pool: &sqlx::PgPool, repo_type: &str, format: &str, vis: &str) -> Repo {
        let (id, key, _) = tdh::create_repo(pool, repo_type, format).await;
        let (artifact, sbom, license_policy, scan_policy, scan) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "UPDATE repositories SET visibility = '{vis}'::repository_visibility, \
             is_public = ('{vis}' = 'public') WHERE id = '{id}'; \
             INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
             content_type, storage_key) VALUES ('{artifact}', '{id}', 'a', '{artifact}', 1, \
             repeat('a', 64), 'application/octet-stream', '{artifact}'); \
             INSERT INTO sbom_documents (id, artifact_id, repository_id, format, format_version, \
             content, content_hash) VALUES ('{sbom}', '{artifact}', '{id}', 'cyclonedx', '1.5', \
             '{{}}', 'stored'); \
             INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
             completed_at) VALUES ('{scan}', '{artifact}', '{id}', 'dependency', 'completed', \
             NOW()); \
             INSERT INTO license_policies (id, repository_id, name, allowed_licenses, \
             denied_licenses, action, is_enabled) VALUES ('{license_policy}', '{id}', \
             'p-{license_policy}', '{{MIT}}', '{{}}', 'block', true); \
             INSERT INTO scan_policies (id, name, repository_id, max_severity, block_unscanned, \
             block_on_fail, is_enabled) VALUES ('{scan_policy}', 's-{scan_policy}', '{id}', \
             'high', false, false, false); \
             INSERT INTO scan_configs (repository_id, scan_enabled) VALUES ('{id}', true);"
        )))
        .execute(pool)
        .await
        .expect("seed the repository");
        Repo {
            id,
            key,
            artifact,
            sbom,
            license_policy,
            scan_policy,
        }
    }

    impl Rig {
        async fn new(pool: sqlx::PgPool) -> Self {
            let hidden = seed_repo(&pool, "local", "generic", "private").await;
            let staging = seed_repo(&pool, "staging", "generic", "private").await;
            let release = seed_repo(&pool, "local", "generic", "private").await;
            let open = seed_repo(&pool, "local", "generic", "public").await;
            let misshaped = seed_repo(&pool, "local", "maven", "private").await;
            sqlx::query("DELETE FROM license_policies WHERE repository_id = $1")
                .bind(release.id)
                .execute(&pool)
                .await
                .expect("release has no policy of its own");
            let global_license: Uuid = sqlx::query_scalar(
                "INSERT INTO license_policies (repository_id, name, allowed_licenses, \
                 denied_licenses, action, is_enabled) VALUES (NULL, $1, '{}', '{}', 'warn', true) \
                 RETURNING id",
            )
            .bind(format!("gj2p-global-{}", Uuid::new_v4()))
            .fetch_one(&pool)
            .await
            .expect("seed a global license policy");
            let global_scan: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_policies (name, repository_id, max_severity, block_unscanned, \
                 block_on_fail, is_enabled) VALUES ($1, NULL, 'high', false, false, false) \
                 RETURNING id",
            )
            .bind(format!("gj2p-global-{}", Uuid::new_v4()))
            .fetch_one(&pool)
            .await
            .expect("seed a global scan policy");

            let (member, _) = tdh::create_user(&pool).await;
            let (stranger, _) = tdh::create_user(&pool).await;
            let (admin, _) = tdh::create_user(&pool).await;
            sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
                .bind(admin)
                .execute(&pool)
                .await
                .expect("make admin");
            for repo in [&hidden, &staging, &release] {
                tdh::grant_repo_role(&pool, repo.id, member, "repository-owner").await;
            }
            let state = tdh::build_state(pool.clone(), "/tmp");
            Self {
                pool,
                state,
                hidden,
                staging,
                release,
                open,
                misshaped,
                global_license,
                global_scan,
                member,
                stranger,
                admin,
            }
        }

        /// A session JWT for `user`.
        async fn session(&self, user: Uuid) -> String {
            tdh::bearer_for(&self.state, user).await
        }

        /// A stored API token for `user`, restricted to `repos` when given
        /// (a `repo_selector`, written the way every mint handler writes it).
        async fn token(&self, user: Uuid, scopes: &[&str], repos: Option<&[Uuid]>) -> String {
            let auth = crate::services::auth_service::AuthService::new(
                self.pool.clone(),
                Arc::new(self.state.config.clone()),
            );
            let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
            let (token, id) = auth
                .generate_api_token(user, "gj2p", scopes, Some(1))
                .await
                .expect("mint token");
            if let Some(repos) = repos {
                crate::services::repo_selector_service::store_token_selector(
                    &self.pool,
                    id,
                    &crate::services::repo_selector_service::inherited_token_selector(repos),
                )
                .await
                .expect("store selector");
            }
            format!("Bearer {token}")
        }

        async fn send(
            &self,
            method: &str,
            bearer: &str,
            uri: &str,
            body: Option<Value>,
        ) -> (StatusCode, Bytes) {
            let app = crate::api::routes::create_router(self.state.clone());
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", bearer);
            let body = match body {
                Some(v) => {
                    req = req.header("content-type", "application/json");
                    Body::from(v.to_string())
                }
                None => Body::empty(),
            };
            tdh::send(app, req.body(body).expect("request")).await
        }

        async fn get(&self, bearer: &str, uri: &str) -> (StatusCode, Bytes) {
            self.send("GET", bearer, uri, None).await
        }

        /// The `field` of every element of the JSON array `uri` answers
        /// (`items` when the answer is a page object).
        async fn listed(&self, who: &str, bearer: &str, uri: &str, field: &str) -> Vec<String> {
            let (status, body) = self.get(bearer, uri).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{who}: GET {uri}: {}",
                String::from_utf8_lossy(&body)
            );
            let json: Value = serde_json::from_slice(&body).expect("json");
            let rows = json
                .get("items")
                .unwrap_or(&json)
                .as_array()
                .unwrap_or_else(|| panic!("{who}: GET {uri} is not a list: {json}"))
                .clone();
            rows.iter()
                .map(|row| row[field].as_str().unwrap_or_default().to_string())
                .collect()
        }

        /// `uri` must answer exactly as `missing` does (an id or key that
        /// names nothing), and that answer must be a 404.
        async fn assert_like_missing(&self, who: &str, bearer: &str, uri: &str, missing: &str) {
            let got = self.get(bearer, uri).await;
            let want = self.get(bearer, missing).await;
            assert_eq!(want.0, StatusCode::NOT_FOUND, "{who}: control {missing}");
            assert_eq!(
                (got.0, String::from_utf8_lossy(&got.1)),
                (want.0, String::from_utf8_lossy(&want.1)),
                "{who}: GET {uri} must answer exactly like {missing}"
            );
        }

        /// Real bytes for `repo`'s artifact, so a promotion that is allowed
        /// has something to copy.
        async fn give_bytes(&self, repo: &Repo) {
            use sha2::{Digest, Sha256};
            let row =
                crate::services::repository_service::RepositoryService::new(self.pool.clone())
                    .get_by_id(repo.id)
                    .await
                    .expect("repository");
            let bytes = Bytes::from_static(b"gj2p-artifact-content");
            let checksum = format!("{:x}", Sha256::digest(&bytes));
            self.state
                .storage_for_repo(&row.storage_location())
                .expect("storage")
                .put(&repo.artifact.to_string(), bytes.clone())
                .await
                .expect("write storage");
            sqlx::query("UPDATE artifacts SET checksum_sha256 = $2, size_bytes = $3 WHERE id = $1")
                .bind(repo.artifact)
                .bind(checksum)
                .bind(bytes.len() as i64)
                .execute(&self.pool)
                .await
                .expect("record the bytes");
        }

        /// Forget a principal a test made beside the rig's own.
        async fn forget(pool: &sqlx::PgPool, user: Uuid) {
            for sql in [
                "DELETE FROM api_tokens WHERE user_id = $1",
                "DELETE FROM role_assignments WHERE user_id = $1",
                "DELETE FROM audit_log WHERE user_id = $1",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(user)
                    .execute(pool)
                    .await;
            }
            tdh::cleanup_user(pool, user).await;
        }

        async fn count(&self, sql: &'static str, id: Uuid) -> i64 {
            sqlx::query_scalar(sql)
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .expect("count")
        }

        async fn teardown(self) {
            let users = vec![self.member, self.stranger, self.admin];
            let repos: Vec<Uuid> = [
                &self.hidden,
                &self.staging,
                &self.release,
                &self.open,
                &self.misshaped,
            ]
            .iter()
            .map(|r| r.id)
            .collect();
            for sql in [
                "DELETE FROM license_policies WHERE repository_id = ANY($1)",
                "DELETE FROM scan_policies WHERE repository_id = ANY($1)",
                "DELETE FROM promotion_approvals WHERE source_repo_id = ANY($1)",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(&repos)
                    .execute(&self.pool)
                    .await;
            }
            let _ = sqlx::query("DELETE FROM license_policies WHERE id = $1")
                .bind(self.global_license)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM scan_policies WHERE id = $1")
                .bind(self.global_scan)
                .execute(&self.pool)
                .await;
            for sql in [
                "DELETE FROM api_tokens WHERE user_id = ANY($1)",
                "DELETE FROM audit_log WHERE user_id = ANY($1)",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(&users)
                    .execute(&self.pool)
                    .await;
            }
            for id in repos {
                tdh::cleanup(&self.pool, id, Uuid::nil()).await;
            }
            for user in users {
                tdh::cleanup_user(&self.pool, user).await;
            }
        }
    }

    async fn rig() -> Option<Rig> {
        Some(Rig::new(tdh::try_pool().await?).await)
    }

    fn text(body: &Bytes) -> String {
        String::from_utf8_lossy(body).into_owned()
    }

    /// Finding 2. `member` holds read, write and delete on the repository, so
    /// only the token's own scope can refuse these.
    #[tokio::test]
    async fn sbom_writes_need_the_tokens_own_scope() {
        let Some(rig) = rig().await else {
            return;
        };
        let r = &rig.hidden;
        let read = rig.token(rig.member, &["read:artifacts"], None).await;
        let write = rig.token(rig.member, &["write:artifacts"], None).await;
        let delete = rig
            .token(rig.member, &["read:artifacts", "delete:artifacts"], None)
            .await;
        let generate =
            json!({"artifact_id": r.artifact, "format": "spdx", "force_regenerate": true});
        let convert = json!({"target_format": "spdx"});
        let sbom = format!("/api/v1/sbom/{}", r.sbom);
        let convert_uri = format!("/api/v1/sbom/{}/convert", r.sbom);

        let refused = [
            (
                "generate with read",
                rig.send("POST", &read, "/api/v1/sbom", Some(generate.clone()))
                    .await,
            ),
            (
                "convert with read",
                rig.send("POST", &read, &convert_uri, Some(convert.clone()))
                    .await,
            ),
            (
                "delete with read",
                rig.send("DELETE", &read, &sbom, None).await,
            ),
            (
                "delete with write",
                rig.send("DELETE", &write, &sbom, None).await,
            ),
            (
                "generate with read and delete",
                rig.send("POST", &delete, "/api/v1/sbom", Some(generate))
                    .await,
            ),
        ];
        // `delete:artifacts` alone does not read a private repository, so the
        // SBOM answers like one that does not exist (fails closed; this
        // predates the scope check and is why the control below carries a
        // reading scope as well).
        let delete_only = rig.token(rig.member, &["delete:artifacts"], None).await;
        let delete_alone = rig.send("DELETE", &delete_only, &sbom, None).await;
        let delete_missing = rig
            .send(
                "DELETE",
                &delete_only,
                &format!("/api/v1/sbom/{}", Uuid::new_v4()),
                None,
            )
            .await;
        let documents = rig
            .count(
                "SELECT COUNT(*) FROM sbom_documents WHERE repository_id = $1",
                r.id,
            )
            .await;
        // Controls: the right scope does the same thing for the same owner.
        let read_ok = rig.get(&read, &sbom).await;
        let convert_ok = rig.send("POST", &write, &convert_uri, Some(convert)).await;
        let delete_ok = rig.send("DELETE", &delete, &sbom, None).await;
        let left = rig
            .count("SELECT COUNT(*) FROM sbom_documents WHERE id = $1", r.sbom)
            .await;
        rig.teardown().await;

        for (what, (status, body)) in refused {
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {}", text(&body));
            assert!(
                text(&body).contains("scope"),
                "{what} must be refused for the token's scope: {}",
                text(&body)
            );
        }
        assert_eq!(documents, 1, "a refused write changes nothing");
        assert_eq!(delete_missing.0, StatusCode::NOT_FOUND);
        assert_eq!(
            (delete_alone.0, text(&delete_alone.1)),
            (delete_missing.0, text(&delete_missing.1)),
            "delete:artifacts with no reading scope, on a private repository"
        );
        assert_eq!(read_ok.0, StatusCode::OK, "{}", text(&read_ok.1));
        assert_eq!(convert_ok.0, StatusCode::OK, "{}", text(&convert_ok.1));
        assert_eq!(delete_ok.0, StatusCode::OK, "{}", text(&delete_ok.1));
        assert_eq!(left, 0, "delete:artifacts deletes");
    }

    /// Finding 1. A signed-in user with no grant on a private repository does
    /// not read its license policy, scan policy or scan config, by listing or
    /// by id; its member does, and both read a global policy.
    #[tokio::test]
    async fn policies_and_configs_follow_repository_visibility() {
        let Some(rig) = rig().await else {
            return;
        };
        let r = &rig.hidden;
        let stranger = rig.session(rig.stranger).await;
        let member = rig.session(rig.member).await;
        let admin = rig.session(rig.admin).await;
        let license = r.license_policy.to_string();
        let scan = r.scan_policy.to_string();
        let repo = r.id.to_string();

        let mut seen = Vec::new();
        for (who, bearer) in [
            ("stranger", &stranger),
            ("member", &member),
            ("admin", &admin),
        ] {
            let licenses = rig
                .listed(who, bearer, "/api/v1/sbom/license-policies", "id")
                .await;
            let scans = rig
                .listed(who, bearer, "/api/v1/security/policies", "id")
                .await;
            let configs = rig
                .listed(who, bearer, "/api/v1/security/configs", "repository_id")
                .await;
            seen.push((who, licenses, scans, configs));
        }
        let license_uri = format!("/api/v1/sbom/license-policies/{license}");
        let scan_uri = format!("/api/v1/security/policies/{scan}");
        let missing_license = format!("/api/v1/sbom/license-policies/{}", Uuid::new_v4());
        let missing_scan = format!("/api/v1/security/policies/{}", Uuid::new_v4());
        rig.assert_like_missing("stranger", &stranger, &license_uri, &missing_license)
            .await;
        rig.assert_like_missing("stranger", &stranger, &scan_uri, &missing_scan)
            .await;
        let member_license = rig.get(&member, &license_uri).await;
        let member_scan = rig.get(&member, &scan_uri).await;
        let stranger_global_license = rig
            .get(
                &stranger,
                &format!("/api/v1/sbom/license-policies/{}", rig.global_license),
            )
            .await;
        let stranger_global_scan = rig
            .get(
                &stranger,
                &format!("/api/v1/security/policies/{}", rig.global_scan),
            )
            .await;
        let (global_license, global_scan) =
            (rig.global_license.to_string(), rig.global_scan.to_string());
        rig.teardown().await;

        for (who, licenses, scans, configs) in seen {
            let reads = who != "stranger";
            assert_eq!(licenses.contains(&license), reads, "{who}: license policy");
            assert_eq!(scans.contains(&scan), reads, "{who}: scan policy");
            assert_eq!(configs.contains(&repo), reads, "{who}: scan config");
            assert!(
                licenses.contains(&global_license),
                "{who}: a signed-in user lists the global license policy"
            );
            assert!(
                scans.contains(&global_scan),
                "{who}: a signed-in user lists the global scan policy"
            );
        }
        assert_eq!(
            member_license.0,
            StatusCode::OK,
            "{}",
            text(&member_license.1)
        );
        assert_eq!(member_scan.0, StatusCode::OK, "{}", text(&member_scan.1));
        assert_eq!(stranger_global_license.0, StatusCode::OK);
        assert_eq!(stranger_global_scan.0, StatusCode::OK);
    }

    /// Finding 1, the restricted half: a token restricted to some of its
    /// owner's repositories reads those repositories' policies and nothing
    /// else, the global policies included, and checks compliance against its
    /// own repositories' policies only.
    #[tokio::test]
    async fn a_restricted_token_reads_only_its_repositories_policies() {
        let Some(rig) = rig().await else {
            return;
        };
        let token = rig
            .token(rig.member, READ, Some(&[rig.hidden.id, rig.release.id]))
            .await;
        let unrestricted = rig.token(rig.member, READ, None).await;
        let no_config_scope = rig.token(rig.member, &["delete:artifacts"], None).await;

        let licenses = rig
            .listed("token", &token, "/api/v1/sbom/license-policies", "id")
            .await;
        let scans = rig
            .listed("token", &token, "/api/v1/security/policies", "id")
            .await;
        let configs = rig
            .listed("token", &token, "/api/v1/security/configs", "repository_id")
            .await;
        rig.assert_like_missing(
            "token, global license policy",
            &token,
            &format!("/api/v1/sbom/license-policies/{}", rig.global_license),
            &format!("/api/v1/sbom/license-policies/{}", Uuid::new_v4()),
        )
        .await;
        rig.assert_like_missing(
            "token, global scan policy",
            &token,
            &format!("/api/v1/security/policies/{}", rig.global_scan),
            &format!("/api/v1/security/policies/{}", Uuid::new_v4()),
        )
        .await;
        // `staging` is its owner's, but outside the token.
        rig.assert_like_missing(
            "token, a policy outside its repositories",
            &token,
            &format!(
                "/api/v1/sbom/license-policies/{}",
                rig.staging.license_policy
            ),
            &format!("/api/v1/sbom/license-policies/{}", Uuid::new_v4()),
        )
        .await;
        let own = rig
            .get(
                &token,
                &format!(
                    "/api/v1/sbom/license-policies/{}",
                    rig.hidden.license_policy
                ),
            )
            .await;

        let check = |bearer: &str, repository_id: Option<Uuid>| {
            let bearer = bearer.to_string();
            let rig = &rig;
            async move {
                rig.send(
                    "POST",
                    &bearer,
                    "/api/v1/sbom/check-compliance",
                    Some(json!({"licenses": ["MIT"], "repository_id": repository_id})),
                )
                .await
            }
        };
        let global_check = check(&token, None).await;
        let fallback_check = check(&token, Some(rig.release.id)).await;
        let own_check = check(&token, Some(rig.hidden.id)).await;
        let unrestricted_global = check(&unrestricted, None).await;
        let unrestricted_fallback = check(&unrestricted, Some(rig.release.id)).await;
        let scopeless_global = check(&no_config_scope, None).await;
        // A repositories scope reads a policy but not a private repository's
        // contents, and the check resolves the repository as contents: it
        // fails closed, like a repository that does not exist.
        let config_only = rig
            .token(rig.member, &["read:repositories"], Some(&[rig.hidden.id]))
            .await;
        let config_only_check = check(&config_only, Some(rig.hidden.id)).await;
        let absent_check = check(&config_only, Some(Uuid::new_v4())).await;
        // The scope half of the global rule, on every read of a global policy.
        let scopeless_scans = rig
            .listed(
                "no config scope",
                &no_config_scope,
                "/api/v1/security/policies",
                "id",
            )
            .await;
        let unrestricted_scans = rig
            .listed(
                "unrestricted",
                &unrestricted,
                "/api/v1/security/policies",
                "id",
            )
            .await;
        let mut unrestricted_by_id = Vec::new();
        for (what, uri) in [
            (
                "global license policy",
                format!("/api/v1/sbom/license-policies/{}", rig.global_license),
            ),
            (
                "global scan policy",
                format!("/api/v1/security/policies/{}", rig.global_scan),
            ),
        ] {
            let missing =
                uri.rsplit_once('/').expect("uri").0.to_string() + &format!("/{}", Uuid::new_v4());
            rig.assert_like_missing(
                &format!("no config scope, {what}"),
                &no_config_scope,
                &uri,
                &missing,
            )
            .await;
            unrestricted_by_id.push((what, rig.get(&unrestricted, &uri).await));
        }
        let unrestricted_licenses = rig
            .listed(
                "unrestricted",
                &unrestricted,
                "/api/v1/sbom/license-policies",
                "id",
            )
            .await;
        let scopeless_licenses = rig
            .listed(
                "no config scope",
                &no_config_scope,
                "/api/v1/sbom/license-policies",
                "id",
            )
            .await;
        let ids = (
            rig.hidden.license_policy.to_string(),
            rig.hidden.scan_policy.to_string(),
            rig.staging.license_policy.to_string(),
            rig.global_license.to_string(),
            rig.global_scan.to_string(),
            rig.hidden.id.to_string(),
            rig.release.id.to_string(),
            rig.release.scan_policy.to_string(),
        );
        rig.teardown().await;
        let (license, scan, outside, global_license, global_scan, hidden, release, release_scan) =
            ids;

        assert_eq!(
            licenses,
            vec![license.clone()],
            "exactly the license policies of the token's repositories"
        );
        let mut scans = scans;
        scans.sort();
        let mut want_scans = vec![scan, release_scan];
        want_scans.sort();
        assert_eq!(scans, want_scans, "exactly its repositories' scan policies");
        assert!(!scans.contains(&global_scan));
        let mut configs = configs;
        configs.sort();
        let mut want_configs = vec![hidden, release];
        want_configs.sort();
        assert_eq!(configs, want_configs, "exactly its repositories' configs");
        assert_eq!(own.0, StatusCode::OK, "{}", text(&own.1));

        assert_eq!(
            global_check.0,
            StatusCode::FORBIDDEN,
            "{}",
            text(&global_check.1)
        );
        assert_eq!(
            fallback_check.0,
            StatusCode::FORBIDDEN,
            "a repository falling back to the global policy: {}",
            text(&fallback_check.1)
        );
        assert!(
            text(&fallback_check.1).contains("global license policy"),
            "the refusal says why, so it is not read as nothing to check: {}",
            text(&fallback_check.1)
        );
        assert_eq!(absent_check.0, StatusCode::NOT_FOUND);
        assert_eq!(
            (config_only_check.0, text(&config_only_check.1)),
            (absent_check.0, text(&absent_check.1)),
            "a repositories scope alone, on its own private repository"
        );
        assert!(
            !scopeless_scans.contains(&global_scan),
            "a token with no scope that reads a policy lists no global scan policy"
        );
        assert!(
            unrestricted_scans.contains(&global_scan),
            "an unrestricted reading token lists the global scan policy"
        );
        for (what, (status, body)) in unrestricted_by_id {
            assert_eq!(
                status,
                StatusCode::OK,
                "unrestricted, {what}: {}",
                text(&body)
            );
        }
        assert_eq!(own_check.0, StatusCode::OK, "{}", text(&own_check.1));
        assert_eq!(
            unrestricted_global.0,
            StatusCode::OK,
            "{}",
            text(&unrestricted_global.1)
        );
        assert_eq!(
            unrestricted_fallback.0,
            StatusCode::OK,
            "{}",
            text(&unrestricted_fallback.1)
        );
        assert_eq!(
            scopeless_global.0,
            StatusCode::FORBIDDEN,
            "a token with no scope that reads a policy: {}",
            text(&scopeless_global.1)
        );
        for id in [&license, &outside, &global_license] {
            assert!(
                unrestricted_licenses.contains(id),
                "an unrestricted token keeps what its owner reads"
            );
            assert!(
                !scopeless_licenses.contains(id),
                "a token with no scope that reads a policy lists none of these"
            );
        }
    }

    /// Finding 1, minting. `POST /api/v1/auth/tokens` takes a selector naming
    /// any repository. The token it returns reads nothing its owner cannot.
    #[tokio::test]
    async fn a_selector_naming_an_unreadable_repository_opens_nothing() {
        let Some(rig) = rig().await else {
            return;
        };
        let r = &rig.hidden;
        let mint = |user: Uuid| {
            let rig = &rig;
            async move {
                let session = rig.session(user).await;
                let (status, body) = rig
                    .send(
                        "POST",
                        &session,
                        "/api/v1/auth/tokens",
                        Some(json!({
                            "name": format!("gj2p-{}", Uuid::new_v4()),
                            "scopes": READ,
                            "repo_selector": {"match_repos": [r.id]},
                        })),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK, "mint: {}", text(&body));
                let json: Value = serde_json::from_slice(&body).expect("json");
                format!("Bearer {}", json["token"].as_str().expect("token"))
            }
        };
        let stranger = mint(rig.stranger).await;
        let member = mint(rig.member).await;
        // A catalog row in the private repository, backed by a live artifact.
        let package_name = format!("gj2p-pkg-{}", Uuid::new_v4().simple());
        let package: Uuid = sqlx::query_scalar(
            "WITH a AS (INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) VALUES ($1, $2 || '/1.0.0/asset.bin', \
             $2, '1.0.0', 1, repeat('b', 64), 'application/octet-stream', \
             $2 || '/1.0.0/asset.bin')), \
             p AS (INSERT INTO packages (repository_id, name, version, size_bytes) \
             VALUES ($1, $2, '1.0.0', 1) RETURNING id), \
             v AS (INSERT INTO package_versions (package_id, version, size_bytes, \
             checksum_sha256) SELECT id, '1.0.0', 1, repeat('b', 64) FROM p) \
             SELECT id FROM p",
        )
        .bind(r.id)
        .bind(&package_name)
        .fetch_one(&rig.pool)
        .await
        .expect("seed a package");
        let mut packages = Vec::new();
        for (who, bearer) in [("stranger", &stranger), ("member", &member)] {
            packages.push((
                who,
                rig.listed(
                    who,
                    bearer,
                    &format!("/api/v1/packages?search={package_name}"),
                    "id",
                )
                .await,
                rig.get(bearer, &format!("/api/v1/packages/{package}"))
                    .await
                    .0,
                rig.get(bearer, &format!("/api/v1/packages/{package}/versions"))
                    .await
                    .0,
            ));
        }
        let _ = sqlx::query("DELETE FROM packages WHERE id = $1")
            .bind(package)
            .execute(&rig.pool)
            .await;

        let mut seen = Vec::new();
        for (who, bearer) in [("stranger", &stranger), ("member", &member)] {
            seen.push((
                who,
                rig.listed(who, bearer, "/api/v1/repositories?per_page=100", "id")
                    .await,
                rig.listed(who, bearer, "/api/v1/sbom/license-policies", "id")
                    .await,
                rig.listed(who, bearer, "/api/v1/security/policies", "id")
                    .await,
                rig.listed(who, bearer, "/api/v1/security/configs", "repository_id")
                    .await,
                rig.get(bearer, &format!("/api/v1/repositories/{}", r.key))
                    .await
                    .0,
            ));
        }
        let (repo, license, scan) = (
            r.id.to_string(),
            r.license_policy.to_string(),
            r.scan_policy.to_string(),
        );
        rig.teardown().await;

        for (who, repos, licenses, scans, configs, by_key) in seen {
            let reads = who == "member";
            assert_eq!(repos.contains(&repo), reads, "{who}: repository listing");
            assert_eq!(licenses.contains(&license), reads, "{who}: license policy");
            assert_eq!(scans.contains(&scan), reads, "{who}: scan policy");
            assert_eq!(configs.contains(&repo), reads, "{who}: scan config");
            assert_eq!(
                by_key,
                if reads {
                    StatusCode::OK
                } else {
                    StatusCode::NOT_FOUND
                },
                "{who}: the listing agrees with the read by key"
            );
        }
        for (who, listed, by_id, versions) in packages {
            let reads = who == "member";
            let want = if reads {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(
                listed.contains(&package.to_string()),
                reads,
                "{who}: package listing"
            );
            assert_eq!(by_id, want, "{who}: package by id");
            assert_eq!(versions, want, "{who}: package versions");
        }
    }

    /// Finding 4, the approval request. Filing one holds the single pending
    /// slot for the artifact, so it takes a scope that writes; and a private
    /// source the caller cannot read answers like a key naming nothing,
    /// whatever the shape of the rest of the request.
    #[tokio::test]
    async fn an_approval_request_takes_a_writing_scope_and_hides_a_private_source() {
        let Some(rig) = rig().await else {
            return;
        };
        let request = |source: &str, target: &str| {
            json!({
                "source_repository": source,
                "target_repository": target,
                "artifact_id": rig.staging.artifact,
                "skip_policy_check": false,
                "notes": null,
            })
        };
        let file = |bearer: &str, body: Value| {
            let bearer = bearer.to_string();
            let rig = &rig;
            async move {
                rig.send("POST", &bearer, "/api/v1/approval/request", Some(body))
                    .await
            }
        };
        let read = rig.token(rig.member, READ, None).await;
        let write = rig.token(rig.member, &["write:artifacts"], None).await;
        let stranger = rig.session(rig.stranger).await;

        let read_only = file(&read, request(&rig.staging.key, &rig.release.key)).await;
        let held = rig
            .count(
                "SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1",
                rig.staging.id,
            )
            .await;
        // The shape check refuses a target of another format, if it is reached.
        let hidden_source = file(&stranger, request(&rig.staging.key, &rig.misshaped.key)).await;
        let missing_source = file(
            &stranger,
            request(&format!("gj2p-none-{}", Uuid::new_v4()), &rig.misshaped.key),
        )
        .await;
        // The target as well. `requester` reads the source and nothing else:
        // a private target answers like a key naming nothing, whether the
        // request is well shaped (it used to be filed) or not (it used to get
        // the shape check's 400).
        let (requester, _) = tdh::create_user(&rig.pool).await;
        tdh::grant_repo_role(&rig.pool, rig.staging.id, requester, "developer").await;
        let requester_token = rig.token(requester, &["write:artifacts"], None).await;
        let requester_session = rig.session(requester).await;
        let mut hidden_targets = Vec::new();
        for (who, bearer) in [("token", &requester_token), ("session", &requester_session)] {
            let missing = file(
                bearer,
                request(&rig.staging.key, &format!("gj2p-none-{}", Uuid::new_v4())),
            )
            .await;
            for target in [&rig.release.key, &rig.misshaped.key] {
                hidden_targets.push((
                    who,
                    file(bearer, request(&rig.staging.key, target)).await,
                    missing.clone(),
                ));
            }
        }
        let held_for_hidden_target = rig
            .count(
                "SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1",
                rig.staging.id,
            )
            .await;
        // Control: the member's own mis-shaped request reaches the shape
        // check, now that the member can see the mis-shaped target.
        tdh::grant_repo_role(&rig.pool, rig.misshaped.id, rig.member, "developer").await;
        let member_misshaped = file(&write, request(&rig.staging.key, &rig.misshaped.key)).await;
        let allowed = file(&write, request(&rig.staging.key, &rig.release.key)).await;
        let pool = rig.pool.clone();
        rig.teardown().await;
        Rig::forget(&pool, requester).await;

        assert_eq!(
            read_only.0,
            StatusCode::FORBIDDEN,
            "a read token: {}",
            text(&read_only.1)
        );
        assert_eq!(held, 0, "a refused request holds no pending slot");
        assert_eq!(hidden_source.0, StatusCode::NOT_FOUND);
        assert_eq!(
            (hidden_source.0, text(&hidden_source.1)),
            (missing_source.0, text(&missing_source.1)),
            "a private source must answer exactly like a key naming nothing"
        );
        for (who, got, missing) in hidden_targets {
            assert_eq!(missing.0, StatusCode::NOT_FOUND, "{who}: control");
            assert_eq!(
                (got.0, text(&got.1)),
                (missing.0, text(&missing.1)),
                "{who}: a private target must answer exactly like a key naming nothing"
            );
        }
        assert_eq!(
            held_for_hidden_target, 0,
            "a request naming a target its author cannot see is not filed"
        );
        assert!(
            member_misshaped.0.is_client_error()
                && member_misshaped.0 != StatusCode::NOT_FOUND
                && member_misshaped.0 != StatusCode::FORBIDDEN,
            "the control must reach the shape check: {} {}",
            member_misshaped.0,
            text(&member_misshaped.1)
        );
        assert_eq!(
            allowed.0,
            StatusCode::CREATED,
            "a writing token of a member files the request: {}",
            text(&allowed.1)
        );
    }

    /// Findings 4 and 5, the promote routes. A token holding
    /// `promote:artifacts` whose owner cannot read a private source gets the
    /// missing-key answer on both routes; with a grant on the source alone it
    /// is refused a public target, and nothing is copied.
    #[tokio::test]
    async fn promotion_hides_an_unreadable_source_and_a_public_target_takes_a_grant() {
        let Some(rig) = rig().await else {
            return;
        };
        // The scope is admin-only to mint; the service mints it here as an
        // admin would for a CI account.
        let (ci, _) = tdh::create_service_account(&rig.pool).await;
        let token = rig.token(ci, &["promote:artifacts"], None).await;
        let single = |key: &str| {
            format!(
                "/api/v1/promotion/repositories/{key}/artifacts/{}/promote",
                rig.staging.artifact
            )
        };
        let bulk = |key: &str| format!("/api/v1/promotion/repositories/{key}/promote");
        let body = |target: &str| {
            json!({
                "target_repository": target,
                "artifact_ids": [rig.staging.artifact],
                "skip_policy_check": false,
                "notes": null,
            })
        };
        let none = format!("gj2p-none-{}", Uuid::new_v4());
        let post = |uri: String, body: Value| {
            let rig = &rig;
            let token = token.clone();
            async move { rig.send("POST", &token, &uri, Some(body)).await }
        };

        // No grant on the private staging repository.
        let mut hidden = Vec::new();
        for target in [&rig.open.key, &rig.misshaped.key] {
            hidden.push((
                "single",
                post(single(&rig.staging.key), body(target)).await,
                post(single(&none), body(target)).await,
            ));
            hidden.push((
                "bulk",
                post(bulk(&rig.staging.key), body(target)).await,
                post(bulk(&none), body(target)).await,
            ));
        }
        // With a grant on the source alone, the public target is refused. The
        // artifact has real bytes from here on, so nothing but the gate stands
        // between these requests and a copy.
        rig.give_bytes(&rig.staging).await;
        tdh::grant_repo_role(&rig.pool, rig.staging.id, ci, "developer").await;
        let public_single = post(single(&rig.staging.key), body(&rig.open.key)).await;
        let public_bulk = post(bulk(&rig.staging.key), body(&rig.open.key)).await;
        // A private target of another format, with no grant on it: the tenant
        // gate answers on both routes, and the shape check's 400 (what type
        // and format the target has) is not reached.
        let private_single = post(single(&rig.staging.key), body(&rig.misshaped.key)).await;
        let private_bulk = post(bulk(&rig.staging.key), body(&rig.misshaped.key)).await;
        // The public repository holds the one artifact it was seeded with.
        let in_target = rig
            .count(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1",
                rig.open.id,
            )
            .await;
        let open_key = rig.open.key.clone();
        // Control: with a grant on the target the same request promotes, so
        // the refusals above are the missing grant and nothing else.
        tdh::grant_repo_role(&rig.pool, rig.open.id, ci, "developer").await;
        let granted = post(single(&rig.staging.key), body(&rig.open.key)).await;
        let in_target_after = rig
            .count(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1",
                rig.open.id,
            )
            .await;
        let pool = rig.pool.clone();
        rig.teardown().await;
        Rig::forget(&pool, ci).await;

        for (route, got, want) in hidden {
            assert_eq!(want.0, StatusCode::NOT_FOUND, "{route}: control");
            assert_eq!(
                (got.0, text(&got.1)),
                (want.0, text(&want.1)),
                "{route}: a private source the caller cannot read must answer like a missing key"
            );
        }
        for (route, (status, body)) in [("single", public_single), ("bulk", public_bulk)] {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{route}: a public target takes a grant: {}",
                text(&body)
            );
            assert!(
                text(&body).contains(&open_key),
                "{route}: the refusal names the target: {}",
                text(&body)
            );
        }
        assert_eq!(in_target, 1, "a refused promotion copies nothing");
        for (route, (status, body)) in [("single", private_single), ("bulk", private_bulk)] {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{route}: a private target with no grant is the tenant gate's answer, \
                 not the shape check's: {}",
                text(&body)
            );
        }
        assert_eq!(
            granted.0,
            StatusCode::OK,
            "with a grant on the target: {}",
            text(&granted.1)
        );
        let granted: Value = serde_json::from_slice(&granted.1).expect("json");
        assert_eq!(granted["promoted"], json!(true), "{granted}");
        assert_eq!(
            in_target_after, 2,
            "the allowed promotion copies the artifact"
        );
    }

    /// Finding 5, rejection. Rejecting writes to the staging repository, and
    /// a public repository is open to read only: a promote-capable principal
    /// with no grant on it is refused, and with one it rejects.
    #[tokio::test]
    async fn rejecting_in_a_public_staging_repository_takes_a_grant() {
        let Some(rig) = rig().await else {
            return;
        };
        let stage = seed_repo(&rig.pool, "staging", "generic", "public").await;
        let (ci, _) = tdh::create_service_account(&rig.pool).await;
        let token = rig.token(ci, &["promote:artifacts"], None).await;
        let uri = format!(
            "/api/v1/promotion/repositories/{}/artifacts/{}/reject",
            stage.key, stage.artifact
        );
        let reject = || {
            let (rig, token, uri) = (&rig, token.clone(), uri.clone());
            async move {
                rig.send(
                    "POST",
                    &token,
                    &uri,
                    Some(json!({"reason": "gj2p", "notes": null})),
                )
                .await
            }
        };
        let refused = reject().await;
        tdh::grant_repo_role(&rig.pool, stage.id, ci, "developer").await;
        let allowed = reject().await;
        for sql in [
            "DELETE FROM license_policies WHERE repository_id = $1",
            "DELETE FROM scan_policies WHERE repository_id = $1",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(stage.id)
                .execute(&rig.pool)
                .await;
        }
        let pool = rig.pool.clone();
        rig.teardown().await;
        tdh::cleanup(&pool, stage.id, Uuid::nil()).await;
        Rig::forget(&pool, ci).await;

        assert_eq!(
            refused.0,
            StatusCode::FORBIDDEN,
            "no grant on the public staging repository: {}",
            text(&refused.1)
        );
        assert!(
            text(&refused.1).contains("reject artifacts"),
            "the refusal is worded for a rejection: {}",
            text(&refused.1)
        );
        assert_eq!(
            allowed.0,
            StatusCode::OK,
            "with a grant: {}",
            text(&allowed.1)
        );
    }

    /// Finding 5, the instance admin. A public promotion target takes
    /// exactly the check a private one does and nothing more, for an admin
    /// as for anyone: an unrestricted admin (`users.is_admin`, by session and
    /// by an unrestricted `admin` token) holding a grant on the source only
    /// is refused for a public target with the same answer as for a private
    /// one, and with a grant on the target (creating a repository gives its
    /// creator one) is let into both.
    #[tokio::test]
    async fn an_admin_is_decided_alike_for_a_public_and_a_private_target() {
        let Some(rig) = rig().await else {
            return;
        };
        rig.give_bytes(&rig.staging).await;
        // What creating the staging repository would have given the admin.
        tdh::grant_repo_role(&rig.pool, rig.staging.id, rig.admin, "repository-owner").await;
        let session = rig.session(rig.admin).await;
        let token = rig.token(rig.admin, &["admin"], None).await;
        let uri = format!(
            "/api/v1/promotion/repositories/{}/artifacts/{}/promote",
            rig.staging.key, rig.staging.artifact
        );
        let promote = |bearer: String, target: String| {
            let (rig, uri) = (&rig, uri.clone());
            async move {
                rig.send(
                    "POST",
                    &bearer,
                    &uri,
                    Some(json!({
                        "target_repository": target,
                        "skip_policy_check": false,
                        "notes": null,
                    })),
                )
                .await
            }
        };
        let (open_key, release_key) = (rig.open.key.clone(), rig.release.key.clone());
        let mut refused = Vec::new();
        for (who, bearer) in [("session", &session), ("token", &token)] {
            let public = promote(bearer.clone(), open_key.clone()).await;
            let private = promote(bearer.clone(), release_key.clone()).await;
            refused.push((who, public, private));
        }
        let copied_while_refused = rig
            .count(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1",
                rig.open.id,
            )
            .await
            + rig
                .count(
                    "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1",
                    rig.release.id,
                )
                .await;
        for repo in [rig.open.id, rig.release.id] {
            tdh::grant_repo_role(&rig.pool, repo, rig.admin, "repository-owner").await;
        }
        let public_allowed = promote(session.clone(), open_key.clone()).await;
        let private_allowed = promote(token.clone(), release_key.clone()).await;
        rig.teardown().await;

        for (who, public, private) in refused {
            assert_eq!(
                public.0,
                StatusCode::FORBIDDEN,
                "{who}: an admin with no grant on a public target: {}",
                text(&public.1)
            );
            assert_eq!(
                (
                    private.0,
                    text(&private.1).replace(&release_key, "<target>")
                ),
                (public.0, text(&public.1).replace(&open_key, "<target>")),
                "{who}: a public target gets the private target's answer"
            );
        }
        // The seeded artifact of each target, and nothing promoted.
        assert_eq!(
            copied_while_refused, 2,
            "a refused promotion copies nothing"
        );
        for (vis, (status, body)) in [("public", public_allowed), ("private", private_allowed)] {
            assert_eq!(
                status,
                StatusCode::OK,
                "{vis}: an admin with a grant on the target: {}",
                text(&body)
            );
        }
    }

    /// A scan config is read like `GET /repositories/{key}/security` reads
    /// it: with a scope that reads artifacts. A repositories scope reads the
    /// repository's policies and not its scan config.
    #[tokio::test]
    async fn a_scan_config_takes_a_scope_that_reads_artifacts() {
        let Some(rig) = rig().await else {
            return;
        };
        let r = &rig.hidden;
        let config_only = rig.token(rig.member, &["read:repositories"], None).await;
        let reader = rig.token(rig.member, &["read:artifacts"], None).await;
        let listed_to = |bearer: String| {
            let rig = &rig;
            async move {
                (
                    rig.listed(
                        "token",
                        &bearer,
                        "/api/v1/security/configs",
                        "repository_id",
                    )
                    .await,
                    rig.listed("token", &bearer, "/api/v1/sbom/license-policies", "id")
                        .await,
                    rig.get(&bearer, &format!("/api/v1/repositories/{}/security", r.key))
                        .await
                        .0,
                )
            }
        };
        let (config_only_configs, config_only_policies, config_only_by_key) =
            listed_to(config_only).await;
        let (reader_configs, _, reader_by_key) = listed_to(reader).await;
        let (repo, policy) = (r.id.to_string(), r.license_policy.to_string());
        rig.teardown().await;

        assert!(
            config_only_policies.contains(&policy),
            "a repositories scope reads the repository's policy"
        );
        assert!(
            !config_only_configs.contains(&repo),
            "a repositories scope does not list the scan config"
        );
        assert_eq!(
            config_only_by_key,
            StatusCode::NOT_FOUND,
            "the listing agrees with the read by key"
        );
        assert!(reader_configs.contains(&repo), "read:artifacts lists it");
        assert_eq!(reader_by_key, StatusCode::OK);
    }

    /// Findings 3 and 6. A token carrying the `admin` scope and restricted to
    /// a repository is not an admin (GHSA-8jr5-m466-gr96), so every admin
    /// route of this family refuses it before it looks at what the request
    /// names: one answer for the token's own repository, another repository
    /// and an id naming nothing.
    #[tokio::test]
    async fn a_restricted_admin_token_is_refused_by_every_admin_route() {
        let Some(rig) = rig().await else {
            return;
        };
        let token = rig
            .token(rig.admin, &["admin"], Some(&[rig.hidden.id]))
            .await;
        let full = rig.token(rig.admin, &["admin"], None).await;
        let named = [rig.hidden.id, rig.staging.id, Uuid::new_v4()];

        let mut answers: Vec<(String, Vec<(StatusCode, String)>)> = Vec::new();
        let mut record = |what: &str, got: Vec<(StatusCode, Bytes)>| {
            answers.push((
                what.to_string(),
                got.into_iter().map(|(s, b)| (s, text(&b))).collect(),
            ));
        };
        let mut got = Vec::new();
        for repo in named {
            got.push(
                rig.send(
                    "POST",
                    &token,
                    "/api/v1/sbom/license-policies",
                    Some(json!({
                        "repository_id": repo,
                        "name": "gj2p-restricted",
                        "allowed_licenses": ["GJ2P"],
                        "denied_licenses": [],
                    })),
                )
                .await,
            );
        }
        record("license policy upsert", got);
        record(
            "global license policy upsert",
            vec![
                rig.send(
                    "POST",
                    &token,
                    "/api/v1/sbom/license-policies",
                    Some(json!({
                        "repository_id": null,
                        "name": "gj2p-restricted",
                        "allowed_licenses": ["GJ2P"],
                        "denied_licenses": [],
                    })),
                )
                .await,
            ],
        );
        let mut got = Vec::new();
        for id in [
            rig.hidden.license_policy,
            rig.staging.license_policy,
            rig.global_license,
            Uuid::new_v4(),
        ] {
            got.push(
                rig.send(
                    "DELETE",
                    &token,
                    &format!("/api/v1/sbom/license-policies/{id}"),
                    None,
                )
                .await,
            );
        }
        record("license policy delete", got);
        let mut got = Vec::new();
        for repo in named {
            got.push(
                rig.send(
                    "POST",
                    &token,
                    "/api/v1/security/policies",
                    Some(json!({
                        "name": "gj2p-restricted",
                        "repository_id": repo,
                        "max_severity": "high",
                        "block_unscanned": false,
                        "block_on_fail": false,
                    })),
                )
                .await,
            );
        }
        record("scan policy create", got);
        let mut put = Vec::new();
        let mut del = Vec::new();
        for id in [
            rig.hidden.scan_policy,
            rig.staging.scan_policy,
            rig.global_scan,
            Uuid::new_v4(),
        ] {
            let uri = format!("/api/v1/security/policies/{id}");
            put.push(
                rig.send("PUT", &token, &uri, Some(json!({"name": "gj2p-changed"})))
                    .await,
            );
            del.push(rig.send("DELETE", &token, &uri, None).await);
        }
        record("scan policy update", put);
        record("scan policy delete", del);
        let mut got = Vec::new();
        for repo in named {
            got.push(
                rig.send(
                    "POST",
                    &token,
                    "/api/v1/security/scan",
                    Some(json!({"repository_id": repo})),
                )
                .await,
            );
        }
        for artifact in [rig.hidden.artifact, rig.staging.artifact, Uuid::new_v4()] {
            got.push(
                rig.send(
                    "POST",
                    &token,
                    "/api/v1/security/scan",
                    Some(json!({"artifact_id": artifact})),
                )
                .await,
            );
        }
        record("scan trigger", got);
        record(
            "curated CVE status",
            vec![
                rig.send(
                    "POST",
                    &token,
                    &format!("/api/v1/sbom/cve/status/{}", Uuid::new_v4()),
                    Some(json!({"status": "acknowledged"})),
                )
                .await,
            ],
        );
        let mut got = Vec::new();
        for repo in [rig.release.id, Uuid::new_v4()] {
            got.push(
                rig.send(
                    "POST",
                    &token,
                    "/api/v1/promotion-rules",
                    Some(json!({
                        "name": "gj2p-restricted",
                        "source_repo_id": rig.staging.id,
                        "target_repo_id": repo,
                    })),
                )
                .await,
            );
        }
        record("promotion rule create", got);
        for uri in [
            "/api/v1/security/dashboard",
            "/api/v1/security/scores",
            "/api/v1/security/scans",
            "/api/v1/promotion-rules",
            "/api/v1/approval/pending",
            "/api/v1/approval/history",
            "/api/v1/admin/audit",
        ] {
            record(uri, vec![rig.get(&token, uri).await]);
        }
        let full_dashboard = rig.get(&full, "/api/v1/security/dashboard").await;
        let changed = sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT COUNT(*) FROM license_policies WHERE name = 'gj2p-restricted') \
                  + (SELECT COUNT(*) FROM scan_policies \
                     WHERE name IN ('gj2p-restricted', 'gj2p-changed')) \
                  + (SELECT COUNT(*) FROM promotion_rules WHERE name = 'gj2p-restricted')",
        )
        .fetch_one(&rig.pool)
        .await
        .expect("count");
        let survivors = sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT COUNT(*) FROM license_policies WHERE id = ANY($1)) \
                  + (SELECT COUNT(*) FROM scan_policies WHERE id = ANY($1))",
        )
        .bind(vec![
            rig.hidden.license_policy,
            rig.staging.license_policy,
            rig.global_license,
            rig.hidden.scan_policy,
            rig.staging.scan_policy,
            rig.global_scan,
        ])
        .fetch_one(&rig.pool)
        .await
        .expect("count");
        rig.teardown().await;

        for (what, got) in answers {
            for (status, body) in &got {
                assert_eq!(*status, StatusCode::FORBIDDEN, "{what}: {body}");
            }
            assert!(
                got.windows(2).all(|w| w[0] == w[1]),
                "{what}: one answer whatever the request names: {got:?}"
            );
        }
        assert_eq!(changed, 0, "a refused write creates or renames nothing");
        assert_eq!(survivors, 6, "a refused delete removes nothing");
        assert_eq!(
            full_dashboard.0,
            StatusCode::OK,
            "an unrestricted admin token keeps the instance-wide views: {}",
            text(&full_dashboard.1)
        );
    }

    /// Finding 5, the approval routes. Approving executes the promotion and
    /// rejecting decides it, so a reviewer bound to the source alone has no
    /// standing in a public target: approving and rejecting are refused alike,
    /// since the reviewer can read the request (#7714), and with a grant on the
    /// target both go through.
    #[tokio::test]
    async fn reviewing_an_approval_into_a_public_target_takes_a_grant() {
        let Some(rig) = rig().await else {
            return;
        };
        rig.give_bytes(&rig.staging).await;
        // A second artifact, so one request can be approved and one rejected.
        let other = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
             content_type, storage_key) VALUES ($1, $2, 'b', $1::text, 1, repeat('c', 64), \
             'application/octet-stream', $1::text)",
        )
        .bind(other)
        .bind(rig.staging.id)
        .execute(&rig.pool)
        .await
        .expect("seed a second artifact");
        let requester = rig.token(rig.member, &["write:artifacts"], None).await;
        let mut filed = Vec::new();
        for artifact in [rig.staging.artifact, other] {
            let (status, body) = rig
                .send(
                    "POST",
                    &requester,
                    "/api/v1/approval/request",
                    Some(json!({
                        "source_repository": rig.staging.key,
                        "target_repository": rig.open.key,
                        "artifact_id": artifact,
                        "skip_policy_check": false,
                        "notes": null,
                    })),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "file: {}", text(&body));
            let json: Value = serde_json::from_slice(&body).expect("json");
            filed.push(json["id"].as_str().expect("id").to_string());
        }
        let (to_approve, to_reject) = (filed[0].clone(), filed[1].clone());
        // The reviewer is an admin holding a role on the source only.
        tdh::grant_repo_role(&rig.pool, rig.staging.id, rig.admin, "developer").await;
        let reviewer = rig.session(rig.admin).await;
        let review = |id: &str, verb: &str| {
            let (rig, reviewer) = (&rig, reviewer.clone());
            let uri = format!("/api/v1/approval/{id}/{verb}");
            async move {
                rig.send("POST", &reviewer, &uri, Some(json!({"notes": null})))
                    .await
            }
        };
        let approve_refused = review(&to_approve, "approve").await;
        let reject_refused = review(&to_reject, "reject").await;
        let reject_missing = review(&Uuid::new_v4().to_string(), "reject").await;
        let pending = rig
            .count(
                "SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1 \
                 AND status = 'pending'",
                rig.staging.id,
            )
            .await;
        let in_target = rig
            .count(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1",
                rig.open.id,
            )
            .await;
        // Control: the same reviewer with a grant on the target.
        tdh::grant_repo_role(&rig.pool, rig.open.id, rig.admin, "developer").await;
        let rejected = review(&to_reject, "reject").await;
        let approved = review(&to_approve, "approve").await;
        let open_key = rig.open.key.clone();
        rig.teardown().await;

        assert_eq!(
            approve_refused.0,
            StatusCode::FORBIDDEN,
            "approve with no grant on the public target: {}",
            text(&approve_refused.1)
        );
        assert!(
            text(&approve_refused.1).contains(&open_key),
            "the refusal names the target: {}",
            text(&approve_refused.1)
        );
        assert_eq!(reject_missing.0, StatusCode::NOT_FOUND);
        assert_eq!(
            (reject_refused.0, text(&reject_refused.1)),
            (approve_refused.0, text(&approve_refused.1)),
            "reject with no grant on the public target answers like approve"
        );
        assert_eq!(pending, 2, "a refused review decides nothing");
        assert_eq!(in_target, 1, "a refused approval copies nothing");
        assert_eq!(rejected.0, StatusCode::OK, "{}", text(&rejected.1));
        assert_eq!(approved.0, StatusCode::OK, "{}", text(&approved.1));
    }

    /// Findings 3 and 4 with a STORED token. A stored token carrying the
    /// `admin` scope and restricted to a repository is not an admin
    /// (GHSA-8jr5-m466-gr96), but `admin` grants every scope, so it is
    /// promote-capable: promote and reject reach the repository lookup and
    /// get the missing-key answer for a source outside its repositories
    /// (GHSA-v5vh-rj82-h9p9), while the admin-only routes (reviewing an
    /// approval, changing a promotion rule) refuse it with one 403 whatever
    /// the request names.
    #[tokio::test]
    async fn a_stored_restricted_admin_token_on_the_promotion_routes() {
        let Some(rig) = rig().await else {
            return;
        };
        let token = rig
            .token(rig.admin, &["admin"], Some(&[rig.hidden.id]))
            .await;
        let rule: Uuid = sqlx::query_scalar(
            "INSERT INTO promotion_rules (name, source_repo_id, target_repo_id) \
             VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(format!("gj2p-rule-{}", Uuid::new_v4()))
        .bind(rig.staging.id)
        .bind(rig.release.id)
        .fetch_one(&rig.pool)
        .await
        .expect("seed a promotion rule");
        let requester = rig.token(rig.member, &["write:artifacts"], None).await;
        let (status, body) = rig
            .send(
                "POST",
                &requester,
                "/api/v1/approval/request",
                Some(json!({
                    "source_repository": rig.staging.key,
                    "target_repository": rig.release.key,
                    "artifact_id": rig.staging.artifact,
                    "skip_policy_check": false,
                    "notes": null,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "file: {}", text(&body));
        let approval: Value = serde_json::from_slice(&body).expect("json");
        let approval = approval["id"].as_str().expect("id").to_string();

        let none = format!("gj2p-none-{}", Uuid::new_v4());
        let promote_body = json!({
            "target_repository": rig.release.key,
            "artifact_ids": [rig.staging.artifact],
            "skip_policy_check": false,
            "notes": null,
        });
        // (what, the request naming something real, the same naming nothing)
        let mut lookups = Vec::new();
        for (what, tail, body) in [
            (
                "promote",
                format!("artifacts/{}/promote", rig.staging.artifact),
                promote_body.clone(),
            ),
            ("bulk promote", "promote".to_string(), promote_body.clone()),
            (
                "reject artifact",
                format!("artifacts/{}/reject", rig.staging.artifact),
                json!({"reason": "gj2p", "notes": null}),
            ),
        ] {
            let uri = |key: &str| format!("/api/v1/promotion/repositories/{key}/{tail}");
            lookups.push((
                what,
                rig.send("POST", &token, &uri(&rig.staging.key), Some(body.clone()))
                    .await,
                rig.send("POST", &token, &uri(&none), Some(body.clone()))
                    .await,
            ));
        }
        let mut admin_only = Vec::new();
        for (what, method, real, absent, body) in [
            (
                "approve",
                "POST",
                format!("/api/v1/approval/{approval}/approve"),
                format!("/api/v1/approval/{}/approve", Uuid::new_v4()),
                Some(json!({"notes": null})),
            ),
            (
                "reject approval",
                "POST",
                format!("/api/v1/approval/{approval}/reject"),
                format!("/api/v1/approval/{}/reject", Uuid::new_v4()),
                Some(json!({"notes": null})),
            ),
            (
                "rule update",
                "PUT",
                format!("/api/v1/promotion-rules/{rule}"),
                format!("/api/v1/promotion-rules/{}", Uuid::new_v4()),
                Some(json!({"name": "gj2p-renamed"})),
            ),
            (
                "rule delete",
                "DELETE",
                format!("/api/v1/promotion-rules/{rule}"),
                format!("/api/v1/promotion-rules/{}", Uuid::new_v4()),
                None,
            ),
        ] {
            admin_only.push((
                what,
                rig.send(method, &token, &real, body.clone()).await,
                rig.send(method, &token, &absent, body).await,
            ));
        }
        let rule_left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM promotion_rules WHERE id = $1 AND name <> 'gj2p-renamed'",
        )
        .bind(rule)
        .fetch_one(&rig.pool)
        .await
        .expect("count");
        let pending = rig
            .count(
                "SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1 \
                 AND status = 'pending'",
                rig.staging.id,
            )
            .await;
        let in_target = rig
            .count(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1",
                rig.release.id,
            )
            .await;
        let _ = sqlx::query("DELETE FROM promotion_rules WHERE id = $1")
            .bind(rule)
            .execute(&rig.pool)
            .await;
        rig.teardown().await;

        for (what, real, absent) in lookups {
            assert_eq!(absent.0, StatusCode::NOT_FOUND, "{what}: control");
            assert_eq!(
                (real.0, text(&real.1)),
                (absent.0, text(&absent.1)),
                "{what}: a source outside the token answers like a missing key"
            );
        }
        for (what, real, absent) in admin_only {
            assert_eq!(real.0, StatusCode::FORBIDDEN, "{what}: {}", text(&real.1));
            assert_eq!(
                (real.0, text(&real.1)),
                (absent.0, text(&absent.1)),
                "{what}: one answer whatever the request names"
            );
        }
        assert_eq!(rule_left, 1, "the rule is neither renamed nor deleted");
        assert_eq!(pending, 1, "the approval is still pending");
        assert_eq!(in_target, 1, "nothing was promoted");
    }

    /// A restricted token of an ADMIN is not an admin (GHSA-8jr5-m466-gr96),
    /// on the listing as on the read by key: it lists the repositories it
    /// names that are not private or that its owner holds a grant on, not
    /// what the admin's own session lists.
    #[tokio::test]
    async fn an_admins_restricted_token_lists_by_the_admins_grants() {
        let Some(rig) = rig().await else {
            return;
        };
        let token = rig
            .token(rig.admin, READ, Some(&[rig.hidden.id, rig.open.id]))
            .await;
        let session = rig.session(rig.admin).await;
        let uri = "/api/v1/repositories?per_page=100";
        let by_key = format!("/api/v1/repositories/{}", rig.hidden.key);
        let before = rig.listed("token", &token, uri, "id").await;
        let before_by_key = rig.get(&token, &by_key).await.0;
        let session_by_key = rig.get(&session, &by_key).await.0;
        tdh::grant_repo_role(&rig.pool, rig.hidden.id, rig.admin, "developer").await;
        let after = rig.listed("token", &token, uri, "id").await;
        let after_by_key = rig.get(&token, &by_key).await.0;
        let (hidden, open) = (rig.hidden.id.to_string(), rig.open.id.to_string());
        rig.teardown().await;

        assert_eq!(
            session_by_key,
            StatusCode::OK,
            "the admin's session reads it"
        );
        assert!(before.contains(&open), "a public repository it names");
        assert!(
            !before.contains(&hidden),
            "a private repository its owner holds no grant on"
        );
        assert_eq!(
            before_by_key,
            StatusCode::NOT_FOUND,
            "the listing agrees with the read by key"
        );
        assert!(after.contains(&hidden), "with a grant it is listed");
        assert_eq!(after_by_key, StatusCode::OK);
    }
}
