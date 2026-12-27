//! GHSA-cq62-w9h8-9q63: an API token whose scopes grant neither
//! `read:artifacts` nor `write:artifacts` (publishing includes reading) reads
//! exactly what an anonymous caller reads.
//!
//! Router-level: every request goes through `create_router`, so the auth
//! middleware, `repo_visibility_middleware`, `require_visible`, the artifact
//! and tree gates and the listing helpers are the production ones. One test
//! per route class:
//!
//! * native format reads (`/general`, `/pypi`), decided by the middleware;
//! * REST reads of a repository by key, decided by `require_visible`;
//! * REST reads of an artifact by id and the tree browser;
//! * listings and search;
//! * the curation sync flow, which a `trigger:sync` token keeps;
//! * download tickets, which now carry `read:artifacts`;
//! * publish-only (`write:artifacts`) tokens, which keep reading;
//! * LFS batch (a POST that reads), quick search, tree content, the
//!   per-artifact SBOM and a virtual repository's member walk;
//! * `delete:artifacts`-only tokens and tokens stored with no scopes, and the
//!   refusal to mint an empty scope list.
//!
//! The principals: a service account with no grant whose token carries
//! `trigger:sync` only (the authorization matrix's `sa`, #6862), the same
//! account with `trigger:sync` and `read:artifacts`, and a user holding
//! `reader` on a private repository (and a private Maven repository) with a
//! `promote:artifacts`-only token, a `write:artifacts`-only token and a
//! `read:artifacts` token.

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;

    const ARTIFACT_PATH: &str = "cq62/1.0.0/cq62.bin";
    const MAVEN_JAR_PATH: &str = "com/example/cq62/1.0.0/cq62-1.0.0.jar";
    const MAVEN_METADATA_PATH: &str = "com/example/cq62/maven-metadata.xml";

    struct Repo {
        id: Uuid,
        key: String,
        artifact: Uuid,
        bytes: Bytes,
    }

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        /// `internal` generic repository, one artifact.
        internal: Repo,
        /// `private` generic repository, one artifact; `owner` reads it.
        private: Repo,
        /// `internal` pypi repository (a second native format).
        internal_pypi: (Uuid, String),
        /// `internal` staging repository the service account administers
        /// curation for (`developer` on it: the tenant gate).
        staging: (Uuid, String),
        /// Unique artifact name, for search.
        name: String,
        sa: Uuid,
        owner: Uuid,
        /// `trigger:sync` only.
        sync: String,
        /// `trigger:sync` + `read:artifacts`.
        sync_read: String,
        /// The private repository's reader, `write:artifacts` only: publishing
        /// includes reading.
        owner_write: String,
        /// The private repository's reader, `promote:artifacts` only: no read.
        owner_promote: String,
        /// `private` Maven repository, `owner` reads it; one `1.0.0` of
        /// `com.example.cq62:cq62`, so `maven-metadata.xml` is generated.
        maven: (Uuid, String),
        /// The private repository's reader, `read:artifacts`.
        owner_read: String,
    }

    async fn set_visibility(pool: &sqlx::PgPool, id: Uuid, vis: &str) {
        sqlx::query("UPDATE repositories SET visibility = $2::repository_visibility WHERE id = $1")
            .bind(id)
            .bind(vis)
            .execute(pool)
            .await
            .expect("set visibility");
    }

    impl Rig {
        async fn new(pool: sqlx::PgPool) -> Self {
            let (internal_id, internal_key, dir) =
                tdh::create_repo(&pool, "local", "generic").await;
            let (private_id, private_key, private_dir) =
                tdh::create_repo(&pool, "local", "generic").await;
            let (pypi_id, pypi_key, _) = tdh::create_repo(&pool, "local", "pypi").await;
            let (staging_id, staging_key, _) = tdh::create_repo(&pool, "staging", "rpm").await;
            let (maven_id, maven_key, maven_dir) = tdh::create_repo(&pool, "local", "maven").await;
            for (id, vis) in [
                (internal_id, "internal"),
                (private_id, "private"),
                (pypi_id, "internal"),
                (staging_id, "internal"),
                (maven_id, "private"),
            ] {
                set_visibility(&pool, id, vis).await;
            }
            let state = tdh::build_state(pool.clone(), dir.to_str().expect("utf8"));

            let (sa, _) = tdh::create_service_account(&pool).await;
            let (owner, _) = tdh::create_user(&pool).await;
            tdh::grant_repo_role(&pool, private_id, owner, "reader").await;
            tdh::grant_repo_role(&pool, maven_id, owner, "reader").await;
            tdh::grant_repo_role(&pool, staging_id, sa, "developer").await;

            let name = format!("cq62-{}", Uuid::new_v4().simple());
            let seed = |id: Uuid,
                        key: String,
                        dir: std::path::PathBuf,
                        path: &'static str,
                        marker: &'static str| {
                let state = state.clone();
                let pool = pool.clone();
                let name = name.clone();
                async move {
                    let bytes = Bytes::from_static(marker.as_bytes());
                    let info = tdh::make_repo_info(id, &key, &dir, "local", None);
                    let artifact = tdh::seed_artifact(
                        &state,
                        &pool,
                        &info,
                        &format!("cq62/{id}"),
                        path,
                        &name,
                        "1.0.0",
                        "application/octet-stream",
                        bytes.clone(),
                        owner,
                    )
                    .await;
                    Repo {
                        id,
                        key,
                        artifact,
                        bytes,
                    }
                }
            };
            let internal = seed(
                internal_id,
                internal_key,
                dir,
                ARTIFACT_PATH,
                "cq62 internal bytes",
            )
            .await;
            let private = seed(
                private_id,
                private_key,
                private_dir,
                ARTIFACT_PATH,
                "cq62 private bytes",
            )
            .await;
            let jar = seed(
                maven_id,
                maven_key.clone(),
                maven_dir,
                MAVEN_JAR_PATH,
                "cq62 maven jar",
            )
            .await;
            sqlx::query(
                "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                 VALUES ($1, 'maven', $2) \
                 ON CONFLICT (artifact_id) DO UPDATE SET format = 'maven', metadata = $2",
            )
            .bind(jar.artifact)
            .bind(serde_json::json!({"groupId": "com.example", "artifactId": "cq62"}))
            .execute(&pool)
            .await
            .expect("maven metadata row");

            let auth = crate::services::auth_service::AuthService::new(
                pool.clone(),
                Arc::new(state.config.clone()),
            );
            let mint = |user: Uuid, scopes: &[&str]| {
                let auth = &auth;
                let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
                async move {
                    let (token, _) = auth
                        .generate_api_token(user, "cq62", scopes, Some(1))
                        .await
                        .expect("mint token");
                    format!("Bearer {token}")
                }
            };
            let sync = mint(sa, &["trigger:sync"]).await;
            let sync_read = mint(sa, &["trigger:sync", "read:artifacts"]).await;
            let owner_write = mint(owner, &["write:artifacts"]).await;
            let owner_promote = mint(owner, &["promote:artifacts"]).await;
            let owner_read = mint(owner, &["read:artifacts"]).await;

            Self {
                pool,
                state,
                internal,
                private,
                internal_pypi: (pypi_id, pypi_key),
                staging: (staging_id, staging_key),
                name,
                sa,
                owner,
                sync,
                sync_read,
                owner_write,
                owner_promote,
                maven: (maven_id, maven_key),
                owner_read,
            }
        }

        async fn send(
            &self,
            method: &str,
            bearer: Option<&str>,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, Bytes) {
            let app = crate::api::routes::create_router(self.state.clone());
            let mut req = Request::builder().method(method).uri(uri);
            if let Some(b) = bearer {
                req = req.header("authorization", b);
            }
            let body = match body {
                Some(v) => {
                    req = req.header("content-type", "application/json");
                    Body::from(v.to_string())
                }
                None => Body::empty(),
            };
            // In a request scope, as `correlation_id_middleware` gives every
            // production request: a ticket is bound to the token recorded there.
            crate::api::middleware::request_span::with_request_span(
                tracing::Span::none(),
                tdh::send(app, req.body(body).expect("request")),
            )
            .await
        }

        /// A further API token for `user`.
        async fn mint(&self, user: Uuid, scopes: &[&str]) -> String {
            let auth = crate::services::auth_service::AuthService::new(
                self.pool.clone(),
                Arc::new(self.state.config.clone()),
            );
            let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
            let (token, _) = auth
                .generate_api_token(user, "cq62", scopes, Some(1))
                .await
                .expect("mint token");
            format!("Bearer {token}")
        }

        async fn get(&self, bearer: Option<&str>, uri: &str) -> (StatusCode, Bytes) {
            self.send("GET", bearer, uri, None).await
        }

        /// `bearer` must get from `uri` what it gets for a key naming no
        /// repository (`missing`), not a success, and never `bytes`.
        async fn assert_hidden(
            &self,
            who: &str,
            bearer: &str,
            uri: &str,
            missing: &str,
            bytes: &[u8],
        ) {
            let (status, body) = self.get(Some(bearer), uri).await;
            let (m_status, m_body) = self.get(Some(bearer), missing).await;
            let text = String::from_utf8_lossy(&body);
            assert!(
                !status.is_success(),
                "{who}: GET {uri} must be refused, got {status}: {text}"
            );
            assert_eq!(
                (status, &body),
                (m_status, &m_body),
                "{who}: GET {uri} must answer exactly like a missing repository ({missing})"
            );
            assert!(
                !body.windows(bytes.len()).any(|w| w == bytes),
                "{who}: GET {uri} served the artifact bytes"
            );
        }

        async fn assert_reads(&self, who: &str, bearer: &str, uri: &str) -> Bytes {
            let (status, body) = self.get(Some(bearer), uri).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{who}: GET {uri}: {}",
                String::from_utf8_lossy(&body)
            );
            body
        }

        async fn teardown(self) {
            let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = ANY($1)")
                .bind(vec![self.sa, self.owner])
                .execute(&self.pool)
                .await;
            for id in [
                self.internal.id,
                self.private.id,
                self.internal_pypi.0,
                self.staging.0,
                self.maven.0,
            ] {
                tdh::cleanup(&self.pool, id, Uuid::nil()).await;
            }
            tdh::cleanup_user(&self.pool, self.sa).await;
            tdh::cleanup_user(&self.pool, self.owner).await;
        }
    }

    /// The pure decision `require_visible` takes, against every answer of the
    /// Lean model (`formal/ArtifactKeeper/Auth/ReadBaseline.lean`).
    #[test]
    fn read_baseline_matches_the_lean_vectors() {
        use crate::api::handlers::repositories::{read_baseline, ReadBaseline, ReadCaller};
        use crate::models::repository::RepositoryVisibility;
        const VECTORS: &str = include_str!("../../../../formal/vectors/read_baseline.txt");
        let mut header_cases = None;
        let mut cases = 0usize;
        for line in VECTORS.lines() {
            if let Some(n) = line.strip_prefix("# cases: ") {
                header_cases = Some(n.parse::<usize>().expect("case count"));
                continue;
            }
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (input, expected) = line.split_once(" => ").expect("`input => answer`");
            let tokens: Vec<&str> = input.split(' ').collect();
            let ["baseline", caller, vis] = tokens[..] else {
                panic!("unexpected vector line {line:?}");
            };
            let caller = match caller {
                "anon" => None,
                bits => {
                    let bit = |i: usize| bits.as_bytes()[i] == b'1';
                    // The token's scopes, through the production scope check:
                    // `trigger:sync` stands for every scope that grants no read.
                    let mut scopes = vec!["trigger:sync".to_string()];
                    if bit(0) {
                        scopes.push("read:artifacts".to_string());
                    }
                    if bit(1) {
                        scopes.push("write:artifacts".to_string());
                    }
                    let token = crate::api::middleware::auth::AuthExtension {
                        is_api_token: true,
                        scopes: Some(scopes),
                        ..Default::default()
                    };
                    Some(ReadCaller {
                        reads: token.reads_artifacts(),
                        in_scope: bit(2),
                        is_admin: bit(3),
                    })
                }
            };
            let vis = match vis {
                "public" => RepositoryVisibility::Public,
                "internal" => RepositoryVisibility::Internal,
                "private" => RepositoryVisibility::Private,
                other => panic!("unknown visibility {other:?}"),
            };
            let got = match read_baseline(caller, vis) {
                ReadBaseline::Allow => "allow",
                ReadBaseline::Hidden => "hidden",
                ReadBaseline::IfGranted => "if-granted",
                ReadBaseline::IfAnonymousRule => "if-anonymous-rule",
            };
            assert_eq!(got, expected, "{line}");
            cases += 1;
        }
        assert_eq!(Some(cases), header_cases, "every vector line was replayed");
    }

    /// The middleware's classification: reads drop a credential that may not
    /// read artifacts; writes, the pub upload negotiation (a write carried by
    /// GET) and credentials that may read keep it.
    #[test]
    fn native_reads_as_anonymous_classification() {
        use crate::api::middleware::auth::{reads_as_anonymous, AuthExtension};
        use axum::http::Method;
        let tok = |scopes: &[&str]| AuthExtension {
            is_api_token: true,
            scopes: Some(scopes.iter().map(|s| s.to_string()).collect()),
            ..Default::default()
        };
        let sync = tok(&["trigger:sync"]);
        let promote = tok(&["promote:artifacts"]);
        let write = tok(&["write:artifacts"]);
        let bare_write = tok(&["write"]);
        let read = tok(&["read:artifacts"]);
        let bare_read = tok(&["read"]);
        let session = AuthExtension::default();
        let get = Method::GET;
        let p = "/pypi/k/simple/";
        assert!(reads_as_anonymous(Some(&sync), &get, p));
        assert!(reads_as_anonymous(Some(&promote), &Method::HEAD, p));
        // Publishing includes reading.
        assert!(!reads_as_anonymous(Some(&write), &get, p));
        assert!(!reads_as_anonymous(Some(&bare_write), &get, p));
        assert!(reads_as_anonymous(
            Some(&sync),
            &Method::POST,
            "/pypi/k/pypi"
        ));
        assert!(!reads_as_anonymous(Some(&read), &get, p));
        assert!(!reads_as_anonymous(Some(&bare_read), &get, p));
        assert!(!reads_as_anonymous(Some(&session), &get, p));
        assert!(!reads_as_anonymous(None, &get, p));
        assert!(!reads_as_anonymous(
            Some(&write),
            &Method::PUT,
            "/npm/k/pkg"
        ));
        assert!(!reads_as_anonymous(
            Some(&write),
            &Method::POST,
            "/lfs/k/objects/batch"
        ));
        for upload in [
            "/pub/k/api/packages/versions/new",
            "/pub/k/api/packages/versions/newUploadFinish",
        ] {
            assert!(
                !reads_as_anonymous(Some(&promote), &get, upload),
                "{upload}"
            );
        }
        for read_path in [
            "/pub/k/api/packages/versions/new/x",
            "/pub//api/packages/versions/new",
            "/pub/k/api/packages/demo",
        ] {
            assert!(
                reads_as_anonymous(Some(&promote), &get, read_path),
                "{read_path}"
            );
        }
    }

    fn missing_key() -> String {
        format!("cq62-missing-{}", Uuid::new_v4().simple())
    }

    /// Native format routes (`repo_visibility_middleware`): the matrix found
    /// 285 cells where the `trigger:sync` token read an `internal`
    /// repository. It must get the anonymous answer, which for an unknown key
    /// is the same.
    #[tokio::test]
    async fn native_reads_without_read_scope_are_anonymous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let general = |key: &str| format!("/general/{key}/{ARTIFACT_PATH}");
        let pypi = |key: &str| format!("/pypi/{key}/simple/");

        // Red on main: 200 with the bytes / the index.
        for (uri, miss) in [
            (general(&rig.internal.key), general(&missing)),
            (pypi(&rig.internal_pypi.1), pypi(&missing)),
        ] {
            rig.assert_hidden("trigger:sync", &rig.sync, &uri, &miss, &rig.internal.bytes)
                .await;
            let (anon, _) = rig.get(None, &uri).await;
            let (tok, _) = rig.get(Some(&rig.sync), &uri).await;
            assert_eq!(
                tok, anon,
                "trigger:sync: GET {uri} must answer as anonymous"
            );
        }
        // LFS batch is a POST that reads: the download negotiation hands out
        // object URLs. Red on main: 200 for the `trigger:sync` token.
        let (lfs_id, lfs_key, lfs_dir) = tdh::create_repo(&rig.pool, "local", "gitlfs").await;
        set_visibility(&rig.pool, lfs_id, "internal").await;
        let oid = format!("{:064x}", 0xc62u32);
        let info = tdh::make_repo_info(lfs_id, &lfs_key, &lfs_dir, "local", None);
        tdh::seed_artifact_with_checksum(
            &rig.state,
            &rig.pool,
            &info,
            &format!("cq62/{lfs_id}"),
            "lfs/obj",
            "lfsobj",
            "1",
            "application/octet-stream",
            Bytes::from_static(b"cq62 lfs bytes"),
            rig.owner,
            &oid,
        )
        .await;
        let batch = format!("/lfs/{lfs_key}/objects/batch");
        let batch_body =
            serde_json::json!({"operation": "download", "objects": [{"oid": oid, "size": 14}]});
        let (anon, _) = rig
            .send("POST", None, &batch, Some(batch_body.clone()))
            .await;
        let (tok, tok_body) = rig
            .send("POST", Some(&rig.sync), &batch, Some(batch_body.clone()))
            .await;
        let (read, read_body) = rig
            .send("POST", Some(&rig.sync_read), &batch, Some(batch_body))
            .await;
        tdh::cleanup(&rig.pool, lfs_id, Uuid::nil()).await;
        assert!(
            !tok.is_success() && tok == anon,
            "trigger:sync: POST {batch} must answer as anonymous ({anon}), got {tok}: {}",
            String::from_utf8_lossy(&tok_body)
        );
        assert_eq!(
            read,
            StatusCode::OK,
            "trigger:sync+read: POST {batch}: {}",
            String::from_utf8_lossy(&read_body)
        );

        // The owner's grant does not reach through a promote-only token.
        rig.assert_hidden(
            "promote:artifacts",
            &rig.owner_promote,
            &general(&rig.private.key),
            &general(&missing),
            &rig.private.bytes,
        )
        .await;

        // Controls: the read scope reads.
        let body = rig
            .assert_reads(
                "trigger:sync+read",
                &rig.sync_read,
                &general(&rig.internal.key),
            )
            .await;
        assert_eq!(body, rig.internal.bytes);
        rig.assert_reads(
            "trigger:sync+read",
            &rig.sync_read,
            &pypi(&rig.internal_pypi.1),
        )
        .await;
        let body = rig
            .assert_reads(
                "read:artifacts",
                &rig.owner_read,
                &general(&rig.private.key),
            )
            .await;
        assert_eq!(body, rig.private.bytes);
        rig.teardown().await;
    }

    /// The owner's grant on a `private` repository does not reach through a
    /// token without `read:artifacts`, on any route class (native, REST by
    /// key, artifact by id, listing).
    #[tokio::test]
    async fn private_grants_do_not_reach_through_a_token_without_read_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let p = &rig.private;
        let unknown = Uuid::new_v4();
        for (uri, miss) in [
            (
                format!("/general/{}/{ARTIFACT_PATH}", p.key),
                format!("/general/{missing}/{ARTIFACT_PATH}"),
            ),
            (
                format!("/api/v1/repositories/{}/download/{ARTIFACT_PATH}", p.key),
                format!("/api/v1/repositories/{missing}/download/{ARTIFACT_PATH}"),
            ),
            (
                format!("/api/v1/artifacts/{}", p.artifact),
                format!("/api/v1/artifacts/{unknown}"),
            ),
        ] {
            rig.assert_hidden(
                "promote:artifacts",
                &rig.owner_promote,
                &uri,
                &miss,
                &p.bytes,
            )
            .await;
            rig.assert_reads("read:artifacts", &rig.owner_read, &uri)
                .await;
        }
        let list = format!("/api/v1/repositories?q={}&per_page=100", p.key);
        let (_, body) = rig.get(Some(&rig.owner_promote), &list).await;
        assert!(
            !String::from_utf8_lossy(&body).contains(&p.key),
            "promote:artifacts: GET {list} names the private repository"
        );
        rig.teardown().await;
    }

    /// Quick search, the tree browser's content read and the per-artifact
    /// SBOM. Red on main: the `trigger:sync` token is answered from the
    /// internal repository.
    #[tokio::test]
    async fn quick_search_tree_content_and_sbom_without_read_scope_are_anonymous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let unknown = Uuid::new_v4();
        let a = &rig.internal;
        sqlx::query(
            "INSERT INTO sbom_documents (artifact_id, repository_id, format, format_version, \
             content, content_hash, licenses) \
             VALUES ($1, $2, 'cyclonedx', '1.5', '{}'::jsonb, $3, ARRAY['CQ62-LICENSE'])",
        )
        .bind(a.artifact)
        .bind(a.id)
        .bind(format!("{:064x}", 0xc62u32))
        .execute(&rig.pool)
        .await
        .expect("seed sbom");

        let quick = format!("/api/v1/search/quick?q={}&limit=50", rig.name);
        let (_, body) = rig.get(Some(&rig.sync), &quick).await;
        assert!(
            !String::from_utf8_lossy(&body).contains(&a.key),
            "trigger:sync: GET {quick} names the internal repository"
        );
        let (status, body) = rig.get(Some(&rig.sync_read), &quick).await;
        assert!(
            status.is_success() && String::from_utf8_lossy(&body).contains(&a.key),
            "trigger:sync+read: GET {quick} ({status}) must find the artifact"
        );

        // The tree's 404 names the requested key, so the answer is compared
        // with the missing key's by status and the bytes are checked absent.
        let content =
            |key: &str| format!("/api/v1/tree/content?repository_key={key}&path={ARTIFACT_PATH}");
        let (status, body) = rig.get(Some(&rig.sync), &content(&a.key)).await;
        let (m_status, _) = rig.get(Some(&rig.sync), &content(&missing)).await;
        assert!(
            status == m_status
                && !status.is_success()
                && !body.windows(a.bytes.len()).any(|w| w == &a.bytes[..]),
            "trigger:sync: GET {} must answer like a missing repository ({m_status}), got {status}: {}",
            content(&a.key),
            String::from_utf8_lossy(&body)
        );
        let body = rig
            .assert_reads("trigger:sync+read", &rig.sync_read, &content(&a.key))
            .await;
        assert_eq!(body, a.bytes);

        let sbom = |id: Uuid| format!("/api/v1/sbom/by-artifact/{id}");
        rig.assert_hidden(
            "trigger:sync",
            &rig.sync,
            &sbom(a.artifact),
            &sbom(unknown),
            b"CQ62-LICENSE",
        )
        .await;
        rig.assert_reads("trigger:sync+read", &rig.sync_read, &sbom(a.artifact))
            .await;

        let _ = sqlx::query("DELETE FROM sbom_documents WHERE repository_id = $1")
            .bind(a.id)
            .execute(&rig.pool)
            .await;
        rig.teardown().await;
    }

    /// A public virtual repository whose member is `internal`: the member walk
    /// decides for the anonymous caller when the token may not read, so the
    /// member's artifacts are not listed through the virtual.
    #[tokio::test]
    async fn virtual_member_walk_without_read_scope_is_anonymous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let (virt_id, virt_key, _) = tdh::create_repo(&rig.pool, "virtual", "generic").await;
        set_visibility(&rig.pool, virt_id, "public").await;
        tdh::link_virtual_member(&rig.pool, virt_id, rig.internal.id, 1).await;
        let list = format!("/api/v1/repositories/{virt_key}/artifacts?per_page=100");
        let (anon_status, anon_body) = rig.get(None, &list).await;
        let (status, body) = rig.get(Some(&rig.sync), &list).await;
        let (read_status, read_body) = rig.get(Some(&rig.sync_read), &list).await;
        tdh::cleanup(&rig.pool, virt_id, Uuid::nil()).await;
        assert!(
            !String::from_utf8_lossy(&anon_body).contains(ARTIFACT_PATH),
            "anonymous: GET {list} ({anon_status}) lists the internal member's artifact"
        );
        assert!(
            !String::from_utf8_lossy(&body).contains(ARTIFACT_PATH),
            "trigger:sync: GET {list} ({status}) lists the internal member's artifact: {}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            read_status.is_success() && String::from_utf8_lossy(&read_body).contains(ARTIFACT_PATH),
            "trigger:sync+read: GET {list} ({read_status}) must list the member's artifact"
        );
        rig.teardown().await;
    }

    /// A `delete:artifacts`-only token and a token stored with no scopes at
    /// all (one minted before an empty list was refused) read as anonymous;
    /// minting an empty list is refused.
    #[tokio::test]
    async fn empty_and_delete_only_tokens_are_anonymous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let auth = crate::services::auth_service::AuthService::new(
            rig.pool.clone(),
            Arc::new(rig.state.config.clone()),
        );
        let delete_only = rig.mint(rig.sa, &["delete:artifacts"]).await;
        let empty = rig.mint(rig.sa, &["read:artifacts"]).await;
        let prefix = crate::services::auth_service::AuthService::api_token_prefix(
            empty.trim_start_matches("Bearer "),
        )
        .expect("token prefix")
        .to_string();
        let updated = sqlx::query(
            "UPDATE api_tokens SET scopes = '{}' WHERE user_id = $1 AND token_prefix = $2",
        )
        .bind(rig.sa)
        .bind(&prefix)
        .execute(&rig.pool)
        .await
        .expect("empty the scopes")
        .rows_affected();
        assert_eq!(updated, 1, "one stored token emptied");
        for (who, bearer) in [("delete:artifacts", &delete_only), ("no scopes", &empty)] {
            for (uri, miss) in [
                (
                    format!("/general/{}/{ARTIFACT_PATH}", rig.internal.key),
                    format!("/general/{missing}/{ARTIFACT_PATH}"),
                ),
                (
                    format!("/api/v1/repositories/{}/artifacts", rig.internal.key),
                    format!("/api/v1/repositories/{missing}/artifacts"),
                ),
            ] {
                rig.assert_hidden(who, bearer, &uri, &miss, &rig.internal.bytes)
                    .await;
            }
        }
        let refused = auth
            .generate_api_token(rig.sa, "cq62-empty", vec![], Some(1))
            .await;
        assert!(
            matches!(refused, Err(crate::error::AppError::Validation(_))),
            "an empty scope list must be refused at mint"
        );
        rig.teardown().await;
    }

    /// Filing an approval request is the first half of a promotion, so a
    /// `promote:artifacts`-only token files it (201), as it promotes; a
    /// `trigger:sync` token of the same owner gets the unknown-key answer.
    #[tokio::test]
    async fn approval_request_accepts_the_promote_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let (target_id, target_key, _) = tdh::create_repo(&rig.pool, "local", "generic").await;
        set_visibility(&rig.pool, target_id, "internal").await;
        tdh::grant_repo_role(&rig.pool, rig.internal.id, rig.owner, "reader").await;
        let sync = rig.mint(rig.owner, &["trigger:sync"]).await;
        let request = |source: &str| {
            serde_json::json!({
                "source_repository": source,
                "target_repository": target_key,
                "artifact_id": rig.internal.artifact,
                "notes": "cq62",
            })
        };
        let uri = "/api/v1/approval/request";
        let (hidden, hidden_body) = rig
            .send("POST", Some(&sync), uri, Some(request(&rig.internal.key)))
            .await;
        let (missing, _) = rig
            .send("POST", Some(&sync), uri, Some(request(&missing_key())))
            .await;
        let (filed, filed_body) = rig
            .send(
                "POST",
                Some(&rig.owner_promote),
                uri,
                Some(request(&rig.internal.key)),
            )
            .await;
        let _ = sqlx::query("DELETE FROM promotion_approvals WHERE artifact_id = $1")
            .bind(rig.internal.artifact)
            .execute(&rig.pool)
            .await;
        tdh::cleanup(&rig.pool, target_id, Uuid::nil()).await;
        assert_eq!(
            filed,
            StatusCode::CREATED,
            "promote:artifacts: POST {uri}: {}",
            String::from_utf8_lossy(&filed_body)
        );
        assert!(
            hidden == StatusCode::NOT_FOUND && hidden == missing,
            "trigger:sync: POST {uri} must answer like a missing source ({missing}), got {hidden}: {}",
            String::from_utf8_lossy(&hidden_body)
        );
        rig.teardown().await;
    }

    /// A write refused to a credential that may not read artifacts answers
    /// exactly as a key naming no repository: the `trigger:sync` token on an
    /// `internal` repository, and the owner's `promote:artifacts` token on a
    /// `private` one the owner reads. A token that reads keeps the 403.
    #[tokio::test]
    async fn write_denial_without_read_scope_hides_the_repository() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let put = |key: &str| format!("/general/{key}/cq62/2.0.0/new.bin");
        let send_put = |bearer: &str, key: &str| {
            let app = crate::api::routes::create_router(rig.state.clone());
            let req = Request::builder()
                .method("PUT")
                .uri(put(key))
                .header("authorization", bearer)
                .header("content-type", "application/octet-stream")
                .body(Body::from("cq62 write"))
                .expect("request");
            async move { tdh::send(app, req).await }
        };
        for (who, bearer, key) in [
            ("trigger:sync", &rig.sync, &rig.internal.key),
            ("promote:artifacts", &rig.owner_promote, &rig.private.key),
        ] {
            let (status, body) = send_put(bearer, key).await;
            let (m_status, m_body) = send_put(bearer, &missing).await;
            assert_eq!(
                (status, &body),
                (m_status, &m_body),
                "{who}: PUT {} must answer exactly like a missing repository",
                put(key)
            );
        }
        let (status, _) = send_put(&rig.sync_read, &rig.internal.key).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "trigger:sync+read: a reader keeps the 403"
        );
        rig.teardown().await;
    }

    /// Virtual membership is configuration: a `read:repositories` token lists
    /// an `internal` virtual's members, which a `trigger:sync` token cannot
    /// see at all.
    #[tokio::test]
    async fn virtual_members_accept_a_repositories_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let (virt_id, virt_key, _) = tdh::create_repo(&rig.pool, "virtual", "generic").await;
        set_visibility(&rig.pool, virt_id, "internal").await;
        tdh::link_virtual_member(&rig.pool, virt_id, rig.internal.id, 1).await;
        let tok = rig.mint(rig.sa, &["read:repositories"]).await;
        let uri = format!("/api/v1/repositories/{virt_key}/members");
        let (status, body) = rig.get(Some(&tok), &uri).await;
        let (sync, _) = rig.get(Some(&rig.sync), &uri).await;
        tdh::cleanup(&rig.pool, virt_id, Uuid::nil()).await;
        assert!(
            status.is_success() && String::from_utf8_lossy(&body).contains(&rig.internal.key),
            "read:repositories: GET {uri} ({status}) must list the member: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(sync, StatusCode::NOT_FOUND, "trigger:sync: GET {uri}");
        rig.teardown().await;
    }

    /// The quarantine hold reason goes only to a caller who holds the
    /// repository (`caller_passes_reason_gate`), and a credential that may not
    /// read artifacts holds nothing, whatever its owner holds. On the private
    /// repository the owner's `promote:artifacts` token gets exactly the
    /// unknown-artifact answer; once the repository is public it sees the hold
    /// as any non-holder does, without the reason. The owner's
    /// `read:artifacts` token sees the reason in both cases.
    #[tokio::test]
    async fn quarantine_reason_needs_the_read_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let reason = "cq62 hold reason";
        let p = &rig.private;
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', \
             quarantine_until = NOW() + INTERVAL '1 day', quarantine_reason = $2 \
             WHERE id = $1",
        )
        .bind(p.artifact)
        .bind(reason)
        .execute(&rig.pool)
        .await
        .expect("quarantine the artifact");
        let uri = format!("/api/v1/quarantine/{}", p.artifact);
        let unknown = format!("/api/v1/quarantine/{}", Uuid::new_v4());
        let names_reason = |body: &Bytes| String::from_utf8_lossy(body).contains(reason);

        rig.assert_hidden(
            "promote:artifacts",
            &rig.owner_promote,
            &uri,
            &unknown,
            reason.as_bytes(),
        )
        .await;
        let body = rig
            .assert_reads("read:artifacts", &rig.owner_read, &uri)
            .await;
        assert!(names_reason(&body), "read:artifacts must see the reason");

        set_visibility(&rig.pool, p.id, "public").await;
        let (status, promote) = rig.get(Some(&rig.owner_promote), &uri).await;
        let (_, outsider) = rig.get(Some(&rig.sync), &uri).await;
        let (_, reader) = rig.get(Some(&rig.owner_read), &uri).await;
        rig.teardown().await;
        assert!(
            status.is_success() && !names_reason(&promote),
            "promote:artifacts on the public repository: GET {uri} ({status}) shows the reason: {}",
            String::from_utf8_lossy(&promote)
        );
        assert_eq!(
            promote, outsider,
            "promote:artifacts must get what a non-holder gets"
        );
        assert!(names_reason(&reader), "read:artifacts sees the reason");
    }

    /// Publishing includes reading: a `write:artifacts`-only token keeps
    /// reading what its owner may read. `mvn deploy` GETs
    /// `maven-metadata.xml` before it uploads; on a private repository the
    /// owner holds `reader` on, that read must succeed, as must the bytes on
    /// the native and REST routes. The same owner's `promote:artifacts` token
    /// gets the anonymous answer.
    #[tokio::test]
    async fn write_only_tokens_keep_reading_for_publish() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let metadata = format!("/maven/{}/{MAVEN_METADATA_PATH}", rig.maven.1);
        let body = rig
            .assert_reads("write:artifacts", &rig.owner_write, &metadata)
            .await;
        let xml = String::from_utf8_lossy(&body);
        assert!(
            xml.contains("<artifactId>cq62</artifactId>")
                && xml.contains("<version>1.0.0</version>"),
            "write:artifacts: GET {metadata}: {xml}"
        );
        rig.assert_hidden(
            "promote:artifacts",
            &rig.owner_promote,
            &metadata,
            &format!("/maven/{missing}/{MAVEN_METADATA_PATH}"),
            b"<artifactId>cq62</artifactId>",
        )
        .await;
        let p = &rig.private;
        for uri in [
            format!("/general/{}/{ARTIFACT_PATH}", p.key),
            format!("/api/v1/repositories/{}/download/{ARTIFACT_PATH}", p.key),
            format!("/api/v1/artifacts/{}", p.artifact),
        ] {
            rig.assert_reads("write:artifacts", &rig.owner_write, &uri)
                .await;
        }
        // An `internal` repository too, for the service account's publish
        // token, while its `trigger:sync` token stays anonymous.
        let sa_write = rig.mint(rig.sa, &["write:artifacts"]).await;
        let body = rig
            .assert_reads(
                "sa write:artifacts",
                &sa_write,
                &format!("/general/{}/{ARTIFACT_PATH}", rig.internal.key),
            )
            .await;
        assert_eq!(body, rig.internal.bytes);
        rig.teardown().await;
    }

    /// Repository CONFIGURATION is not artifact content: a token holding a
    /// repositories scope (and no `read:artifacts`) keeps reading the
    /// repository record, its labels and the listing past the anonymous
    /// baseline, while its artifacts stay hidden.
    #[tokio::test]
    async fn config_reads_accept_a_repositories_scope() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let key = rig.internal.key.clone();
        for scope in ["read:repositories", "write:repositories"] {
            let tok = rig.mint(rig.sa, &[scope]).await;
            for uri in [
                format!("/api/v1/repositories/{key}"),
                format!("/api/v1/repositories/{key}/labels"),
            ] {
                rig.assert_reads(scope, &tok, &uri).await;
            }
            let list = format!("/api/v1/repositories?q={key}&per_page=100");
            let (status, body) = rig.get(Some(&tok), &list).await;
            assert!(status.is_success(), "{scope}: GET {list}: {status}");
            assert!(
                String::from_utf8_lossy(&body).contains(&key),
                "{scope}: GET {list} must name the internal repository"
            );
            rig.assert_hidden(
                scope,
                &tok,
                &format!("/api/v1/repositories/{key}/download/{ARTIFACT_PATH}"),
                &format!("/api/v1/repositories/{missing}/download/{ARTIFACT_PATH}"),
                &rig.internal.bytes,
            )
            .await;
        }
        rig.teardown().await;
    }

    /// REST reads of a repository by key (`require_visible`).
    #[tokio::test]
    async fn rest_repository_reads_without_read_scope_are_anonymous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let missing = missing_key();
        let templates = [
            "/api/v1/repositories/{}".to_string(),
            "/api/v1/repositories/{}/artifacts".to_string(),
            format!("/api/v1/repositories/{{}}/download/{ARTIFACT_PATH}"),
        ];
        for t in &templates {
            let miss = t.replace("{}", &missing);
            rig.assert_hidden(
                "trigger:sync",
                &rig.sync,
                &t.replace("{}", &rig.internal.key),
                &miss,
                &rig.internal.bytes,
            )
            .await;
            rig.assert_hidden(
                "promote:artifacts",
                &rig.owner_promote,
                &t.replace("{}", &rig.private.key),
                &miss,
                &rig.private.bytes,
            )
            .await;
            rig.assert_reads(
                "trigger:sync+read",
                &rig.sync_read,
                &t.replace("{}", &rig.internal.key),
            )
            .await;
            rig.assert_reads(
                "read:artifacts",
                &rig.owner_read,
                &t.replace("{}", &rig.private.key),
            )
            .await;
        }
        rig.teardown().await;
    }

    /// REST reads of an artifact by id, and the tree browser.
    #[tokio::test]
    async fn artifact_and_tree_reads_without_read_scope_are_anonymous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let unknown = Uuid::new_v4();
        for (who, bearer, read_bearer, repo) in [
            ("trigger:sync", &rig.sync, &rig.sync_read, &rig.internal),
            (
                "promote:artifacts",
                &rig.owner_promote,
                &rig.owner_read,
                &rig.private,
            ),
        ] {
            for t in ["/api/v1/artifacts/{}", "/api/v1/artifacts/{}/stats"] {
                rig.assert_hidden(
                    who,
                    bearer,
                    &t.replace("{}", &repo.artifact.to_string()),
                    &t.replace("{}", &unknown.to_string()),
                    &repo.bytes,
                )
                .await;
                rig.assert_reads(
                    who,
                    read_bearer,
                    &t.replace("{}", &repo.artifact.to_string()),
                )
                .await;
            }
            let tree = format!("/api/v1/tree?repository_key={}", repo.key);
            let (status, body) = rig.get(Some(bearer), &tree).await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{who}: GET {tree}: {}",
                String::from_utf8_lossy(&body)
            );
            rig.assert_reads(who, read_bearer, &tree).await;
        }
        rig.teardown().await;
    }

    /// Listings and search must not name a repository the token may not read.
    #[tokio::test]
    async fn listings_without_read_scope_are_anonymous() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let listings = [
            format!("/api/v1/repositories?q={}&per_page=100", rig.internal.key),
            format!("/api/v1/repositories?q={}&per_page=100", rig.private.key),
            format!("/api/v1/search/advanced?name={}&per_page=100", rig.name),
        ];
        for (who, bearer, read_bearer, repo) in [
            ("trigger:sync", &rig.sync, &rig.sync_read, &rig.internal),
            (
                "promote:artifacts",
                &rig.owner_promote,
                &rig.owner_read,
                &rig.private,
            ),
        ] {
            for uri in &listings {
                let (status, body) = rig.get(Some(bearer), uri).await;
                let text = String::from_utf8_lossy(&body);
                assert!(
                    !text.contains(&repo.key),
                    "{who}: GET {uri} ({status}) names {}: {text}",
                    repo.key
                );
            }
            // Control: with the read scope the repository is listed.
            let uri = format!("/api/v1/repositories?q={}&per_page=100", repo.key);
            let body = rig.assert_reads(who, read_bearer, &uri).await;
            assert!(
                String::from_utf8_lossy(&body).contains(&repo.key),
                "{who}: {uri}"
            );
            let uri = format!("/api/v1/search/advanced?name={}&per_page=100", rig.name);
            let body = rig.assert_reads(who, read_bearer, &uri).await;
            assert!(
                String::from_utf8_lossy(&body).contains(&repo.key),
                "{who}: {uri}"
            );
        }
        rig.teardown().await;
    }

    /// The curation flow a `trigger:sync` service account exists for still
    /// works without `read:artifacts`: triggering a sync and the version
    /// actions pass authorization (the staging repository is not configured,
    /// so they answer 409 and 400). Reading the staging repository's packages
    /// needs the read scope.
    #[tokio::test]
    async fn curation_sync_keeps_working_for_a_scoped_service_account() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let key = rig.staging.1.clone();
        let missing = missing_key();
        for bearer in [&rig.sync, &rig.sync_read] {
            let (status, body) = rig
                .send(
                    "POST",
                    Some(bearer),
                    &format!("/api/v1/curation/repos/{key}/sync"),
                    None,
                )
                .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "sync must pass authorization and report the unconfigured repository: {}",
                String::from_utf8_lossy(&body)
            );
            let (status, body) = rig
                .send(
                    "POST",
                    Some(bearer),
                    &format!("/api/v1/curation/repos/{key}/versions"),
                    None,
                )
                .await;
            assert!(
                !matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                ),
                "version create must pass the curation gate, got {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }
        let search = |k: &str| format!("/api/v1/curation/repos/{k}/packages/search");
        rig.assert_hidden(
            "trigger:sync",
            &rig.sync,
            &search(&key),
            &search(&missing),
            b"\0cq62",
        )
        .await;
        rig.assert_reads("trigger:sync+read", &rig.sync_read, &search(&key))
            .await;
        rig.teardown().await;
    }

    /// A download ticket still downloads from a private repository, on the
    /// native route and the REST one: tickets now carry `read:artifacts`.
    #[tokio::test]
    async fn download_tickets_still_read_private_repositories() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        for path in [
            format!("/general/{}/{ARTIFACT_PATH}", rig.private.key),
            format!(
                "/api/v1/repositories/{}/download/{ARTIFACT_PATH}",
                rig.private.key
            ),
        ] {
            let (status, body) = rig
                .send(
                    "POST",
                    Some(&rig.owner_read),
                    "/api/v1/auth/ticket",
                    Some(serde_json::json!({"purpose": "download", "resource_path": path})),
                )
                .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "mint: {}",
                String::from_utf8_lossy(&body)
            );
            let ticket = serde_json::from_slice::<serde_json::Value>(&body).expect("json")
                ["ticket"]
                .as_str()
                .expect("ticket")
                .to_string();
            let (status, body) = rig.get(None, &format!("{path}?ticket={ticket}")).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "ticket download {path}: {}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(body, rig.private.bytes, "ticket download {path}");
        }
        rig.teardown().await;
    }
}
