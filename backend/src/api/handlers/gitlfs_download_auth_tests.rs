//! #4570: `git lfs pull` from a private repository. The batch response for a
//! download must hand git-lfs a download action it can follow: an action
//! marked `authenticated: true` must carry the credentials the object GET
//! needs, because git-lfs sends that GET with the action's headers only.
//!
//! Router-level: every request goes through `create_router`, so
//! `repo_visibility_middleware`, the batch handler and the object download
//! are the production ones. Covers an anonymous caller, an authenticated user
//! without a grant, and a user with a read grant.
//!
//! #6757: `git lfs pull` from a public repository with no credential, and the
//! upload negotiation that must stay closed to it.

// The whole module is a `#[cfg(test)] mod` block so that
// `scripts/ci/check-token-mint-surface.sh` (#1315) recognises its
// `generate_api_token` calls as test-only.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::Engine;
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;
    use crate::services::auth_service::AuthService;

    const OBJECT: &[u8] = b"git-lfs object bytes for #4570";
    const HOST: &str = "lfs.example.test";

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        repo_id: Uuid,
        repo_key: String,
        oid: String,
        reader: Uuid,
        reader_name: String,
        outsider: Uuid,
        outsider_name: String,
    }

    impl Rig {
        async fn new(pool: sqlx::PgPool) -> Self {
            let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "gitlfs").await;
            let (reader, reader_name) = tdh::create_user(&pool).await;
            let (outsider, outsider_name) = tdh::create_user(&pool).await;
            tdh::grant_repo_role(&pool, repo_id, reader, "reader").await;
            let state = tdh::build_state(pool.clone(), dir.to_str().expect("utf8"));

            let oid = hex::encode(Sha256::digest(OBJECT));
            let info = tdh::make_repo_info(repo_id, &repo_key, &dir, "local", None);
            tdh::seed_artifact_with_checksum(
                &state,
                &pool,
                &info,
                &format!("gitlfs/{}/{}", &oid[..2], oid),
                &format!("lfs/objects/{}/{}", &oid[..2], oid),
                &oid,
                "",
                "application/octet-stream",
                Bytes::from_static(OBJECT),
                reader,
                &oid,
            )
            .await;
            Self {
                pool,
                state,
                repo_id,
                repo_key,
                oid,
                reader,
                reader_name,
                outsider,
                outsider_name,
            }
        }

        /// `Basic user:<api token>`, the credential git-lfs sends from a
        /// credential helper (pip-netrc / Artifactory style).
        async fn basic(&self, user: Uuid, username: &str) -> String {
            self.basic_with(user, username, &["read:artifacts"], None)
                .await
        }

        /// Like [`Self::basic`], with `scopes` and, when `only_repo` is set, a
        /// token restricted to that one repository.
        async fn basic_with(
            &self,
            user: Uuid,
            username: &str,
            scopes: &[&str],
            only_repo: Option<Uuid>,
        ) -> String {
            let (token, token_id) =
                AuthService::new(self.pool.clone(), Arc::new(self.state.config.clone()))
                    .generate_api_token(
                        user,
                        "lfs-4570",
                        scopes.iter().map(|s| s.to_string()).collect(),
                        None,
                    )
                    .await
                    .expect("mint API token");
            if let Some(repo) = only_repo {
                sqlx::query(
                    "INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)",
                )
                .bind(token_id)
                .bind(repo)
                .execute(&self.pool)
                .await
                .expect("restrict the token to one repository");
            }
            let creds =
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{token}"));
            format!("Basic {creds}")
        }

        async fn batch_download(
            &self,
            authorization: Option<&str>,
        ) -> (StatusCode, serde_json::Value) {
            self.batch("download", authorization).await
        }

        async fn batch(
            &self,
            operation: &str,
            authorization: Option<&str>,
        ) -> (StatusCode, serde_json::Value) {
            let body = serde_json::json!({
                "operation": operation,
                "transfers": ["basic"],
                "objects": [{"oid": self.oid, "size": OBJECT.len()}],
            });
            let (status, bytes) = self
                .send(
                    "POST",
                    "objects/batch",
                    Bytes::from(body.to_string()),
                    authorization,
                )
                .await;
            let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            (status, json)
        }

        /// A batch naming `count` objects: this repository's object first,
        /// then distinct oids it doesn't hold, or `count` copies of its object
        /// when `duplicates` is set. Returns the `Content-Type` too.
        async fn batch_of(
            &self,
            operation: &str,
            count: usize,
            duplicates: bool,
            authorization: Option<&str>,
        ) -> (StatusCode, serde_json::Value, String) {
            let objects: Vec<_> = (0..count)
                .map(|i| {
                    let oid = if i == 0 || duplicates {
                        self.oid.clone()
                    } else {
                        format!("{i:064x}")
                    };
                    serde_json::json!({"oid": oid, "size": OBJECT.len()})
                })
                .collect();
            let body = serde_json::json!({
                "operation": operation,
                "transfers": ["basic"],
                "objects": objects,
            });
            let app = crate::api::routes::create_router(self.state.clone());
            let mut req = Request::builder()
                .method("POST")
                .uri(format!("/lfs/{}/objects/batch", self.repo_key))
                .header("host", HOST)
                .header("accept", "application/vnd.git-lfs+json")
                .header("content-type", "application/vnd.git-lfs+json");
            if let Some(a) = authorization {
                req = req.header("authorization", a);
            }
            let (status, bytes, headers) = tdh::send_with_headers(
                app,
                req.body(Body::from(body.to_string())).expect("request"),
            )
            .await;
            let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            let content_type = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            (status, json, content_type)
        }

        /// `method` on `/lfs/<repo>/<tail>` through the production router.
        async fn send(
            &self,
            method: &str,
            tail: &str,
            body: Bytes,
            authorization: Option<&str>,
        ) -> (StatusCode, Bytes) {
            let app = crate::api::routes::create_router(self.state.clone());
            let mut req = Request::builder()
                .method(method)
                .uri(format!("/lfs/{}/{tail}", self.repo_key))
                .header("host", HOST)
                .header("accept", "application/vnd.git-lfs+json")
                .header("content-type", "application/vnd.git-lfs+json");
            if let Some(a) = authorization {
                req = req.header("authorization", a);
            }
            tdh::send(app, req.body(Body::from(body)).expect("request")).await
        }

        /// Follow a download action the way git-lfs does: GET the href with
        /// exactly the action's headers and nothing else.
        async fn follow(&self, action: &serde_json::Value) -> (StatusCode, Bytes) {
            let href = action["href"].as_str().expect("href");
            let path = href
                .split_once(HOST)
                .map(|(_, p)| p.to_string())
                .unwrap_or_else(|| panic!("href {href} names the request host"));
            let mut req = Request::builder()
                .method("GET")
                .uri(path)
                .header("host", HOST);
            if let Some(headers) = action["header"].as_object() {
                for (name, value) in headers {
                    req = req.header(name.as_str(), value.as_str().expect("header value"));
                }
            }
            let app = crate::api::routes::create_router(self.state.clone());
            tdh::send(app, req.body(Body::empty()).expect("request")).await
        }

        async fn teardown(self) {
            tdh::cleanup(&self.pool, self.repo_id, self.reader).await;
            tdh::cleanup_user(&self.pool, self.outsider).await;
        }
    }

    /// The reported bug: a reader's batch download action is marked
    /// `authenticated: true`, so git-lfs follows it with the action's headers
    /// only; they must authorize the object GET.
    #[tokio::test]
    async fn reader_can_follow_the_download_action_on_a_private_repo_4570() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let auth = rig.basic(rig.reader, &rig.reader_name).await;

        let (status, json) = rig.batch_download(Some(&auth)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let object = &json["objects"][0];
        let action = &object["actions"]["download"];
        assert!(
            action.is_object(),
            "reader must get a download action: {json}"
        );
        if object["authenticated"] == serde_json::json!(true) {
            assert!(
                action["header"]["Authorization"].is_string(),
                "an action marked authenticated must carry the credentials the object GET \
                 needs: {object}"
            );
        }
        let (status, bytes) = rig.follow(action).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "git-lfs follows the action with its headers only; the GET must succeed: {}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(bytes.as_ref(), OBJECT);
        rig.teardown().await;
    }

    /// Anonymous callers and users without a grant get no download action on a
    /// private repository.
    #[tokio::test]
    async fn anonymous_and_grantless_callers_get_no_download_action_4570() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;

        let (status, json) = rig.batch_download(None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous: {json}");

        let outsider = rig.basic(rig.outsider, &rig.outsider_name).await;
        let (status, json) = rig.batch_download(Some(&outsider)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "no grant: {json}");
        assert!(json.get("objects").is_none(), "no grant: {json}");

        // The object itself stays closed to both.
        let href = serde_json::json!({
            "href": format!("https://{HOST}/lfs/{}/objects/{}", rig.repo_key, rig.oid),
            "header": {},
        });
        let (status, _) = rig.follow(&href).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous object GET");
        let with_outsider = serde_json::json!({
            "href": href["href"],
            "header": {"Authorization": outsider},
        });
        let (status, _) = rig.follow(&with_outsider).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "grant-less object GET");
        rig.teardown().await;
    }

    /// #6757, the reported bug: on a public repository an anonymous download
    /// batch answered 401, so `git lfs pull` failed without a credential even
    /// though the object GET was open. The batch must hand back an action
    /// carrying no credential, and following it must return the object.
    #[tokio::test]
    async fn anonymous_pull_from_a_public_repo_6757() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        tdh::publish_repo(&rig.pool, rig.repo_id).await;

        let (status, json) = rig.batch_download(None).await;
        let object = json["objects"][0].clone();
        let action = object["actions"]["download"].clone();
        let (get_status, bytes) = if action.is_object() {
            rig.follow(&action).await
        } else {
            (StatusCode::IM_A_TEAPOT, Bytes::new())
        };
        let object_path = format!("{HOST}/lfs/{}/objects/{}", rig.repo_key, rig.oid);
        let oid = rig.oid.clone();
        rig.teardown().await;

        assert_eq!(status, StatusCode::OK, "anonymous download batch: {json}");
        assert_eq!(object["oid"], serde_json::json!(oid));
        assert!(action.is_object(), "a download action: {json}");
        let href = action["href"].as_str().unwrap_or_default();
        assert!(
            href.ends_with(&object_path),
            "the href names this repository's object: {href}"
        );
        assert_eq!(
            action["header"],
            serde_json::json!({}),
            "an anonymous batch hands back no credential: {object}"
        );
        assert!(
            object.get("authenticated").is_none(),
            "an action without a credential is not marked authenticated: {object}"
        );
        assert_eq!(get_status, StatusCode::OK, "following the action");
        assert_eq!(bytes.as_ref(), OBJECT);
    }

    /// #6757: opening the download batch to anonymous callers on a public
    /// repository leaves every write closed. The upload operation needs a
    /// credential, the repository `write` action and a token whose repository
    /// restriction covers this repository; the object PUT keeps its 401; an
    /// unknown operation is refused; the batch body is capped before an
    /// anonymous caller can make the server buffer it.
    #[tokio::test]
    async fn upload_negotiation_stays_closed_on_a_public_repo_6757() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        tdh::publish_repo(&rig.pool, rig.repo_id).await;
        let (writer, writer_name) = tdh::create_user(&rig.pool).await;
        tdh::grant_repo_role(&rig.pool, rig.repo_id, writer, "developer").await;
        let (other_repo, _other_key, other_dir) =
            tdh::create_repo(&rig.pool, "local", "gitlfs").await;
        let rw = ["read:artifacts", "write:artifacts"];
        let writer_auth = rig.basic_with(writer, &writer_name, &rw, None).await;
        let writer_elsewhere = rig
            .basic_with(writer, &writer_name, &rw, Some(other_repo))
            .await;
        let outsider_auth = rig
            .basic_with(rig.outsider, &rig.outsider_name, &rw, None)
            .await;
        let reader_auth = rig.basic(rig.reader, &rig.reader_name).await;

        let anon_upload = rig.batch("upload", None).await;
        let anon_unknown = rig.batch("delete", None).await;
        let anon_put = rig
            .send(
                "PUT",
                &format!("objects/{}", "b".repeat(64)),
                Bytes::from_static(b"anonymous object"),
                None,
            )
            .await;
        let anon_verify = rig
            .send(
                "POST",
                "verify",
                Bytes::from(serde_json::json!({"oid": rig.oid, "size": OBJECT.len()}).to_string()),
                None,
            )
            .await;
        let anon_oversized = rig
            .send(
                "POST",
                "objects/batch",
                Bytes::from(vec![b' '; 1024 * 1024 + 1]),
                None,
            )
            .await;
        let writer_upload = rig.batch("upload", Some(&writer_auth)).await;
        let elsewhere_upload = rig.batch("upload", Some(&writer_elsewhere)).await;
        let outsider_upload = rig.batch("upload", Some(&outsider_auth)).await;
        let reader_upload = rig.batch("upload", Some(&reader_auth)).await;

        let pool = rig.pool.clone();
        rig.teardown().await;
        tdh::cleanup(&pool, other_repo, writer).await;
        let _ = std::fs::remove_dir_all(&other_dir);

        assert_eq!(
            writer_upload.0,
            StatusCode::OK,
            "POSITIVE CONTROL: a writer negotiates an upload: {}",
            writer_upload.1
        );
        assert_eq!(anon_upload.0, StatusCode::UNAUTHORIZED, "{}", anon_upload.1);
        assert!(anon_upload.1.get("objects").is_none(), "{}", anon_upload.1);
        assert_eq!(
            anon_unknown.0,
            StatusCode::BAD_REQUEST,
            "{}",
            anon_unknown.1
        );
        assert_eq!(anon_put.0, StatusCode::UNAUTHORIZED, "anonymous object PUT");
        assert_eq!(anon_verify.0, StatusCode::UNAUTHORIZED, "anonymous verify");
        assert_eq!(
            anon_oversized.0,
            StatusCode::PAYLOAD_TOO_LARGE,
            "anonymous oversized batch body"
        );
        for (who, (status, json)) in [
            ("token restricted to another repository", &elsewhere_upload),
            ("user without a grant", &outsider_upload),
            ("reader", &reader_upload),
        ] {
            assert_eq!(*status, StatusCode::FORBIDDEN, "{who}: {json}");
            assert!(json.get("objects").is_none(), "{who}: {json}");
        }
    }

    /// #7163: a batch resolves each object with its own query, and the
    /// anonymous download batch on a public repository is open since #6757.
    /// Up to 1000 objects are answered, one more is refused with 413 and the
    /// LFS error body before any object is looked up, for anonymous and
    /// authenticated callers, download and upload alike. The cap comes before
    /// the upload's credential check, so an anonymous upload over it is 413.
    #[tokio::test]
    async fn batch_is_capped_at_1000_objects_7163() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        tdh::publish_repo(&rig.pool, rig.repo_id).await;
        let (writer, writer_name) = tdh::create_user(&rig.pool).await;
        tdh::grant_repo_role(&rig.pool, rig.repo_id, writer, "developer").await;
        let rw = ["read:artifacts", "write:artifacts"];
        let writer_auth = rig.basic_with(writer, &writer_name, &rw, None).await;
        let reader_auth = rig.basic(rig.reader, &rig.reader_name).await;

        let anon_at_cap = rig.batch_of("download", 1000, false, None).await;
        let writer_upload_at_cap = rig
            .batch_of("upload", 1000, false, Some(&writer_auth))
            .await;
        let over_cap = [
            (
                "anonymous download",
                rig.batch_of("download", 1001, false, None).await,
            ),
            (
                "anonymous download, one oid repeated",
                rig.batch_of("download", 1001, true, None).await,
            ),
            (
                "reader download",
                rig.batch_of("download", 1001, false, Some(&reader_auth))
                    .await,
            ),
            (
                "anonymous upload",
                rig.batch_of("upload", 1001, false, None).await,
            ),
            (
                "writer upload",
                rig.batch_of("upload", 1001, false, Some(&writer_auth))
                    .await,
            ),
        ];
        let oid = rig.oid.clone();
        let pool = rig.pool.clone();
        rig.teardown().await;
        tdh::cleanup_user(&pool, writer).await;

        let (status, json, _) = &anon_at_cap;
        assert_eq!(*status, StatusCode::OK, "anonymous download at the cap");
        let objects = json["objects"].as_array().expect("objects");
        assert_eq!(objects.len(), 1000);
        assert_eq!(objects[0]["oid"], serde_json::json!(oid));
        assert!(
            objects[0]["actions"]["download"].is_object(),
            "{}",
            objects[0]
        );
        assert_eq!(objects[1]["error"]["code"], serde_json::json!(404));

        let (status, json, _) = &writer_upload_at_cap;
        assert_eq!(*status, StatusCode::OK, "writer upload at the cap");
        assert_eq!(json["objects"].as_array().map(Vec::len), Some(1000));

        for (who, (status, json, content_type)) in &over_cap {
            assert_eq!(*status, StatusCode::PAYLOAD_TOO_LARGE, "{who}: {json}");
            assert_eq!(content_type, "application/vnd.git-lfs+json", "{who}");
            assert_eq!(
                json["message"],
                serde_json::json!("Too many objects in batch: 1001 (max 1000)"),
                "{who}: {json}"
            );
            assert!(json.get("objects").is_none(), "{who}: {json}");
        }
    }
}
