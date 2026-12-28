//! #7507: `target_tag` on the single-artifact promote route and on an
//! approval request registers a Docker/OCI image in the target under another
//! tag. Every request goes through the production router: the image is
//! pushed with `/v2`, promoted with `/api/v1/promotion` or approved with
//! `/api/v1/approval` and pulled back from the target with `/v2`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use bytes::Bytes;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::handlers::test_db_helpers as tdh;
use crate::api::SharedState;

const IMAGE_CT: &str = "application/vnd.oci.image.manifest.v1+json";

struct Rig {
    pool: PgPool,
    state: SharedState,
    src: (Uuid, String),
    tgt: (Uuid, String),
    dirs: Vec<std::path::PathBuf>,
    admin: Uuid,
    bearer: String,
    /// Further users a test signs in as, removed by `teardown`.
    users: std::sync::Mutex<Vec<Uuid>>,
}

/// One pushed image of the source: its tag row and the bytes behind it.
struct Image {
    artifact: Uuid,
    manifest: Bytes,
    config_digest: String,
}

fn sha256(body: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(body))
}

impl Rig {
    async fn new() -> Option<Self> {
        let pool = tdh::try_pool().await?;
        let (src_id, src_key, src_dir) = tdh::create_repo(&pool, "local", "docker").await;
        let (tgt_id, tgt_key, tgt_dir) = tdh::create_repo(&pool, "local", "docker").await;
        let state = tdh::build_state(pool.clone(), src_dir.to_str().unwrap());
        let (admin, _) = tdh::create_user(&pool).await;
        sqlx::query(
            "UPDATE users SET is_admin = true, \
                    password_changed_at = NOW() - INTERVAL '60 seconds', \
                    privileges_changed_at = NOW() - INTERVAL '60 seconds' \
              WHERE id = $1",
        )
        .bind(admin)
        .execute(&pool)
        .await
        .expect("make admin");
        sqlx::query(
            "INSERT INTO role_assignments (user_id, role_id) \
             SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
        )
        .bind(admin)
        .execute(&pool)
        .await
        .expect("global admin role");
        let bearer = tdh::bearer_for(&state, admin).await;
        Some(Self {
            pool,
            state,
            src: (src_id, src_key),
            tgt: (tgt_id, tgt_key),
            dirs: vec![src_dir, tgt_dir],
            admin,
            bearer,
            users: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// A new signed-in user and its bearer: an administrator, or a user with
    /// a developer grant on each of `repos`.
    async fn user(&self, admin: bool, repos: &[Uuid]) -> (Uuid, String) {
        let (id, _) = tdh::create_user(&self.pool).await;
        self.users.lock().unwrap().push(id);
        sqlx::query(
            "UPDATE users SET is_admin = $2, \
                    password_changed_at = NOW() - INTERVAL '60 seconds', \
                    privileges_changed_at = NOW() - INTERVAL '60 seconds' \
              WHERE id = $1",
        )
        .bind(id)
        .bind(admin)
        .execute(&self.pool)
        .await
        .expect("user");
        if admin {
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id) \
                 SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
            )
            .bind(id)
            .execute(&self.pool)
            .await
            .expect("global admin role");
        }
        for repo in repos {
            tdh::grant_repo_access(&self.pool, *repo, id).await;
        }
        (id, tdh::bearer_for(&self.state, id).await)
    }

    async fn send(
        &self,
        method: &str,
        uri: String,
        content_type: &str,
        body: Bytes,
    ) -> (StatusCode, Bytes) {
        self.send_as(&self.bearer, method, uri, content_type, body)
            .await
    }

    async fn send_as(
        &self,
        bearer: &str,
        method: &str,
        uri: String,
        content_type: &str,
        body: Bytes,
    ) -> (StatusCode, Bytes) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", bearer)
            .header("content-type", content_type)
            .header("accept", IMAGE_CT)
            .body(Body::from(body))
            .expect("request");
        tdh::send(crate::api::routes::create_router(self.state.clone()), req).await
    }

    /// Push a one-config image to the source as `app:<tag>`.
    async fn push(&self, tag: &str) -> Image {
        let config = Bytes::from(format!("config-{}", Uuid::new_v4()));
        let config_digest = sha256(&config);
        let (status, body) = self
            .send(
                "POST",
                format!(
                    "/v2/{}/app/blobs/uploads/?digest={config_digest}",
                    self.src.1
                ),
                "application/octet-stream",
                config.clone(),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "config upload: {body:?}");
        let manifest = Bytes::from(
            serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "mediaType": IMAGE_CT,
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest,
                    "size": config.len(),
                },
                "layers": [],
            }))
            .unwrap(),
        );
        let (status, body) = self
            .send(
                "PUT",
                format!("/v2/{}/app/manifests/{tag}", self.src.1),
                IMAGE_CT,
                manifest.clone(),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "manifest push: {body:?}");
        let artifact = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND NOT is_deleted",
        )
        .bind(self.src.0)
        .bind(format!("v2/app/manifests/{tag}"))
        .fetch_one(&self.pool)
        .await
        .expect("pushed tag row");
        Image {
            artifact,
            manifest,
            config_digest,
        }
    }

    async fn promote(&self, artifact: Uuid, body: Value) -> (StatusCode, Value) {
        let mut body = body;
        if body.get("target_repository").is_none() {
            body["target_repository"] = json!(self.tgt.1);
        }
        self.json(
            &self.bearer,
            "POST",
            format!(
                "/api/v1/promotion/repositories/{}/artifacts/{artifact}/promote",
                self.src.1
            ),
            body,
        )
        .await
    }

    /// `POST /api/v1/approval/request` for `artifact` into the target, with
    /// `extra` merged into the body.
    async fn request_approval(&self, artifact: Uuid, extra: Value) -> (StatusCode, Value) {
        let mut body = json!({
            "source_repository": self.src.1,
            "target_repository": self.tgt.1,
            "artifact_id": artifact,
            "skip_policy_check": true,
        });
        for (key, value) in extra.as_object().cloned().unwrap_or_default() {
            body[key] = value;
        }
        self.json(
            &self.bearer,
            "POST",
            "/api/v1/approval/request".to_string(),
            body,
        )
        .await
    }

    async fn json(
        &self,
        bearer: &str,
        method: &str,
        uri: String,
        body: Value,
    ) -> (StatusCode, Value) {
        let bytes = if body.is_null() {
            Bytes::new()
        } else {
            Bytes::from(body.to_string())
        };
        let (status, bytes) = self
            .send_as(bearer, method, uri, "application/json", bytes)
            .await;
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
        (status, json)
    }

    /// The approval requests filed against the source.
    async fn approvals(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1")
            .bind(self.src.0)
            .fetch_one(&self.pool)
            .await
            .expect("approvals")
    }

    /// Seed an approved, unused approval for `image` into the target, filed
    /// with `target_tag` (`None`: a request older than migration 515).
    async fn seed_approved(&self, image: Uuid, target_tag: Option<&str>) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
             requested_by, status, skip_policy_check, reviewed_at, artifact_checksum_sha256, \
             target_tag) \
             SELECT $1, a.id, $2, $3, $4, 'approved', true, NOW(), a.checksum_sha256, $5 \
               FROM artifacts a WHERE a.id = $6",
        )
        .bind(id)
        .bind(self.src.0)
        .bind(self.tgt.0)
        .bind(self.admin)
        .bind(target_tag)
        .bind(image)
        .execute(&self.pool)
        .await
        .expect("seed an approval");
        id
    }

    async fn consumed(&self, approval: Uuid) -> bool {
        sqlx::query_scalar("SELECT consumed_at IS NOT NULL FROM promotion_approvals WHERE id = $1")
            .bind(approval)
            .fetch_one(&self.pool)
            .await
            .expect("approval row")
    }

    /// Mark the source as requiring approval for promotions.
    async fn require_approval(&self) {
        sqlx::query("UPDATE repositories SET require_approval = true WHERE id = $1")
            .bind(self.src.0)
            .execute(&self.pool)
            .await
            .expect("require approval");
    }

    /// `GET /v2/<target>/app/manifests/<reference>`.
    async fn pull(&self, reference: &str) -> (StatusCode, Bytes) {
        self.send(
            "GET",
            format!("/v2/{}/app/manifests/{reference}", self.tgt.1),
            IMAGE_CT,
            Bytes::new(),
        )
        .await
    }

    async fn pull_blob(&self, digest: &str) -> StatusCode {
        self.send(
            "GET",
            format!("/v2/{}/app/blobs/{digest}", self.tgt.1),
            "application/octet-stream",
            Bytes::new(),
        )
        .await
        .0
    }

    async fn target_rows(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT path FROM artifacts WHERE repository_id = $1 AND NOT is_deleted ORDER BY path",
        )
        .bind(self.tgt.0)
        .fetch_all(&self.pool)
        .await
        .expect("target rows")
    }

    async fn teardown(self) {
        let mut users = self.users.lock().unwrap().clone();
        users.push(self.admin);
        for user in &users {
            let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                .bind(user)
                .execute(&self.pool)
                .await;
        }
        for repo in [self.src.0, self.tgt.0] {
            for sql in [
                "DELETE FROM promotion_rules WHERE source_repo_id = $1 OR target_repo_id = $1",
                "DELETE FROM promotion_history WHERE source_repo_id = $1 OR target_repo_id = $1",
                "DELETE FROM promotion_approvals WHERE source_repo_id = $1 OR target_repo_id = $1",
                "DELETE FROM oci_manifest_refs WHERE repository_id = $1",
                "DELETE FROM manifest_blob_refs WHERE repository_id = $1",
                "DELETE FROM oci_tags WHERE repository_id = $1",
                "DELETE FROM oci_manifests WHERE repository_id = $1",
                "DELETE FROM oci_blobs WHERE repository_id = $1",
                "DELETE FROM artifacts WHERE repository_id = $1",
                "DELETE FROM repositories WHERE id = $1",
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(repo)
                    .execute(&self.pool)
                    .await;
            }
        }
        for user in users {
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user)
                .execute(&self.pool)
                .await;
        }
        for dir in self.dirs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The image lands in the target under `target_tag` only, pullable with its
/// config blob, and the history names both tags.
#[tokio::test]
async fn target_tag_registers_the_image_under_the_new_tag_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let image = rig.push("0.11.2.dev3").await;
    let promoted = rig
        .promote(
            image.artifact,
            json!({"skip_policy_check": true, "target_tag": "0.11.2"}),
        )
        .await;
    let pulled = rig.pull("0.11.2").await;
    let source_tag = rig.pull("0.11.2.dev3").await.0;
    let blob = rig.pull_blob(&image.config_digest).await;
    let rows = rig.target_rows().await;
    let (_, history) = rig
        .send(
            "GET",
            format!(
                "/api/v1/promotion/repositories/{}/promotion-history",
                rig.tgt.1
            ),
            "application/json",
            Bytes::new(),
        )
        .await;
    let history: Value = serde_json::from_slice(&history).unwrap_or(Value::Null);
    rig.teardown().await;

    let mut failures = Vec::new();
    if promoted.0 != StatusCode::OK || promoted.1["promoted"] != json!(true) {
        failures.push(format!("promote answers 200 promoted, got {promoted:?}"));
    }
    if (pulled.0, &pulled.1) != (StatusCode::OK, &image.manifest) {
        failures.push(format!(
            "the target serves the manifest as 0.11.2, got {}",
            pulled.0
        ));
    }
    if source_tag != StatusCode::NOT_FOUND {
        failures.push(format!("the target has no 0.11.2.dev3, got {source_tag}"));
    }
    if blob != StatusCode::OK {
        failures.push(format!("the target serves the config blob, got {blob}"));
    }
    if rows != ["v2/app/manifests/0.11.2"] {
        failures.push(format!("one row under the new tag, got {rows:?}"));
    }
    let entry = &history["items"][0];
    if (&entry["source_tag"], &entry["target_tag"]) != (&json!("0.11.2.dev3"), &json!("0.11.2")) {
        failures.push(format!("the history names both tags, got {entry}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A tag the target already has for the same manifest is a no-op, one naming
/// another manifest is a 409 that leaves it in place. So is a row for the
/// same manifest at the tag's path without its tag entry: the tag does not
/// pull, and the promotion does not paper over it.
#[tokio::test]
async fn target_tag_taken_by_another_manifest_is_a_conflict_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let first = rig.push("1.0-rc1").await;
    let second = rig.push("1.1-rc1").await;
    let body = json!({"skip_policy_check": true, "target_tag": "1.0"});
    let promoted = rig.promote(first.artifact, body.clone()).await;
    let again = rig.promote(first.artifact, body.clone()).await;
    let other = rig.promote(second.artifact, body.clone()).await;
    let pulled = rig.pull("1.0").await;
    let rows = rig.target_rows().await;
    sqlx::query("DELETE FROM oci_tags WHERE repository_id = $1 AND tag = '1.0'")
        .bind(rig.tgt.0)
        .execute(&rig.pool)
        .await
        .expect("drop the tag entry");
    let untagged = rig.promote(first.artifact, body).await;
    let history: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM promotion_history WHERE target_repo_id = $1")
            .bind(rig.tgt.0)
            .fetch_one(&rig.pool)
            .await
            .expect("history count");
    rig.teardown().await;

    let mut failures = Vec::new();
    if promoted.0 != StatusCode::OK || promoted.1["promoted"] != json!(true) {
        failures.push(format!("first promotion answers 200, got {promoted:?}"));
    }
    if again.0 != StatusCode::OK
        || again.1["promoted"] != json!(true)
        || again.1["promotion_id"] != Value::Null
    {
        failures.push(format!(
            "the same manifest again is a 200 no-op, got {again:?}"
        ));
    }
    if other.0 != StatusCode::CONFLICT {
        failures.push(format!(
            "another manifest under the taken tag answers 409, got {other:?}"
        ));
    }
    if (pulled.0, &pulled.1) != (StatusCode::OK, &first.manifest) {
        failures.push(format!(
            "1.0 still serves the first image, got {}",
            pulled.0
        ));
    }
    if rows != ["v2/app/manifests/1.0"] {
        failures.push(format!("one row in the target, got {rows:?}"));
    }
    if history != 1 {
        failures.push(format!("one promotion on record, got {history}"));
    }
    if untagged.0 != StatusCode::CONFLICT || !untagged.1.to_string().contains("tag entry") {
        failures.push(format!(
            "a row without its tag entry answers 409 naming it, got {untagged:?}"
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A tag outside the OCI grammar, or `target_tag` on an artifact that is not
/// an image manifest, is a 400 and nothing reaches the target.
#[tokio::test]
async fn target_tag_must_be_an_oci_tag_on_an_image_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let image = rig.push("2.0-rc1").await;
    let mut failures = Vec::new();
    for tag in [
        json!(""),
        json!("-lead"),
        json!(".lead"),
        json!("a/b"),
        json!("a b"),
        json!("sha256:abc"),
        json!("x".repeat(129)),
    ] {
        let answer = rig
            .promote(
                image.artifact,
                json!({"skip_policy_check": true, "target_tag": tag}),
            )
            .await;
        if answer.0 != StatusCode::BAD_REQUEST {
            failures.push(format!("target_tag {tag} answers 400, got {answer:?}"));
        }
        let request = rig
            .request_approval(image.artifact, json!({"target_tag": tag}))
            .await;
        if request.0 != StatusCode::BAD_REQUEST {
            failures.push(format!(
                "an approval request with target_tag {tag} answers 400, got {request:?}"
            ));
        }
    }
    let longest = "x".repeat(128);
    let control = rig
        .promote(
            image.artifact,
            json!({"skip_policy_check": true, "target_tag": longest}),
        )
        .await;
    if control.0 != StatusCode::OK {
        failures.push(format!("a 128-character tag is valid, got {control:?}"));
    }

    // A file stored at a manifest-shaped path is not an image either.
    let file = Uuid::new_v4();
    let body = Bytes::from_static(b"not a manifest");
    let key = format!("files/{file}");
    std::fs::create_dir_all(rig.dirs[0].join("files")).expect("files dir");
    std::fs::write(rig.dirs[0].join(&key), &body).expect("write file");
    sqlx::query(
        "INSERT INTO artifacts (id, repository_id, name, path, size_bytes, checksum_sha256, \
         content_type, storage_key) VALUES ($1, $2, 'notes', $3, $4, $5, 'text/plain', $6)",
    )
    .bind(file)
    .bind(rig.src.0)
    .bind("v2/notes/manifests/readme")
    .bind(body.len() as i64)
    .bind(sha256(&body).trim_start_matches("sha256:"))
    .bind(&key)
    .execute(&rig.pool)
    .await
    .expect("seed a file");
    let not_image = rig
        .promote(
            file,
            json!({"skip_policy_check": true, "target_tag": "1.0"}),
        )
        .await;
    if not_image.0 != StatusCode::BAD_REQUEST {
        failures.push(format!(
            "target_tag on a file answers 400, got {not_image:?}"
        ));
    }
    let request = rig
        .request_approval(file, json!({"target_tag": "1.0"}))
        .await;
    if request.0 != StatusCode::BAD_REQUEST {
        failures.push(format!(
            "an approval request with target_tag on a file answers 400, got {request:?}"
        ));
    }
    let rows = rig.target_rows().await;
    let approvals = rig.approvals().await;
    rig.teardown().await;

    if approvals != 0 {
        failures.push(format!("no approval request was filed, got {approvals}"));
    }

    if rows != [format!("v2/app/manifests/{longest}")] {
        failures.push(format!(
            "only the valid control reached the target, got {rows:?}"
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The promotion rules of the pair still decide: a rule the image fails
/// refuses the promotion with `target_tag` too, and the tag is not created.
#[tokio::test]
async fn target_tag_promotion_still_answers_to_the_rules_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let image = rig.push("3.0-rc1").await;
    sqlx::query(
        "INSERT INTO promotion_rules (id, name, source_repo_id, target_repo_id, is_enabled, \
         require_signature, min_staging_hours, auto_promote) \
         VALUES ($1, $2, $3, $4, true, false, 1000, false)",
    )
    .bind(Uuid::new_v4())
    .bind(format!("t7507-{}", Uuid::new_v4()))
    .bind(rig.src.0)
    .bind(rig.tgt.0)
    .execute(&rig.pool)
    .await
    .expect("rule");
    let refused = rig
        .promote(image.artifact, json!({"target_tag": "3.0"}))
        .await;
    let pulled = rig.pull("3.0").await.0;
    let rows = rig.target_rows().await;
    rig.teardown().await;

    assert_eq!(refused.0, StatusCode::OK, "{refused:?}");
    assert_eq!(refused.1["promoted"], json!(false), "{refused:?}");
    assert_eq!(pulled, StatusCode::NOT_FOUND);
    assert!(rows.is_empty(), "{rows:?}");
}

/// A multi-platform index is promoted under the new tag: the target serves
/// the index as `2.0`, its platform manifest by digest, and no `2.0.dev1`.
#[tokio::test]
async fn target_tag_promotes_an_index_with_its_platforms_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let platform = rig.push("platform-build").await;
    let child = sha256(&platform.manifest);
    let index_ct = "application/vnd.oci.image.index.v1+json";
    let index = Bytes::from(
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": index_ct,
            "manifests": [{
                "mediaType": IMAGE_CT,
                "digest": child,
                "size": platform.manifest.len(),
                "platform": {"os": "linux", "architecture": "amd64"},
            }],
        }))
        .unwrap(),
    );
    let (status, body) = rig
        .send(
            "PUT",
            format!("/v2/{}/app/manifests/2.0.dev1", rig.src.1),
            index_ct,
            index.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "index push: {body:?}");
    let artifact: Uuid = sqlx::query_scalar(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND NOT is_deleted",
    )
    .bind(rig.src.0)
    .bind("v2/app/manifests/2.0.dev1")
    .fetch_one(&rig.pool)
    .await
    .expect("index row");
    let promoted = rig
        .promote(
            artifact,
            json!({"skip_policy_check": true, "target_tag": "2.0"}),
        )
        .await;
    let root = rig.pull("2.0").await;
    let platform_pull = rig.pull(&child).await;
    let old = rig.pull("2.0.dev1").await.0;
    let blob = rig.pull_blob(&platform.config_digest).await;
    rig.teardown().await;

    let mut failures = Vec::new();
    if promoted.0 != StatusCode::OK || promoted.1["promoted"] != json!(true) {
        failures.push(format!("promote answers 200 promoted, got {promoted:?}"));
    }
    if (root.0, &root.1) != (StatusCode::OK, &index) {
        failures.push(format!(
            "the target serves the index as 2.0, got {}",
            root.0
        ));
    }
    if (platform_pull.0, &platform_pull.1) != (StatusCode::OK, &platform.manifest) {
        failures.push(format!(
            "the target serves the platform manifest by digest, got {}",
            platform_pull.0
        ));
    }
    if blob != StatusCode::OK {
        failures.push(format!(
            "the target serves the platform's config, got {blob}"
        ));
    }
    if old != StatusCode::NOT_FOUND {
        failures.push(format!("the target has no 2.0.dev1, got {old}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Bulk promotion does not take `target_tag`: set, it is a 400, not every
/// image landed under its source tag.
#[tokio::test]
async fn target_tag_is_refused_by_bulk_promotion_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let image = rig.push("4.0-rc1").await;
    let (bulk, bulk_body) = rig
        .json(
            &rig.bearer,
            "POST",
            format!("/api/v1/promotion/repositories/{}/promote", rig.src.1),
            json!({
                "target_repository": rig.tgt.1,
                "artifact_ids": [image.artifact],
                "skip_policy_check": true,
                "target_tag": "4.0",
            }),
        )
        .await;
    let rows = rig.target_rows().await;
    rig.teardown().await;

    assert!(
        bulk == StatusCode::BAD_REQUEST && bulk_body.to_string().contains("target_tag"),
        "bulk answers 400 naming target_tag, got {bulk}: {bulk_body}"
    );
    assert!(rows.is_empty(), "nothing reaches the target, got {rows:?}");
}

/// The target must be another repository: `target_tag` into the source
/// itself would let a `promote:artifacts` token create any free tag there.
#[tokio::test]
async fn target_tag_into_its_own_repository_is_refused_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let image = rig.push("7.0-rc1").await;
    let promoted = rig
        .promote(
            image.artifact,
            json!({
                "skip_policy_check": true,
                "target_tag": "7.0",
                "target_repository": rig.src.1,
            }),
        )
        .await;
    let request = rig
        .request_approval(
            image.artifact,
            json!({"target_tag": "7.0", "target_repository": rig.src.1}),
        )
        .await;
    let (pulled, _) = rig
        .send(
            "GET",
            format!("/v2/{}/app/manifests/7.0", rig.src.1),
            IMAGE_CT,
            Bytes::new(),
        )
        .await;
    let approvals = rig.approvals().await;
    rig.teardown().await;

    let mut failures = Vec::new();
    for (route, answer) in [("promote", &promoted), ("approval request", &request)] {
        if answer.0 != StatusCode::BAD_REQUEST || !answer.1.to_string().contains("target_tag") {
            failures.push(format!(
                "{route} into the source answers 400 naming target_tag, got {answer:?}"
            ));
        }
    }
    if pulled != StatusCode::NOT_FOUND || approvals != 0 {
        failures.push(format!(
            "no 7.0 in the source and no request, got {pulled} and {approvals} requests"
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The history names each tag only to callers who can read that side: a
/// reader of the source alone does not see the target tag, a reader of the
/// target alone does not see the source tag.
#[tokio::test]
async fn target_tag_history_shows_each_tag_to_readers_of_its_side_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let image = rig.push("8.0-rc1").await;
    let promoted = rig
        .promote(
            image.artifact,
            json!({"skip_policy_check": true, "target_tag": "8.0"}),
        )
        .await;
    let (_, source_reader) = rig.user(false, &[rig.src.0]).await;
    let (_, target_reader) = rig.user(false, &[rig.tgt.0]).await;
    let history = |bearer: String, key: String| {
        let rig = &rig;
        async move {
            rig.json(
                &bearer,
                "GET",
                format!("/api/v1/promotion/repositories/{key}/promotion-history"),
                Value::Null,
            )
            .await
        }
    };
    let from_source = history(source_reader, rig.src.1.clone()).await;
    let from_target = history(target_reader, rig.tgt.1.clone()).await;
    let admin = history(rig.bearer.clone(), rig.src.1.clone()).await;
    rig.teardown().await;

    assert_eq!(promoted.0, StatusCode::OK, "{promoted:?}");
    let tags = |answer: &(StatusCode, Value)| {
        let entry = &answer.1["items"][0];
        (
            answer.0,
            entry["source_tag"].clone(),
            entry["target_tag"].clone(),
        )
    };
    let mut failures = Vec::new();
    if tags(&from_source) != (StatusCode::OK, json!("8.0-rc1"), Value::Null) {
        failures.push(format!(
            "a reader of the source alone sees the source tag only, got {from_source:?}"
        ));
    }
    if tags(&from_target) != (StatusCode::OK, Value::Null, json!("8.0")) {
        failures.push(format!(
            "a reader of the target alone sees the target tag only, got {from_target:?}"
        ));
    }
    if tags(&admin) != (StatusCode::OK, json!("8.0-rc1"), json!("8.0")) {
        failures.push(format!("an admin sees both tags, got {admin:?}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Two images promoted to the same free tag at once: one lands, the other
/// answers 409, and the tag serves the one that landed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_images_racing_for_one_free_tag_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let first = rig.push("9.0-rc1").await;
    let second = rig.push("9.0-rc2").await;
    let body = json!({"skip_policy_check": true, "target_tag": "9.0"});
    let (a, b) = tokio::join!(
        rig.promote(first.artifact, body.clone()),
        rig.promote(second.artifact, body)
    );
    let pulled = rig.pull("9.0").await;
    let rows = rig.target_rows().await;
    rig.teardown().await;

    let winner = match (a.0, b.0) {
        (StatusCode::OK, StatusCode::CONFLICT) => &first,
        (StatusCode::CONFLICT, StatusCode::OK) => &second,
        _ => panic!("one 200 and one 409, got {a:?} and {b:?}"),
    };
    let mut failures = Vec::new();
    if (pulled.0, &pulled.1) != (StatusCode::OK, &winner.manifest) {
        failures.push(format!(
            "9.0 serves the image that landed, got {}",
            pulled.0
        ));
    }
    if rows != ["v2/app/manifests/9.0"] {
        failures.push(format!("one row in the target, got {rows:?}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// On a source that requires approval, the request carries `target_tag`,
/// the approver sees it, and approving registers the image under it. A
/// second request for a tag that already names the manifest has nothing to
/// copy, and approving it is a 409.
#[tokio::test]
async fn target_tag_through_an_approval_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    rig.require_approval().await;
    let image = rig.push("5.0-rc1").await;
    let direct = rig
        .promote(
            image.artifact,
            json!({"skip_policy_check": true, "target_tag": "5.0"}),
        )
        .await;
    let filed = rig
        .request_approval(image.artifact, json!({"target_tag": "5.0"}))
        .await;
    let id = filed.1["id"].as_str().unwrap_or_default().to_string();
    let (_, approver) = rig.user(true, &[]).await;
    let shown = rig
        .json(
            &approver,
            "GET",
            format!("/api/v1/approval/{id}"),
            Value::Null,
        )
        .await;
    let approved = rig
        .json(
            &approver,
            "POST",
            format!("/api/v1/approval/{id}/approve"),
            json!({"skip_policy_check": true}),
        )
        .await;
    let pulled = rig.pull("5.0").await;
    let source_tag = rig.pull("5.0-rc1").await.0;
    let rows = rig.target_rows().await;
    let history = rig
        .json(
            &rig.bearer,
            "GET",
            format!(
                "/api/v1/promotion/repositories/{}/promotion-history",
                rig.tgt.1
            ),
            Value::Null,
        )
        .await;
    let again = rig
        .request_approval(image.artifact, json!({"target_tag": "5.0"}))
        .await;
    let again_id = again.1["id"].as_str().unwrap_or_default().to_string();
    let approved_again = rig
        .json(
            &approver,
            "POST",
            format!("/api/v1/approval/{again_id}/approve"),
            json!({"skip_policy_check": true}),
        )
        .await;
    rig.teardown().await;

    let mut failures = Vec::new();
    if direct.0 != StatusCode::CONFLICT {
        failures.push(format!(
            "a direct promotion needs the approval, got {direct:?}"
        ));
    }
    if filed.0 != StatusCode::CREATED || filed.1["target_tag"] != json!("5.0") {
        failures.push(format!("the request records target_tag, got {filed:?}"));
    }
    if shown.0 != StatusCode::OK || shown.1["target_tag"] != json!("5.0") {
        failures.push(format!("the approver sees target_tag, got {shown:?}"));
    }
    if approved.0 != StatusCode::OK || approved.1["target_tag"] != json!("5.0") {
        failures.push(format!("approve answers 200, got {approved:?}"));
    }
    if (pulled.0, &pulled.1) != (StatusCode::OK, &image.manifest) {
        failures.push(format!(
            "the target serves the manifest as 5.0, got {}",
            pulled.0
        ));
    }
    if source_tag != StatusCode::NOT_FOUND || rows != ["v2/app/manifests/5.0"] {
        failures.push(format!(
            "one row under the new tag and no 5.0-rc1, got {rows:?} and {source_tag}"
        ));
    }
    let entry = &history.1["items"][0];
    if (&entry["source_tag"], &entry["target_tag"]) != (&json!("5.0-rc1"), &json!("5.0")) {
        failures.push(format!("the history names both tags, got {entry}"));
    }
    if again.0 != StatusCode::CREATED || approved_again.0 != StatusCode::CONFLICT {
        failures.push(format!(
            "approving a tag the target already has for this manifest is a 409, got {again:?} then {approved_again:?}"
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// An approval is spent only by a promotion with the `target_tag` it was
/// filed for: one filed without it (every request older than migration 515)
/// or for another tag does not authorize a promotion under a new tag.
#[tokio::test]
async fn approval_spends_only_for_its_target_tag_7507() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    rig.require_approval().await;
    let image = rig.push("6.0-rc1").await;
    let untagged = rig.seed_approved(image.artifact, None).await;
    let other = rig.seed_approved(image.artifact, Some("6.1")).await;
    let body = json!({"skip_policy_check": true, "target_tag": "6.0"});
    let refused = rig.promote(image.artifact, body).await;
    let refused_rows = rig.target_rows().await;
    let tagged = rig
        .promote(
            image.artifact,
            json!({"skip_policy_check": true, "target_tag": "6.1"}),
        )
        .await;
    let plain = rig
        .promote(image.artifact, json!({"skip_policy_check": true}))
        .await;
    let rows = rig.target_rows().await;
    let spent = (rig.consumed(untagged).await, rig.consumed(other).await);
    rig.teardown().await;

    let mut failures = Vec::new();
    if refused.0 != StatusCode::CONFLICT || !refused_rows.is_empty() {
        failures.push(format!(
            "no approval for 6.0, so a 409 and nothing copied, got {refused:?} and {refused_rows:?}"
        ));
    }
    if tagged.0 != StatusCode::OK || plain.0 != StatusCode::OK {
        failures.push(format!(
            "each approval spends for its own tag, got {tagged:?} and {plain:?}"
        ));
    }
    if rows != ["v2/app/manifests/6.0-rc1", "v2/app/manifests/6.1"] {
        failures.push(format!("6.1 and the source tag landed, got {rows:?}"));
    }
    if spent != (true, true) {
        failures.push(format!("both approvals were spent, got {spent:?}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
