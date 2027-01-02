//! GHSA-xw69-gwpx-fgm4: a hold on a multi-platform image also withholds the
//! platform manifests that are reachable only through its index.

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use crate::error::AppError;
use crate::services::oci_manifests::enforce_path_download_gate;
use crate::services::oci_promotion;
use crate::services::quarantine_service as qs;
use tower::ServiceExt;

const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

struct Rig {
    fx: tdh::Fixture,
    bearer: String,
}

impl Rig {
    async fn setup() -> Option<Self> {
        let fx = tdh::Fixture::setup("local", "docker").await?;
        tdh::grant_repo_actions(&fx.pool, fx.repo_id, fx.user_id, &["read", "write"]).await;
        let bearer = tdh::bearer_for(&fx.state, fx.user_id).await;
        Some(Self { fx, bearer })
    }

    async fn send(
        &self,
        method: Method,
        reference: &str,
        media_type: &str,
        body: Bytes,
    ) -> StatusCode {
        self.send_to(&self.fx.repo_key, method, reference, media_type, body)
            .await
    }

    async fn send_to(
        &self,
        repo_key: &str,
        method: Method,
        reference: &str,
        media_type: &str,
        body: Bytes,
    ) -> StatusCode {
        let request = axum::http::Request::builder()
            .method(method)
            .uri(format!("/{repo_key}/app/manifests/{reference}"))
            .header(AUTHORIZATION, self.bearer.clone())
            .header(CONTENT_TYPE, media_type)
            .body(Body::from(body))
            .unwrap();
        router(None)
            .with_state(self.fx.state.clone())
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    async fn push(&self, reference: &str, media_type: &str, manifest: &Bytes) {
        assert_eq!(
            self.send(Method::PUT, reference, media_type, manifest.clone())
                .await,
            StatusCode::CREATED,
            "push {reference}"
        );
    }

    /// Push a platform manifest by digest, as a multi-platform push does.
    async fn push_child(&self) -> String {
        let manifest = manifest();
        let digest = compute_sha256(&manifest);
        self.push(&digest, OCI_IMAGE_MEDIA_TYPE, &manifest).await;
        digest
    }

    async fn push_index(&self, tag: &str, child: &str, child_type: &str) {
        let index = index_of(tag, child, child_type);
        self.push(tag, INDEX_MEDIA_TYPE, &index).await;
    }

    async fn pull(&self, reference: &str) -> StatusCode {
        self.send(Method::GET, reference, OCI_IMAGE_MEDIA_TYPE, Bytes::new())
            .await
    }

    async fn row_id(&self, reference: &str) -> Uuid {
        sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND NOT is_deleted",
        )
        .bind(self.fx.repo_id)
        .bind(format!("v2/app/manifests/{reference}"))
        .fetch_one(&self.fx.pool)
        .await
        .expect("live manifest row")
    }

    async fn quarantine(&self, reference: &str) {
        let id = self.row_id(reference).await;
        qs::quarantine_now_bound(&self.fx.pool, id, None, None)
            .await
            .expect("quarantine");
    }

    async fn teardown(self) {
        for sql in [
            "DELETE FROM oci_manifest_refs WHERE repository_id = $1",
            "DELETE FROM manifest_blob_refs WHERE repository_id = $1",
            "DELETE FROM oci_tags WHERE repository_id = $1",
            "DELETE FROM oci_manifests WHERE repository_id = $1",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(self.fx.repo_id)
                .execute(&self.fx.pool)
                .await;
        }
        self.fx.teardown().await;
    }
}

/// An image manifest no other test shares.
fn manifest() -> Bytes {
    Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": compute_sha256(Uuid::new_v4().as_bytes()),
                "size": 16,
            },
            "layers": [],
        }))
        .unwrap(),
    )
}

/// An index over `child`. `tag` makes two indexes over one child differ.
fn index_of(tag: &str, child: &str, child_type: &str) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": INDEX_MEDIA_TYPE,
            "annotations": {"test.tag": tag},
            "manifests": [{
                "mediaType": child_type,
                "digest": child,
                "size": 100,
                "platform": {"os": "linux", "architecture": "amd64"},
            }],
        }))
        .unwrap(),
    )
}

/// The platform manifest follows its index through quarantine, release and
/// rejection, on the native pull and on the path-addressed gate.
#[tokio::test]
async fn a_platform_manifest_follows_the_hold_of_its_index() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let child = rig.push_child().await;
    rig.push_index("v1", &child, OCI_IMAGE_MEDIA_TYPE).await;
    let child_row = rig.row_id(&child).await;
    let child_path = format!("v2/app/manifests/{child}");
    let index_row = rig.row_id("v1").await;

    let before = rig.pull(&child).await;
    rig.quarantine("v1").await;
    let index_held = rig.pull("v1").await;
    let child_held = rig.pull(&child).await;
    let by_path_held = enforce_path_download_gate(&rig.fx.pool, child_row, &child_path).await;

    qs::release_bound(&rig.fx.pool, index_row, None)
        .await
        .expect("release");
    let child_released = rig.pull(&child).await;
    let by_path_released = enforce_path_download_gate(&rig.fx.pool, child_row, &child_path).await;

    rig.quarantine("v1").await;
    qs::reject_bound(&rig.fx.pool, index_row, None, None)
        .await
        .expect("reject");
    let child_rejected = rig.pull(&child).await;
    rig.teardown().await;

    assert_eq!(before, StatusCode::OK, "control: no hold");
    assert_eq!(index_held, StatusCode::CONFLICT, "control: held index");
    assert_eq!(child_released, StatusCode::OK, "control: released index");
    assert!(by_path_released.is_ok(), "control: released, by path");
    assert_eq!(child_held, StatusCode::CONFLICT, "child of a held index");
    assert!(by_path_held.is_err(), "child of a held index, by path");
    assert_eq!(child_rejected, StatusCode::FORBIDDEN, "rejected index");
}

/// A platform manifest that something else still serves stays available: a tag
/// of its own, or another index that is not held.
#[tokio::test]
async fn a_platform_manifest_served_another_way_stays_available() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let shared = rig.push_child().await;
    rig.push_index("shared-held", &shared, OCI_IMAGE_MEDIA_TYPE)
        .await;
    rig.push_index("shared-other", &shared, OCI_IMAGE_MEDIA_TYPE)
        .await;
    rig.quarantine("shared-held").await;
    let one_of_two = rig.pull(&shared).await;
    rig.quarantine("shared-other").await;
    let both = rig.pull(&shared).await;

    let tagged_manifest = manifest();
    let tagged = compute_sha256(&tagged_manifest);
    rig.push("v1-amd64", OCI_IMAGE_MEDIA_TYPE, &tagged_manifest)
        .await;
    rig.push_index("tagged-held", &tagged, OCI_IMAGE_MEDIA_TYPE)
        .await;
    rig.quarantine("tagged-held").await;
    let by_tag = rig.pull("v1-amd64").await;
    let by_digest = rig.pull(&tagged).await;
    rig.teardown().await;

    assert_eq!(one_of_two, StatusCode::OK, "control: another index");
    assert_eq!(by_tag, StatusCode::OK, "control: a tag of its own");
    assert_eq!(by_digest, StatusCode::OK, "control: tagged, by digest");
    assert_eq!(both, StatusCode::CONFLICT, "every index is held");
}

/// The hold reaches a platform manifest through an index nested in the held
/// one.
#[tokio::test]
async fn a_hold_reaches_through_a_nested_index() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let child = rig.push_child().await;
    let inner_body = index_of("inner", &child, OCI_IMAGE_MEDIA_TYPE);
    let inner = compute_sha256(&inner_body);
    rig.push(&inner, INDEX_MEDIA_TYPE, &inner_body).await;
    rig.push_index("outer", &inner, INDEX_MEDIA_TYPE).await;
    let before = rig.pull(&child).await;
    rig.quarantine("outer").await;
    let after = [rig.pull(&inner).await, rig.pull(&child).await];
    rig.teardown().await;

    assert_eq!(before, StatusCode::OK, "control: no hold");
    assert_eq!(after, [StatusCode::CONFLICT; 2], "inner index and child");
}

/// The same answer through a Virtual repository over the hosted one.
#[tokio::test]
async fn a_hold_on_an_index_reaches_its_platforms_through_a_virtual() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let (virtual_id, key, dir) = tdh::create_repo(&rig.fx.pool, "virtual", "docker").await;
    tdh::link_virtual_member(&rig.fx.pool, virtual_id, rig.fx.repo_id, 1).await;
    tdh::grant_repo_actions(&rig.fx.pool, virtual_id, rig.fx.user_id, &["read"]).await;
    let (child, clean) = (rig.push_child().await, rig.push_child().await);
    rig.push_index("held", &child, OCI_IMAGE_MEDIA_TYPE).await;
    rig.push_index("clean", &clean, OCI_IMAGE_MEDIA_TYPE).await;
    let pull = |digest: String| {
        let (rig, key) = (&rig, &key);
        async move {
            rig.send_to(
                key,
                Method::GET,
                &digest,
                OCI_IMAGE_MEDIA_TYPE,
                Bytes::new(),
            )
            .await
        }
    };

    let before = pull(child.clone()).await;
    rig.quarantine("held").await;
    let after = [pull(child).await, pull(clean).await];
    tdh::cleanup_member_repo(&rig.fx.pool, virtual_id, &dir).await;
    rig.teardown().await;

    assert_eq!(before, StatusCode::OK, "control: no hold");
    assert_eq!(
        after,
        [StatusCode::CONFLICT, StatusCode::OK],
        "platform of the held index, then of the clean one"
    );
}

/// A platform manifest of a held index is not promoted on its own either.
#[tokio::test]
async fn a_platform_manifest_of_a_held_index_is_not_promoted() {
    let Some(rig) = Rig::setup().await else {
        return;
    };
    let storage = rig
        .fx
        .state
        .storage_for_repo(&crate::storage::StorageLocation {
            backend: "filesystem".to_string(),
            path: rig.fx.storage_dir.to_string_lossy().into_owned(),
        })
        .expect("storage");
    let config = Bytes::from(format!("config-{}", Uuid::new_v4()));
    let config_digest = compute_sha256(&config);
    let config_key = blob_storage_key(&config_digest);
    storage
        .put(&config_key, config.clone())
        .await
        .expect("put config");
    sqlx::query(
        "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(rig.fx.repo_id)
    .bind(&config_digest)
    .bind(config.len() as i64)
    .bind(&config_key)
    .execute(&rig.fx.pool)
    .await
    .expect("config row");
    let manifest = Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config.len(),
            },
            "layers": [],
        }))
        .unwrap(),
    );
    let child = compute_sha256(&manifest);
    rig.push(&child, OCI_IMAGE_MEDIA_TYPE, &manifest).await;
    rig.push_index("v1", &child, OCI_IMAGE_MEDIA_TYPE).await;

    // Source and target share one storage, so nothing has to be copied.
    let path = format!("v2/app/manifests/{child}");
    let target = crate::services::repository_service::RepositoryService::new(rig.fx.pool.clone())
        .get_by_id(rig.fx.repo_id)
        .await
        .unwrap();
    let promote = || {
        oci_promotion::prepare(
            &rig.fx.pool,
            storage.as_ref(),
            storage.as_ref(),
            &target,
            rig.fx.repo_id,
            &path,
        )
    };
    let before = matches!(promote().await, Ok(Some(_)));
    rig.quarantine("v1").await;
    let held = matches!(promote().await, Err(AppError::Conflict(_)));
    let _ = sqlx::query("DELETE FROM oci_blobs WHERE repository_id = $1")
        .bind(rig.fx.repo_id)
        .execute(&rig.fx.pool)
        .await;
    rig.teardown().await;

    assert!(before, "control: promoted without a hold");
    assert!(held, "refused while the index is held");
}
