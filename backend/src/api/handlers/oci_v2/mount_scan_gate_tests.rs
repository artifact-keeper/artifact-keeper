//! GHSA-gxwv-xhf5-j9vw: a blob mount is declined when the source repository
//! withholds the blob from a pull for its scan verdict.

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use tower::ServiceExt;

async fn send(state: &SharedState, bearer: &str, method: Method, uri: String) -> StatusCode {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION, bearer)
        .body(Body::empty())
        .unwrap();
    router(None)
        .with_state(state.clone())
        .oneshot(request)
        .await
        .unwrap()
        .status()
}

/// Cache an image under the Remote with `verdict`, the state its inline scan
/// writes. Returns the manifest's bare checksum and the layer digest.
async fn cached_image(fx: &tdh::Fixture, verdict: &str) -> (String, String) {
    let config = Bytes::from(format!("config-{}", Uuid::new_v4()));
    let layer = Bytes::from(format!("layer-{}", Uuid::new_v4()));
    let manifest = Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_IMAGE_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": compute_sha256(&config),
                "size": config.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": compute_sha256(&layer),
                "size": layer.len(),
            }],
        }))
        .unwrap(),
    );
    let manifest_digest = compute_sha256(&manifest);
    record_manifest_blob_refs(&fx.pool, fx.repo_id, &manifest_digest, &manifest)
        .await
        .expect("blob refs");
    let storage = fx
        .state
        .storage_for_repo(&crate::storage::StorageLocation {
            backend: "filesystem".to_string(),
            path: fx.storage_dir.to_string_lossy().into_owned(),
        })
        .expect("storage");
    for bytes in [&config, &layer] {
        let digest = compute_sha256(bytes);
        let key = blob_storage_key(&digest);
        storage.put(&key, bytes.clone()).await.expect("put blob");
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(fx.repo_id)
        .bind(&digest)
        .bind(bytes.len() as i64)
        .bind(&key)
        .execute(&fx.pool)
        .await
        .expect("blob row");
    }
    let checksum = manifest_digest.trim_start_matches("sha256:").to_string();
    let critical = i32::from(verdict == "vulnerable");
    crate::services::proxy_scan_service::ProxyScanService::new(fx.pool.clone())
        .record_verdict(
            &checksum,
            "grype",
            verdict,
            critical,
            critical,
            0,
            0,
            0,
            (critical > 0).then_some("critical"),
            Some("grype-test"),
            Some(fx.repo_id),
        )
        .await
        .expect("record verdict");
    (checksum, compute_sha256(&layer))
}

async fn holds_blob(pool: &PgPool, repo_id: Uuid, digest: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oci_blobs WHERE repository_id = $1 AND digest = $2)",
    )
    .bind(repo_id)
    .bind(digest)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A Remote that withholds one of its two cached layers, mounted from into a
/// hosted repository on the same storage location.
#[tokio::test]
async fn a_layer_the_source_withholds_is_not_mounted() {
    let Some(fx) = tdh::Fixture::setup("remote", "docker").await else {
        return;
    };
    let (target_id, target_key, target_dir) = tdh::create_repo(&fx.pool, "local", "docker").await;
    sqlx::query("UPDATE repositories SET storage_path = $1 WHERE id = $2")
        .bind(fx.storage_dir.to_string_lossy().into_owned())
        .bind(target_id)
        .execute(&fx.pool)
        .await
        .expect("share the storage location");
    tdh::grant_repo_actions(&fx.pool, fx.repo_id, fx.user_id, &["read"]).await;
    tdh::grant_repo_actions(&fx.pool, target_id, fx.user_id, &["read", "write"]).await;
    tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
    let bearer = tdh::bearer_for(&fx.state, fx.user_id).await;

    let (flagged_manifest, flagged) = cached_image(&fx, "vulnerable").await;
    let (clean_manifest, clean) = cached_image(&fx, "clean").await;
    let mut answers = Vec::new();
    for layer in [&flagged, &clean] {
        let pull = send(
            &fx.state,
            &bearer,
            Method::GET,
            format!("/{}/app/blobs/{layer}", fx.repo_key),
        )
        .await;
        let mount = send(
            &fx.state,
            &bearer,
            Method::POST,
            format!(
                "/{target_key}/app/blobs/uploads/?mount={layer}&from={}/app",
                fx.repo_key
            ),
        )
        .await;
        answers.push((pull, mount, holds_blob(&fx.pool, target_id, layer).await));
    }

    for sql in [
        "DELETE FROM oci_upload_sessions WHERE repository_id = $1",
        "DELETE FROM manifest_blob_refs WHERE repository_id = $1",
        "DELETE FROM oci_blobs WHERE repository_id = $1",
        "DELETE FROM scan_configs WHERE repository_id = $1",
    ] {
        for repo in [fx.repo_id, target_id] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(repo)
                .execute(&fx.pool)
                .await;
        }
    }
    let _ = sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = ANY($1)")
        .bind(vec![flagged_manifest, clean_manifest])
        .execute(&fx.pool)
        .await;
    tdh::cleanup_member_repo(&fx.pool, target_id, &target_dir).await;
    fx.teardown().await;

    assert_eq!(
        answers[1],
        (StatusCode::OK, StatusCode::CREATED, true),
        "control: a clean layer is served and mounted"
    );
    assert_ne!(answers[0].0, StatusCode::OK, "precondition: withheld");
    assert_eq!(
        (answers[0].1, answers[0].2),
        (StatusCode::ACCEPTED, false),
        "the mount falls back to an upload session and registers nothing"
    );
}
