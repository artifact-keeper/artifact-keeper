//! GHSA-pj79-h47g-hfv9: a manifest body has its own size cap (4 MiB), on the
//! `/v2` push and on the replication receive route alike.
#![allow(clippy::disallowed_methods)]

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use tower::ServiceExt;

const CAP: usize = 4 * 1024 * 1024;

/// A valid image manifest padded with JSON whitespace to exactly `len` bytes.
/// `label` keeps the digests of the test's manifests apart.
fn manifest_of(len: usize, label: &str) -> Bytes {
    let mut body = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_IMAGE_MEDIA_TYPE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": compute_sha256(label.as_bytes()),
            "size": 2,
        },
        "layers": [],
    }))
    .unwrap();
    assert!(body.len() <= len);
    body.resize(len, b' ');
    Bytes::from(body)
}

/// The response's status and its first OCI error code, if any.
async fn answer(resp: Response) -> (StatusCode, Option<String>) {
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["errors"][0]["code"].as_str().map(str::to_string));
    (status, code)
}

async fn tag_count(fx: &tdh::Fixture, tag: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1 AND tag = $2")
        .bind(fx.repo_id)
        .bind(tag)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
}

async fn teardown(fx: tdh::Fixture) {
    for table in [
        "manifest_blob_refs",
        "oci_tags",
        "oci_manifests",
        "artifacts",
    ] {
        let sql = format!("DELETE FROM {table} WHERE repository_id = $1");
        let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
    }
    fx.teardown().await;
}

#[tokio::test]
async fn manifest_put_over_the_cap_is_refused() {
    let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
        return;
    };
    tdh::grant_repo_actions(&fx.pool, fx.repo_id, fx.user_id, &["read", "write"]).await;
    let bearer = tdh::bearer_for(&fx.state, fx.user_id).await;
    let put = |tag: &str, body: Bytes| {
        let request = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(format!("/{}/app/manifests/{tag}", fx.repo_key))
            .header(AUTHORIZATION, bearer.clone())
            .header(CONTENT_TYPE, OCI_IMAGE_MEDIA_TYPE)
            .body(Body::from(body))
            .unwrap();
        let app = router(None).with_state(fx.state.clone());
        async move { answer(app.oneshot(request).await.unwrap()).await }
    };

    let at_cap = put("at-cap", manifest_of(CAP, "put-at-cap")).await;
    let over_cap = put("over-cap", manifest_of(CAP + 1, "put-over-cap")).await;
    let stored = tag_count(&fx, "over-cap").await;
    teardown(fx).await;

    assert_eq!(at_cap, (StatusCode::CREATED, None), "control: at the cap");
    assert_eq!(
        over_cap,
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            Some("MANIFEST_INVALID".to_string())
        )
    );
    assert_eq!(stored, 0, "a refused manifest records no tag");
}

#[tokio::test]
async fn replicated_manifest_over_the_cap_is_refused() {
    let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
        return;
    };
    let receive = |tag: &str, body: Bytes| {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-artifact-keeper-replication", "true"),
            ("x-oci-image", "app"),
            ("x-oci-reference", tag),
            ("content-type", OCI_IMAGE_MEDIA_TYPE),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        let response = replicate_oci_manifest(
            State(fx.state.clone()),
            Extension(Some(tdh::make_auth(fx.user_id, &fx.username))),
            Path((fx.repo_key.clone(), compute_sha256(&body))),
            headers,
            Body::from(body),
        );
        async move { answer(response.await).await }
    };

    let at_cap = receive("at-cap", manifest_of(CAP, "peer-at-cap")).await;
    let over_cap = receive("over-cap", manifest_of(CAP + 1, "peer-over-cap")).await;
    let stored = tag_count(&fx, "over-cap").await;
    teardown(fx).await;

    assert_eq!(at_cap, (StatusCode::CREATED, None), "control: at the cap");
    assert_eq!(
        over_cap,
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            Some("MANIFEST_INVALID".to_string())
        )
    );
    assert_eq!(stored, 0, "a refused manifest records no tag");
}
