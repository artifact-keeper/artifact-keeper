//! #7657: deleting a Remote's cached copy is refused on both delete routes,
//! and invalidating a cached Docker tag removes it from every listing.

use super::*;
use crate::api::handlers::repositories;
use crate::api::handlers::test_db_helpers as tdh;
use crate::services::proxy_cache_scope::ProxyCacheScope;
use crate::services::proxy_service::ProxyService;
use axum::http::Request;

struct Rig {
    fx: tdh::Fixture,
    state: SharedState,
}

impl Rig {
    /// A Remote of `format` whose fixture user may read and delete, but is not
    /// a repository administrator.
    async fn new(format: &str) -> Option<Self> {
        let fx = tdh::Fixture::setup("remote", format).await?;
        tdh::grant_repo_actions(&fx.pool, fx.repo_id, fx.user_id, &["read", "delete"]).await;
        sqlx::query(
            "UPDATE users SET password_changed_at = NOW() - INTERVAL '60 seconds', \
                    privileges_changed_at = NOW() - INTERVAL '60 seconds' WHERE id = $1",
        )
        .bind(fx.user_id)
        .execute(&fx.pool)
        .await
        .expect("backdate user");
        let dir = fx.storage_dir.to_str().unwrap();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), dir);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), dir, proxy);
        Some(Self { fx, state })
    }

    /// Catalog a cached object at `path`, as a pull through the Remote does.
    async fn cache(&self, path: &str, sha256: &str) {
        let scope = ProxyCacheScope::unscoped();
        let key = &self.fx.repo_key;
        crate::services::proxy_catalog::upsert(
            &self.fx.pool,
            self.fx.repo_id,
            path,
            &ProxyService::cache_storage_key(&scope, key, path).unwrap(),
            &ProxyService::cache_metadata_key(&scope, key, path).unwrap(),
            100,
            Some(sha256),
            Some("application/octet-stream"),
            None,
            None,
        )
        .await
        .expect("catalog the cached object");
    }

    /// Call the repositories API as the fixture user, or as an administrator.
    async fn rest(
        &self,
        admin: bool,
        method: &str,
        rest: &str,
        replication: bool,
    ) -> (StatusCode, serde_json::Value) {
        let auth = if admin {
            tdh::admin_auth(self.fx.user_id, &self.fx.username)
        } else {
            tdh::make_auth(self.fx.user_id, &self.fx.username)
        };
        let mut req = Request::builder()
            .method(method)
            .uri(format!("/{}/{rest}", self.fx.repo_key));
        if replication {
            req = req.header("x-artifact-keeper-replication", "true");
        }
        let app = tdh::router_with_auth(repositories::router(), self.state.clone(), auth);
        let (status, body) = tdh::send(app, req.body(Body::empty()).expect("request")).await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// Live `artifacts` rows, `oci_tags` rows and cached objects.
    async fn rows(&self) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM artifacts \
                      WHERE repository_id = $1 AND is_deleted = false), \
                    (SELECT count(*) FROM oci_tags WHERE repository_id = $1), \
                    (SELECT count(*) FROM proxy_cache_artifacts WHERE repository_id = $1)",
        )
        .bind(self.fx.repo_id)
        .fetch_one(&self.fx.pool)
        .await
        .expect("count rows")
    }

    async fn teardown(self) {
        for table in [
            "oci_manifest_refs",
            "manifest_blob_refs",
            "oci_tags",
            "oci_manifests",
            "proxy_cache_artifacts",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(&*format!(
                "DELETE FROM {table} WHERE repository_id = $1"
            )))
            .bind(self.fx.repo_id)
            .execute(&self.fx.pool)
            .await;
        }
        self.fx.teardown().await;
    }
}

#[tokio::test]
async fn delete_of_a_cached_npm_tarball_points_to_cache_invalidation_7657() {
    let Some(rig) = Rig::new("npm").await else {
        return;
    };
    const TARBALL: &str = "left-pad/-/left-pad-1.3.0.tgz";
    const UNCACHED: &str = "old-pkg/1.0.0/old-pkg-1.0.0.tgz";
    let sha = "c".repeat(64);
    rig.cache(TARBALL, &sha).await;
    // A row from before the proxy cache, without a cached copy.
    sqlx::query(
        "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                                checksum_sha256, content_type, storage_key) \
         VALUES ($1, $2, 'old-pkg', '1.0.0', 3, repeat('d', 64), 'application/gzip', $2)",
    )
    .bind(rig.fx.repo_id)
    .bind(UNCACHED)
    .execute(&rig.fx.pool)
    .await
    .expect("seed the row without a cached copy");

    let delete = format!("artifacts/{TARBALL}");
    let by_user = rig.rest(false, "DELETE", &delete, false).await;
    let by_admin = rig.rest(true, "DELETE", &delete, false).await;
    let by_stored_path = rig
        .rest(
            true,
            "DELETE",
            "artifacts/left-pad/1.3.0/left-pad-1.3.0.tgz",
            false,
        )
        .await;
    let by_peer = rig.rest(true, "DELETE", &delete, true).await;
    let by_sha = rig
        .rest(
            true,
            "DELETE",
            &format!("artifacts-by-sha256/{sha}/{TARBALL}"),
            true,
        )
        .await;
    let rows = rig.rows().await;
    let uncached = rig
        .rest(true, "DELETE", &format!("artifacts/{UNCACHED}"), false)
        .await;
    let missing = rig
        .rest(true, "DELETE", "artifacts/none/-/none-1.0.0.tgz", false)
        .await;
    let rows_after = rig.rows().await;
    rig.teardown().await;

    for (who, (status, body)) in [
        ("delete grantee", &by_user),
        ("administrator", &by_admin),
        ("stored path", &by_stored_path),
    ] {
        assert_eq!(*status, StatusCode::BAD_REQUEST, "{who}: {body}");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|m| m.contains("cache/invalidate")),
            "{who}: {body}"
        );
    }
    assert_eq!(by_peer.0, StatusCode::NOT_FOUND, "a peer takes 404 as done");
    assert_eq!(by_sha.0, StatusCode::OK, "{}", by_sha.1);
    assert_eq!(by_sha.1["deleted"], false);
    assert_eq!(rows, (1, 0, 1), "a refused delete changes nothing");
    assert_eq!(uncached.0, StatusCode::OK, "{}", uncached.1);
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(rows_after, (0, 0, 1));
}

#[tokio::test]
async fn cached_docker_tag_goes_by_invalidation_and_not_by_delete_7657() {
    let Some(rig) = Rig::new("docker").await else {
        return;
    };
    const HUB: &str = "https://registry-1.docker.io";
    sqlx::query("UPDATE repositories SET upstream_url = $2 WHERE id = $1")
        .bind(rig.fx.repo_id)
        .bind(HUB)
        .execute(&rig.fx.pool)
        .await
        .expect("point the Remote at Docker Hub");
    let info = OciRepoInfo {
        id: rig.fx.repo_id,
        key: rig.fx.repo_key.clone(),
        location: crate::storage::StorageLocation {
            backend: "filesystem".to_string(),
            path: rig.fx.storage_dir.to_string_lossy().to_string(),
        },
        repo_type: RepositoryType::Remote.as_str().to_string(),
        upstream_url: Some(HUB.to_string()),
        visibility: crate::models::repository::RepositoryVisibility::Private,
        image: "nginx".to_string(),
    };
    let body = Bytes::from_static(
        br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"size":7,"digest":"sha256:00"},"layers":[]}"#,
    );
    let digest = cache_manifest_reference_locally(
        &rig.state,
        &info,
        "latest",
        &body,
        Some("application/vnd.oci.image.manifest.v1+json"),
    )
    .await
    .expect("cache the manifest");
    // The rows carry the pulled name, the cache Docker Hub's `library/` one.
    rig.cache("v2/library/nginx/manifests/latest", &digest[7..])
        .await;
    let before = rig.rows().await;

    const TAG: &str = "artifacts/v2/nginx/manifests/latest";
    const INVALIDATE: &str = "cache/invalidate?path=v2/library/nginx/manifests/latest";
    let rest_delete = rig.rest(true, "DELETE", TAG, false).await;
    let bearer = tdh::bearer_for(&rig.state, rig.fx.user_id).await;
    let oci_delete = tdh::send(
        router(None).with_state(rig.state.clone()),
        Request::builder()
            .method("DELETE")
            .uri(format!("/{}/nginx/manifests/latest", rig.fx.repo_key))
            .header(AUTHORIZATION, bearer)
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    let evict_by_user = rig.rest(false, "POST", INVALIDATE, false).await;
    let after_refusals = rig.rows().await;

    let evict_by_admin = rig.rest(true, "POST", INVALIDATE, false).await;
    let tag_left: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM artifacts WHERE repository_id = $1 \
                         AND path = 'v2/nginx/manifests/latest' AND is_deleted = false) \
             OR EXISTS (SELECT 1 FROM oci_tags WHERE repository_id = $1 AND tag = 'latest')",
    )
    .bind(rig.fx.repo_id)
    .fetch_one(&rig.fx.pool)
    .await
    .expect("look for the tag");
    let cached = rig.rows().await.2;
    let flat = rig.rest(true, "GET", "artifacts", false).await;
    let grouped = rig
        .rest(true, "GET", "artifacts?group_by=docker_tag", false)
        .await;
    rig.teardown().await;

    assert_eq!(
        before,
        (2, 2, 1),
        "a row per digest and tag, one cached copy"
    );
    assert_eq!(rest_delete.0, StatusCode::BAD_REQUEST, "{}", rest_delete.1);
    assert_eq!(
        oci_delete.0,
        StatusCode::METHOD_NOT_ALLOWED,
        "{}",
        String::from_utf8_lossy(&oci_delete.1)
    );
    assert_eq!(
        evict_by_user.0,
        StatusCode::FORBIDDEN,
        "`delete` is not enough to evict: {}",
        evict_by_user.1
    );
    assert_eq!(after_refusals, before, "the refusals change nothing");
    assert_eq!(evict_by_admin.0, StatusCode::OK, "{}", evict_by_admin.1);
    assert!(!tag_left, "the tag's own rows go with the cached copy");
    assert_eq!(cached, 0);
    assert_eq!(flat.1["items"], serde_json::json!([]), "{}", flat.1);
    assert_eq!(
        grouped.1["docker_tags"],
        serde_json::json!([]),
        "{}",
        grouped.1
    );
}

#[test]
fn remote_manifest_names_pair_docker_hub_spellings_7657() {
    let names = |path: &str, upstream: &str| {
        remote_manifest_names(path, Some(upstream))
            .into_iter()
            .map(|(image, reference)| format!("{image}@{reference}"))
            .collect::<Vec<_>>()
    };
    let hub = "https://registry-1.docker.io";
    assert_eq!(
        names("v2/nginx/manifests/1", hub),
        ["nginx@1", "library/nginx@1"]
    );
    assert_eq!(
        names("v2/library/nginx/manifests/1", hub),
        ["library/nginx@1", "nginx@1"]
    );
    assert_eq!(names("v2/org/app/manifests/1", hub), ["org/app@1"]);
    assert_eq!(
        names("v2/nginx/manifests/1", "https://quay.io"),
        ["nginx@1"]
    );
    assert!(names("v2/nginx/blobs/sha256:aa", hub).is_empty());
}
