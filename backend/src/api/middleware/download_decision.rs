//! Decide proxy downloads after format-specific quarantine and scanning.

use super::oci_errors::{is_oci_v2_path, oci_denied_response};
use axum::http::StatusCode;
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sqlx::PgPool;

use crate::services::download_decision_service;

/// Successful proxy responses are held until every external decision allows.
pub async fn download_decision_middleware(
    State(db): State<PgPool>,
    request: Request,
    next: Next,
) -> Response {
    if !download_decision_service::enabled() {
        return next.run(request).await;
    }
    download_decision_service::with_decision_budget(async move {
        let is_oci = is_oci_v2_path(request.uri().path());
        let ((response, pending), records) = download_decision_service::with_record_scope(
            download_decision_service::with_proxy_scope(
                crate::util::request_context::with_principal_scope(None, next.run(request)),
            ),
        )
        .await;
        if response.status().is_success() || response.status().is_redirection() {
            if let Err(error) = download_decision_service::enforce_pending_proxy(&db, pending).await
            {
                return if is_oci {
                    oci_denied_response(StatusCode::FORBIDDEN, "DENIED", &error.to_string())
                } else {
                    error.into_response()
                };
            }
            if !records.is_empty() {
                let db = db.clone();
                tokio::spawn(async move {
                    for record in records {
                        record.record(&db).await;
                    }
                });
            }
        }
        response
    })
    .await
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DownloadDecisionConfig;
    use axum::{body::Body, http::StatusCode, routing::get, Router};
    use tower::ServiceExt;
    use wiremock::MockServer;

    #[tokio::test]
    async fn quarantine_and_scan_refusals_skip_pending_external_decisions() {
        let endpoint = MockServer::start().await;
        download_decision_service::initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&endpoint.uri()).unwrap()),
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://127.0.0.1:1/unused")
            .unwrap();
        let app = Router::new()
            .route(
                "/quarantined",
                get(|| async {
                    download_decision_service::note_proxy_download(
                        "npm-remote",
                        "lodash/-/lodash-4.17.21.tgz",
                    );
                    StatusCode::CONFLICT
                }),
            )
            .route(
                "/scan-blocked",
                get(|| async {
                    download_decision_service::note_proxy_download(
                        "npm-remote",
                        "lodash/-/lodash-4.17.21.tgz",
                    );
                    StatusCode::FORBIDDEN
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                db,
                download_decision_middleware,
            ));
        for (path, expected) in [
            ("/quarantined", StatusCode::CONFLICT),
            ("/scan-blocked", StatusCode::FORBIDDEN),
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        assert!(endpoint.received_requests().await.unwrap().is_empty());
    }
}

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module buffers bounded fixture and error bodies only.
mod router_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::routes::create_router;
    use crate::config::DownloadDecisionConfig;
    use axum::{
        body::{to_bytes, Body},
        http::{Method, StatusCode},
    };
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn endpoint() -> MockServer {
        let endpoint = MockServer::start().await;
        download_decision_service::initialize(&DownloadDecisionConfig {
            url: Some(url::Url::parse(&endpoint.uri()).unwrap()),
            cache_ttl_seconds: 0,
            ..DownloadDecisionConfig::default()
        })
        .unwrap();
        endpoint
    }

    async fn answer(endpoint: &MockServer, decision: &str) {
        endpoint.reset().await;
        Mock::given(wiremock::matchers::method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "decision": decision, "reason": "request an exception at https://policy.example.com/x"
            })))
            .mount(endpoint).await;
    }

    async fn bearer(fx: &tdh::Fixture) -> String {
        sqlx::query("UPDATE users SET password_changed_at = NOW() - INTERVAL '60 seconds', privileges_changed_at = NOW() - INTERVAL '60 seconds' WHERE id = $1")
            .bind(fx.user_id).execute(&fx.pool).await.unwrap();
        tdh::bearer_for(&fx.state, fx.user_id).await
    }

    async fn read_only(fx: &tdh::Fixture) {
        sqlx::query("DELETE FROM role_assignments WHERE user_id = $1 AND repository_id = $2")
            .bind(fx.user_id)
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        tdh::grant_repo_role(&fx.pool, fx.repo_id, fx.user_id, "reader").await;
    }

    async fn call(
        app: axum::Router,
        method: Method,
        uri: &str,
        bearer: &str,
    ) -> (StatusCode, Bytes) {
        let response = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 16384).await.unwrap();
        (status, body)
    }

    fn assert_payloads(
        requests: &[wiremock::Request],
        fx: &tdh::Fixture,
        path: &str,
        sha256: &str,
    ) {
        assert_eq!(
            requests.len(),
            2,
            "both GET and HEAD must reach the endpoint"
        );
        for request in requests {
            let payload: serde_json::Value = request.body_json().unwrap();
            assert_eq!(payload["repository"], fx.repo_key);
            assert_eq!(payload["path"], path);
            assert_eq!(payload["sha256"], sha256);
            assert_eq!(payload["user"]["id"], fx.user_id.to_string());
            assert_eq!(payload["user"]["username"], fx.username);
        }
    }

    #[tokio::test]
    async fn router_cached_proxy_get_and_head_enforce_decisions_and_count_only_allowed_gets() {
        let Some(fx) = tdh::Fixture::setup("remote", "generic").await else {
            return;
        };
        let endpoint = endpoint().await;
        let (state, cache) = tdh::rewire_remote_proxy(&fx, "https://packages.example.com").await;
        let body = Bytes::from_static(b"cached package");
        let checksum = format!("{:x}", Sha256::digest(&body));
        let path = "package.bin";
        let prefix = format!("proxy-cache/{}/{path}", fx.repo_key);
        let storage_key = format!("{prefix}/__content__");
        let metadata_key = format!("{prefix}/__cache_meta__.json");
        let metadata = crate::services::proxy_service::CacheMetadata {
            cached_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            upstream_etag: None,
            storage_etag: None,
            last_modified: None,
            negative_cached_until: None,
            quarantine_until: None,
            content_type: Some("application/octet-stream".into()),
            content_encoding: None,
            upstream_commit_sha: None,
            size_bytes: body.len() as i64,
            checksum_sha256: checksum.clone(),
        };
        let dir = cache.path().join(&prefix);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(cache.path().join(&storage_key), &body).unwrap();
        std::fs::write(
            cache.path().join(&metadata_key),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();
        sqlx::query("INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, metadata_key, size_bytes, checksum_sha256) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(fx.repo_id).bind(path).bind(&storage_key).bind(&metadata_key).bind(body.len() as i64).bind(&checksum)
            .execute(&fx.pool).await.unwrap();
        let token = bearer(&fx).await;
        let app = create_router(state);
        let uri = format!("/general/{}/{path}", fx.repo_key);
        for (decision, expected, count) in [
            ("deny", StatusCode::FORBIDDEN, 0),
            ("allow", StatusCode::OK, 1),
        ] {
            answer(&endpoint, decision).await;
            for method in [Method::GET, Method::HEAD] {
                let (status, bytes) = call(app.clone(), method.clone(), &uri, &token).await;
                assert_eq!(
                    status,
                    expected,
                    "{method}: {}",
                    String::from_utf8_lossy(&bytes)
                );
                if method == Method::GET && expected == StatusCode::OK {
                    assert_eq!(bytes, body);
                }
            }
            assert_payloads(
                &endpoint.received_requests().await.unwrap(),
                &fx,
                path,
                &checksum,
            );
            assert_eq!(
                tdh::proxy_downloads_recorded_eventually(&fx.pool, fx.repo_id, path, count).await,
                count
            );
        }
        fx.teardown().await;
    }

    async fn seed_blob(fx: &tdh::Fixture) -> (String, String) {
        let body = Bytes::from_static(b"stored layer");
        let sha256 = format!("{:x}", Sha256::digest(&body));
        let digest = format!("sha256:{sha256}");
        let key = format!("oci/blobs/{sha256}");
        let storage = fx
            .state
            .storage_for_repo(&crate::storage::StorageLocation {
                backend: "filesystem".into(),
                path: fx.storage_dir.to_string_lossy().into_owned(),
            })
            .unwrap();
        storage.put(&key, body.clone()).await.unwrap();
        sqlx::query("INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) VALUES ($1, $2, $3, $4)")
            .bind(fx.repo_id).bind(&digest).bind(body.len() as i64).bind(key).execute(&fx.pool).await.unwrap();
        crate::services::oci_image_scope::link_blob(&fx.pool, fx.repo_id, "team/a", &digest)
            .await
            .unwrap();
        (digest, sha256)
    }

    #[tokio::test]
    async fn router_stored_oci_blob_get_and_read_only_head_enforce_decisions_with_oci_errors() {
        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let endpoint = endpoint().await;
        read_only(&fx).await;
        let (digest, sha256) = seed_blob(&fx).await;
        let token = bearer(&fx).await;
        let app = create_router(fx.state.clone());
        let uri = format!("/v2/{}/team/a/blobs/{digest}", fx.repo_key);
        for (decision, expected) in [("deny", StatusCode::FORBIDDEN), ("allow", StatusCode::OK)] {
            answer(&endpoint, decision).await;
            for method in [Method::GET, Method::HEAD] {
                let (status, bytes) = call(app.clone(), method.clone(), &uri, &token).await;
                assert_eq!(
                    status,
                    expected,
                    "{method}: {}",
                    String::from_utf8_lossy(&bytes)
                );
                if method == Method::GET && expected == StatusCode::FORBIDDEN {
                    let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(error["errors"][0]["code"], "DENIED");
                    assert!(error["errors"][0]["message"]
                        .as_str()
                        .unwrap()
                        .contains("https://policy.example.com/x"));
                }
            }
            assert_payloads(
                &endpoint.received_requests().await.unwrap(),
                &fx,
                &format!("v2/team/a/blobs/{digest}"),
                &sha256,
            );
        }
        endpoint.reset().await;
        Mock::given(wiremock::matchers::method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&endpoint)
            .await;
        let (status, bytes) = call(app, Method::GET, &uri, &token).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(error["errors"][0]["code"], "DENIED");
        assert!(error["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("decision service unavailable"));
        fx.teardown().await;
    }

    #[tokio::test]
    async fn router_push_capable_blob_head_is_exempt_but_get_remains_denied() {
        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let endpoint = endpoint().await;
        answer(&endpoint, "deny").await;
        let (digest, _) = seed_blob(&fx).await;
        let token = bearer(&fx).await;
        let app = create_router(fx.state.clone());
        let uri = format!("/v2/{}/team/a/blobs/{digest}", fx.repo_key);
        assert_eq!(
            call(app.clone(), Method::HEAD, &uri, &token).await.0,
            StatusCode::OK
        );
        assert!(endpoint.received_requests().await.unwrap().is_empty());
        assert_eq!(
            call(app, Method::GET, &uri, &token).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(endpoint.received_requests().await.unwrap().len(), 1);
        fx.teardown().await;
    }
}
