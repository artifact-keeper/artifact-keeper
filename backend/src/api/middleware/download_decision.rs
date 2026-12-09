//! Decide proxy downloads after format-specific quarantine and scanning.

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
    let (response, pending) = download_decision_service::with_proxy_scope(
        crate::util::request_context::with_principal_scope(None, next.run(request)),
    )
    .await;
    if response.status().is_success() || response.status().is_redirection() {
        if let Err(error) = download_decision_service::enforce_pending_proxy(&db, pending).await {
            return error.into_response();
        }
    }
    response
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
