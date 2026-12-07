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

