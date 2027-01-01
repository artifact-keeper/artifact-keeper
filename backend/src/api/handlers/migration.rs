//! Migration API handlers for Artifactory to Artifact Keeper migration.
//!
//! Provides endpoints for:
//! - Source connection management (CRUD, test)
//! - Migration job management (create, start, pause, resume, cancel)
//! - Progress streaming (SSE)
//! - Assessment and reporting

use axum::{
    extract::{DefaultBodyLimit, Extension, Path, Query, State},
    http::StatusCode,
    response::{sse::Event, IntoResponse, Sse},
    routing::{get, post},
    Json, Router,
};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::convert::Infallible;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::migration::{
    is_terminal_status, reported_progress_percent, MigrationConfig, MigrationIdentityAssessment,
    MigrationIdentityAssessments, ReportSummary,
};
use crate::services::artifactory_client::{
    ArtifactoryAuth, ArtifactoryClient, ArtifactoryClientConfig,
};
use crate::services::cluster_work::WorkerIdentity;
use crate::services::migration_credentials::{credentials_key, MigrationKeys};
use crate::services::migration_service::{MigrationService, JOB_CLAIM_TTL_SECS, WORKER_LOST};
use crate::services::migration_worker::{ConflictResolution, MigrationWorker, WorkerConfig};
use crate::services::nexus_client::{NexusAuth, NexusClient, NexusClientConfig};
use crate::services::proxy_service::redact_url_for_diagnostics;
use crate::services::source_registry::SourceRegistry;

use crate::api::validation::validate_outbound_url;

/// Request-body limit of `POST /` (create a migration job). Its
/// `MigrationConfig` lists repositories to include and exclude and a
/// source-to-target name mapping, so a job over tens of thousands of
/// repositories can pass the 1 MiB control-route default. The nest is
/// admin-only and `admin_middleware` answers everyone else before the body is
/// read.
pub(crate) const CREATE_MIGRATION_BODY_LIMIT_BYTES: usize = 64 * 1024 * 1024;

/// Create the migration router
pub fn router() -> Router<SharedState> {
    Router::new()
        // Source connections
        .route(
            "/connections",
            get(list_connections).post(create_connection),
        )
        .route(
            "/connections/:id",
            get(get_connection).delete(delete_connection),
        )
        .route("/connections/:id/test", post(test_connection))
        .route(
            "/connections/:id/repositories",
            get(list_source_repositories),
        )
        // Migration jobs
        .route(
            "/",
            get(list_migrations)
                .post(create_migration)
                .layer(DefaultBodyLimit::max(CREATE_MIGRATION_BODY_LIMIT_BYTES)),
        )
        .route("/:id", get(get_migration).delete(delete_migration))
        .route("/:id/start", post(start_migration))
        .route("/:id/pause", post(pause_migration))
        .route("/:id/resume", post(resume_migration))
        .route("/:id/cancel", post(cancel_migration))
        .route("/:id/stream", get(stream_migration_progress))
        .route("/:id/items", get(list_migration_items))
        .route("/:id/report", get(get_migration_report))
        // Assessment
        .route("/:id/assess", post(run_assessment))
        .route("/:id/assessment", get(get_assessment))
}

// ============ Database Row Types ============

/// Column list selected into [`MigrationJobRow`]. Centralised so the many
/// `SELECT ... FROM migration_jobs` / `... RETURNING ...` statements stay in
/// lock-step with the struct (and so the identical column list is not
/// copy-pasted across every handler).
const MIGRATION_JOB_COLUMNS: &str =
    "id, source_connection_id, status, job_type, config, total_items, completed_items, \
     failed_items, skipped_items, total_bytes, transferred_bytes, started_at, \
     finished_at, created_at, created_by, error_summary";

/// Column list selected into [`SourceConnectionRow`]. Centralised for the same
/// reason as [`MIGRATION_JOB_COLUMNS`].
const SOURCE_CONNECTION_COLUMNS: &str =
    "id, name, url, auth_type, credentials_enc, source_type, created_at, created_by, verified_at";

#[derive(Debug, FromRow, ToSchema)]
pub struct SourceConnectionRow {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub auth_type: String,
    pub credentials_enc: Vec<u8>,
    pub source_type: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub created_by: Option<Uuid>,
    pub verified_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, FromRow, ToSchema)]
pub struct MigrationJobRow {
    pub id: Uuid,
    pub source_connection_id: Uuid,
    pub status: String,
    pub job_type: String,
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
    pub total_items: i32,
    pub completed_items: i32,
    pub failed_items: i32,
    pub skipped_items: i32,
    pub total_bytes: i64,
    pub transferred_bytes: i64,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub created_by: Option<Uuid>,
    pub error_summary: Option<String>,
}

#[derive(Debug, FromRow, ToSchema)]
pub struct MigrationItemRow {
    pub id: Uuid,
    pub job_id: Uuid,
    pub item_type: String,
    pub source_path: String,
    pub target_path: Option<String>,
    pub status: String,
    pub size_bytes: i64,
    pub checksum_source: Option<String>,
    pub checksum_target: Option<String>,
    #[schema(value_type = Object)]
    pub metadata: Option<serde_json::Value>,
    pub error_message: Option<String>,
    pub retry_count: i32,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, FromRow, ToSchema)]
pub struct MigrationReportRow {
    pub id: Uuid,
    pub job_id: Uuid,
    pub generated_at: chrono::DateTime<chrono::Utc>,
    #[schema(value_type = Object)]
    pub summary: serde_json::Value,
    #[schema(value_type = Object)]
    pub warnings: serde_json::Value,
    #[schema(value_type = Object)]
    pub errors: serde_json::Value,
    #[schema(value_type = Object)]
    pub recommendations: serde_json::Value,
}

// ============ Request/Response DTOs ============

/// Auth-type values accepted by the `source_connections.auth_type` column,
/// per the `source_connections_auth_type_check` CHECK constraint in migration
/// `020_migration_tables.sql`.
const ALLOWED_CONNECTION_AUTH_TYPES: [&str; 2] = ["api_token", "basic_auth"];

/// Reject any `auth_type` the database CHECK constraint would refuse, mapping
/// it to a clear HTTP 400 (`AppError::Validation`) instead of letting the
/// constraint violation surface as an opaque 500 DATABASE_ERROR.
fn validate_connection_auth_type(auth_type: &str) -> Result<()> {
    if ALLOWED_CONNECTION_AUTH_TYPES.contains(&auth_type) {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "invalid auth_type '{}'; must be one of: {}",
            auth_type,
            ALLOWED_CONNECTION_AUTH_TYPES.join(", ")
        )))
    }
}

/// Nexus has no API-key auth, a Nexus user token is a name code and pass code
/// pair sent as Basic credentials
const NEXUS_BASIC_AUTH_ONLY: &str = "Nexus source connections support auth_type basic_auth only, \
     enter a Nexus user token as its name code (username) and pass code (password)";

/// Reject an `auth_type` the source client cannot use, so a Nexus connection
/// never stores a token that would be dropped for empty Basic credentials
fn validate_connection_source_auth(source_type: &str, auth_type: &str) -> Result<()> {
    if source_type == "nexus" && auth_type != "basic_auth" {
        return Err(AppError::Validation(NEXUS_BASIC_AUTH_ONLY.into()));
    }
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateConnectionRequest {
    pub name: String,
    pub url: String,
    pub auth_type: String,
    pub credentials: ConnectionCredentials,
    /// Source registry type: "artifactory" (default) or "nexus"
    pub source_type: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
pub struct ConnectionCredentials {
    pub token: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionResponse {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub auth_type: String,
    pub source_type: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub verified_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The key the stored credentials are encrypted with: `current`, `older`
    /// (still readable, moved at the next start), `built_in` (the public key of
    /// earlier releases), `unreadable` or `unknown`.
    pub credentials_key: String,
}

impl From<SourceConnectionRow> for ConnectionResponse {
    fn from(row: SourceConnectionRow) -> Self {
        Self {
            credentials_key: credentials_key(&row.credentials_enc).to_string(),
            id: row.id,
            name: row.name,
            url: row.url,
            auth_type: row.auth_type,
            source_type: row.source_type,
            created_at: row.created_at,
            verified_at: row.verified_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConnectionTestResult {
    pub success: bool,
    pub message: String,
    pub artifactory_version: Option<String>,
    pub license_type: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SourceRepository {
    pub key: String,
    #[serde(rename = "type")]
    pub repo_type: String,
    pub package_type: String,
    pub url: String,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateMigrationRequest {
    pub source_connection_id: Uuid,
    pub job_type: Option<String>,
    pub config: MigrationConfig,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListMigrationsQuery {
    pub status: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListItemsQuery {
    pub status: Option<String>,
    pub item_type: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ReportQuery {
    pub format: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ListResponse<T> {
    pub items: Vec<T>,
    pub pagination: Option<MigrationPaginationInfo>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MigrationPaginationInfo {
    pub page: i64,
    pub per_page: i64,
    pub total: i64,
    pub total_pages: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MigrationJobResponse {
    pub id: Uuid,
    pub source_connection_id: Uuid,
    pub status: String,
    pub job_type: String,
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
    pub total_items: i32,
    pub completed_items: i32,
    pub failed_items: i32,
    pub skipped_items: i32,
    pub total_bytes: i64,
    pub transferred_bytes: i64,
    pub progress_percent: f64,
    pub estimated_time_remaining: Option<i64>,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub error_summary: Option<String>,
}

impl From<MigrationJobRow> for MigrationJobResponse {
    fn from(row: MigrationJobRow) -> Self {
        let progress = reported_progress_percent(
            &row.status,
            row.total_items,
            row.completed_items,
            row.failed_items,
            row.skipped_items,
        );

        Self {
            id: row.id,
            source_connection_id: row.source_connection_id,
            status: row.status,
            job_type: row.job_type,
            config: row.config,
            total_items: row.total_items,
            completed_items: row.completed_items,
            failed_items: row.failed_items,
            skipped_items: row.skipped_items,
            total_bytes: row.total_bytes,
            transferred_bytes: row.transferred_bytes,
            progress_percent: progress,
            estimated_time_remaining: None, // TODO: Calculate
            started_at: row.started_at,
            finished_at: row.finished_at,
            created_at: row.created_at,
            error_summary: row.error_summary,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MigrationItemResponse {
    pub id: Uuid,
    pub job_id: Uuid,
    pub item_type: String,
    pub source_path: String,
    pub target_path: Option<String>,
    pub status: String,
    pub size_bytes: i64,
    pub checksum_source: Option<String>,
    pub checksum_target: Option<String>,
    pub error_message: Option<String>,
    pub retry_count: i32,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<MigrationItemRow> for MigrationItemResponse {
    fn from(row: MigrationItemRow) -> Self {
        Self {
            id: row.id,
            job_id: row.job_id,
            item_type: row.item_type,
            source_path: row.source_path,
            target_path: row.target_path,
            status: row.status,
            size_bytes: row.size_bytes,
            checksum_source: row.checksum_source,
            checksum_target: row.checksum_target,
            error_message: row.error_message,
            retry_count: row.retry_count,
            started_at: row.started_at,
            completed_at: row.completed_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MigrationReportResponse {
    pub id: Uuid,
    pub job_id: Uuid,
    pub generated_at: chrono::DateTime<chrono::Utc>,
    #[schema(value_type = ReportSummary)]
    pub summary: serde_json::Value,
    #[schema(value_type = Object)]
    pub warnings: serde_json::Value,
    #[schema(value_type = Object)]
    pub errors: serde_json::Value,
    #[schema(value_type = Object)]
    pub recommendations: serde_json::Value,
}

impl From<MigrationReportRow> for MigrationReportResponse {
    fn from(row: MigrationReportRow) -> Self {
        Self {
            id: row.id,
            job_id: row.job_id,
            generated_at: row.generated_at,
            summary: row.summary,
            warnings: row.warnings,
            errors: row.errors,
            recommendations: row.recommendations,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AssessmentResult {
    pub job_id: Uuid,
    pub status: String,
    pub repositories: Vec<RepositoryAssessment>,
    /// Compatibility count. Use identity_phases.users.source_count for a verified count.
    pub users_count: i64,
    /// Compatibility count. Use identity_phases.groups.source_count for a verified count.
    pub groups_count: i64,
    /// Compatibility count. Use identity_phases.permissions.source_count for a verified count.
    pub permissions_count: i64,
    #[schema(value_type = std::collections::BTreeMap<String, MigrationIdentityAssessment>)]
    pub identity_phases: MigrationIdentityAssessments,
    /// Exact only when `total_artifacts_exact`; otherwise a lower bound (#3928).
    pub total_artifacts: i64,
    /// Whether every repository was counted exactly.
    pub total_artifacts_exact: bool,
    pub total_size_bytes: i64,
    pub estimated_duration_seconds: i64,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryAssessment {
    pub key: String,
    #[serde(rename = "type")]
    pub repo_type: String,
    pub package_type: String,
    /// Exact only when `artifact_count_exact`; otherwise a lower bound (#3928).
    pub artifact_count: i64,
    /// Whether `artifact_count` is the repository's real size.
    pub artifact_count_exact: bool,
    pub total_size_bytes: i64,
    pub compatibility: String,
    pub warnings: Vec<String>,
}

// ============ Ownership Scoping ============
//
// The migration router is mounted under `auth_middleware`, so every request
// here is authenticated, but until now the handlers queried
// `source_connections` / `migration_jobs` by primary key only — any
// authenticated user could read or mutate any other user's (or tenant's) rows
// (BOLA). We scope every access to the calling user via the `created_by`
// columns that already exist on both tables (migration `020_migration_tables`),
// mirroring the per-user ownership model used by `repo_tokens.rs` (#1974) and
// `service_accounts.rs`: admins retain full cross-user visibility/control.
//
// Pre-fix rows have `created_by = NULL` (creation never stamped it); those are
// owned by nobody and therefore invisible/untouchable to non-admins
// (fail-closed). Admins can see and clean them up. Denials use
// `AppError::NotFound` (there is no `Forbidden` variant; this matches the
// `repo_tokens` idiom and avoids disclosing other tenants' resource existence).

/// Whether `auth` may access a row created by `created_by`.
///
/// Admins may access any row. A non-admin may access only rows they created;
/// rows with `created_by = NULL` (predating ownership stamping) are owned by
/// nobody and are therefore inaccessible to non-admins.
fn caller_owns(auth: &AuthExtension, created_by: Option<Uuid>) -> bool {
    auth.is_admin || created_by == Some(auth.user_id)
}

/// Load a source connection by id, enforcing per-user ownership.
///
/// Returns `AppError::NotFound` both when the row does not exist and when it
/// exists but the caller does not own it (and is not an admin), so cross-owner
/// probing cannot distinguish "missing" from "not yours".
async fn load_connection_owned(
    state: &SharedState,
    auth: &AuthExtension,
    id: Uuid,
) -> Result<SourceConnectionRow> {
    let connection: SourceConnectionRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {SOURCE_CONNECTION_COLUMNS} FROM source_connections WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound("Source connection not found".into()))?;

    if !caller_owns(auth, connection.created_by) {
        return Err(AppError::NotFound("Source connection not found".into()));
    }
    Ok(connection)
}

/// Load a migration job by id, enforcing per-user ownership.
///
/// Returns `AppError::NotFound` when the row is missing or owned by another
/// user (non-admin caller). Used to gate the job sub-resources
/// (items/report/assessment/stream) on the parent job's owner.
async fn load_job_owned(
    state: &SharedState,
    auth: &AuthExtension,
    id: Uuid,
) -> Result<MigrationJobRow> {
    let job: MigrationJobRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {MIGRATION_JOB_COLUMNS} FROM migration_jobs WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound("Migration job not found".into()))?;

    if !caller_owns(auth, job.created_by) {
        return Err(AppError::NotFound("Migration job not found".into()));
    }
    Ok(job)
}

/// Claims a job row for this replica's worker, `$2` owner, `$3` token, `$4`
/// TTL seconds.
const CLAIM_JOB_SET: &str =
    "claimed_by = $2, claim_token = $3, claim_expires_at = NOW() + make_interval(secs => $4)";

/// Extends a worker's claim on its job row while the row is still its own.
const RENEW_JOB_CLAIM_SQL: &str = "UPDATE migration_jobs \
     SET claim_expires_at = NOW() + make_interval(secs => $3) \
     WHERE id = $1 AND claim_token = $2 AND status = 'running'";

/// Build the [`WorkerConfig`] for `job` from its `config` JSON and spawn a
/// background [`MigrationWorker`] to run (or resume) it. Shared by
/// `start_migration` and `resume_migration`, which previously duplicated this
/// entire spawn block verbatim apart from the worker entrypoint. On worker
/// error the job is marked `failed` with the error summary (best-effort).
///
/// The handler moved the row to `running` under `claim_token`. The worker
/// renews that claim while it runs, so the janitor can tell a job whose
/// replica died from one that is still running (#6253). `cancel_token` is a
/// child of the process shutdown token: a shutdown pauses the job instead.
fn spawn_migration_worker(
    state: &SharedState,
    job: &MigrationJobRow,
    client: Arc<dyn SourceRegistry>,
    cancel_token: CancellationToken,
    claim_token: Uuid,
    resume: bool,
) {
    let config: MigrationConfig = serde_json::from_value(job.config.clone()).unwrap_or_default();
    let conflict_resolution = ConflictResolution::from_str(&config.conflict_resolution);

    let worker_config = WorkerConfig {
        concurrency: config.concurrent_transfers.max(1) as usize,
        throttle_delay_ms: config.throttle_delay_ms.max(0) as u64,
        dry_run: config.dry_run,
        // Honor the user's `verify_checksums` preference from MigrationConfig
        // so the documented API flag actually disables verification
        // (issue #856).
        verify_checksums: config.verify_checksums,
        import_source_timestamps: config.import_source_timestamps,
        // Spill streamed artifact bodies onto the durable STORAGE_PATH volume
        // rather than the pod's ephemeral `/tmp` (issue #1608).
        staging_path: state.config.storage_path.clone(),
        ..Default::default()
    };

    let db = state.db.clone();
    let storage_registry = state.storage_registry.clone();
    let search_service = state.search_service.clone();
    let event_bus = state.event_bus.clone();
    let index_cache = state.index_cache.clone();
    let scanner = state.scanner_service.clone();
    let fail_db = state.db.clone();
    let shutdown_token = state.shutdown_token.clone();
    let job_id = job.id;
    tokio::spawn(async move {
        // The loss token fires when a renewal finds the row no longer ours:
        // it left `running`, or the janitor or another worker took the claim.
        let (_renewal, claim_lost) = crate::services::cluster_work::spawn_row_claim_renewal(
            db.clone(),
            format!("migration job {job_id}"),
            RENEW_JOB_CLAIM_SQL,
            job_id,
            claim_token,
            JOB_CLAIM_TTL_SECS,
        );
        // Stop the worker as soon as its claim is lost, rather than at its
        // next status check, so it cannot keep migrating alongside the worker
        // that resumed the job (#6305).
        let stop_on_loss = {
            let claim_lost = claim_lost.clone();
            let cancel_token = cancel_token.clone();
            tokio::spawn(async move {
                claim_lost.cancelled().await;
                cancel_token.cancel();
            })
        };
        let worker = MigrationWorker::new(db, storage_registry, worker_config, cancel_token)
            .with_search_service(search_service)
            .with_event_bus(Some(event_bus))
            .with_index_cache(Some(index_cache))
            .with_scanner(scanner)
            .with_shutdown_token(shutdown_token.clone())
            .with_claim_lost_token(claim_lost.clone())
            .with_claim_token(Some(claim_token));
        let outcome = if resume {
            worker
                .resume_job(job_id, client, conflict_resolution, None)
                .await
        } else {
            worker
                .process_job(job_id, client, conflict_resolution, None)
                .await
        };
        stop_on_loss.abort();
        if outcome.is_err() && claim_lost.is_cancelled() {
            // The row is no longer this worker's: leave its status alone.
            tracing::warn!(job_id = %job_id, "Migration worker stopped after losing its claim on the job");
        } else if outcome.is_err() && shutdown_token.is_cancelled() {
            tracing::info!(job_id = %job_id, "Migration paused, the backend is shutting down");
            let _ = MigrationService::new(fail_db)
                .with_claim_token(Some(claim_token))
                .pause_running_job(job_id)
                .await;
        } else if let Err(e) = outcome {
            let phase = if resume { "resume" } else { "worker" };
            tracing::error!(job_id = %job_id, error = %e, "Migration {phase} failed");
            let _ = sqlx::query(
                "UPDATE migration_jobs SET status = 'failed', finished_at = NOW(), error_summary = $2 \
                 WHERE id = $1 AND claim_token = $3"
            )
            .bind(job_id)
            .bind(e.to_string())
            .bind(claim_token)
            .execute(&fail_db)
            .await;
        }
    });
}

// ============ Handler Implementations ============

/// List all source connections for the current user
#[utoipa::path(
    get,
    path = "/connections",
    context_path = "/api/v1/migrations",
    tag = "migration",
    responses(
        (status = 200, description = "List of source connections", body = Vec<ConnectionResponse>),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn list_connections(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<ListResponse<ConnectionResponse>>> {
    // Check if table exists
    let table_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_name = 'source_connections')",
    )
    .fetch_one(&state.db)
    .await
    .unwrap_or(false);

    if !table_exists {
        return Ok(Json(ListResponse {
            items: vec![],
            pagination: None,
        }));
    }

    // Non-admins see only the connections they created; admins see all.
    let connections: Vec<SourceConnectionRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {SOURCE_CONNECTION_COLUMNS} FROM source_connections \
         WHERE ($1 OR created_by = $2) ORDER BY created_at DESC"
    )))
    .bind(auth.is_admin)
    .bind(auth.user_id)
    .fetch_all(&state.db)
    .await?;

    let items: Vec<ConnectionResponse> = connections.into_iter().map(Into::into).collect();

    Ok(Json(ListResponse {
        items,
        pagination: None,
    }))
}

/// Create a new source connection
#[utoipa::path(
    post,
    path = "/connections",
    context_path = "/api/v1/migrations",
    tag = "migration",
    request_body = CreateConnectionRequest,
    responses(
        (status = 201, description = "Connection created successfully", body = ConnectionResponse),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn create_connection(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<CreateConnectionRequest>,
) -> Result<(StatusCode, Json<ConnectionResponse>)> {
    // The clients append paths to the base URL, so a trailing slash became `//` and a 404
    let url = req.url.trim().trim_end_matches('/');
    // Validate URL to prevent SSRF when migration fetches from this source
    validate_outbound_url(url, "Migration source URL")?;

    // Validate auth_type against the values permitted by the
    // `source_connections_auth_type_check` CHECK constraint (migration
    // 020_migration_tables.sql). Without this, any other string reached the
    // INSERT and surfaced the constraint violation as an opaque HTTP 500
    // DATABASE_ERROR instead of a clear 400.
    validate_connection_auth_type(&req.auth_type)?;
    let source_type = req.source_type.as_deref().unwrap_or("artifactory");
    validate_connection_source_auth(source_type, &req.auth_type)?;

    // Encrypt credentials before storing
    let credentials_json = serde_json::to_string(&req.credentials)?;
    let credentials_enc = MigrationKeys::from_env()
        .and_then(|keys| keys.encrypt(&credentials_json))
        .map_err(AppError::Config)?;

    // Stamp `created_by` with the calling user so ownership is recorded and the
    // owner-scoped reads/writes below can match. Without this the column stayed
    // NULL and any owner filter would be useless.
    let connection: SourceConnectionRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING {SOURCE_CONNECTION_COLUMNS}"
    )))
    .bind(&req.name)
    .bind(url)
    .bind(&req.auth_type)
    .bind(&credentials_enc)
    .bind(source_type)
    .bind(auth.user_id)
    .fetch_one(&state.db)
    .await?;

    Ok((StatusCode::CREATED, Json(connection.into())))
}

/// Get a specific source connection
#[utoipa::path(
    get,
    path = "/connections/{id}",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Connection ID")
    ),
    responses(
        (status = 200, description = "Connection details", body = ConnectionResponse),
        (status = 404, description = "Connection not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn get_connection(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<ConnectionResponse>> {
    let connection = load_connection_owned(&state, &auth, id).await?;
    Ok(Json(connection.into()))
}

/// Delete a source connection
#[utoipa::path(
    delete,
    path = "/connections/{id}",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Connection ID")
    ),
    responses(
        (status = 204, description = "Connection deleted successfully"),
        (status = 404, description = "Connection not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn delete_connection(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    // Enforce ownership before touching anything: a non-owner (non-admin) must
    // get the same 404 as a missing connection, and must not trigger the
    // cascade delete below. This also makes a repeat delete return 404.
    load_connection_owned(&state, &auth, id).await?;

    // A connection is the parent resource for its migration jobs. The
    // migration_jobs.source_connection_id FK has no ON DELETE clause (it
    // defaults to NO ACTION), so a raw DELETE on a connection that still has
    // jobs surfaced a bare Postgres FK-violation as HTTP 500. Cascade the
    // delete explicitly inside a transaction: remove the dependent jobs first
    // (migration_items and migration_reports already CASCADE off migration_jobs),
    // then the connection. This makes connection deletion idempotent and a
    // second DELETE correctly returns 404 instead of repeating the 500.
    let mut tx = state.db.begin().await?;

    sqlx::query("DELETE FROM migration_jobs WHERE source_connection_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    let result = sqlx::query("DELETE FROM source_connections WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;

    if result.rows_affected() == 0 {
        // Nothing was deleted: the connection did not exist. Roll the
        // transaction back (the job-delete above was a no-op anyway) and
        // report 404 so a repeat delete is distinguishable from a server error.
        tx.rollback().await?;
        return Err(AppError::NotFound("Source connection not found".into()));
    }

    tx.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Test a source connection
#[utoipa::path(
    post,
    path = "/connections/{id}/test",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Connection ID")
    ),
    responses(
        (status = 200, description = "Connection test result", body = ConnectionTestResult),
        (status = 404, description = "Connection not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn test_connection(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<ConnectionTestResult>> {
    let connection = load_connection_owned(&state, &auth, id).await?;
    let source = match connection.source_type.as_str() {
        "nexus" => "Nexus",
        _ => "Artifactory",
    };
    let url = redact_url_for_diagnostics(&connection.url)
        .trim_end_matches('/')
        .to_string();

    // Create source registry client
    let client = match create_source_client(&connection, None) {
        Ok(c) => c,
        Err(e) => {
            return Ok(Json(ConnectionTestResult {
                success: false,
                message: format!("Failed to create client for {source}: {e}"),
                artifactory_version: None,
                license_type: None,
            }));
        }
    };

    // Test the connection by pinging and getting version
    let ping_result = client.ping().await;

    let result = match ping_result {
        Ok(true) => {
            // Try to get version info
            match client.get_version().await {
                Ok(version_info) => ConnectionTestResult {
                    success: true,
                    message: "Connection successful".into(),
                    artifactory_version: Some(version_info.version),
                    license_type: version_info.license,
                },
                Err(_) => ConnectionTestResult {
                    success: true,
                    message: "Connection successful (version info unavailable)".into(),
                    artifactory_version: None,
                    license_type: None,
                },
            }
        }
        Ok(false) => ConnectionTestResult {
            success: false,
            message: format!("{source} ping to {url} returned an unsuccessful response"),
            artifactory_version: None,
            license_type: None,
        },
        Err(e) => ConnectionTestResult {
            success: false,
            message: format!("{source} connection to {url} failed: {e}"),
            artifactory_version: None,
            license_type: None,
        },
    };

    // Update verified_at if successful
    if result.success {
        let _ = sqlx::query("UPDATE source_connections SET verified_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(&state.db)
            .await;
    }

    Ok(Json(result))
}

/// Create the appropriate source registry client based on connection type
///
/// `cancel` is the token of the job this client will serve, when there is one:
/// the Nexus client waits on it during a retry backoff so a cancel does not
/// have to outlast a 30 s sleep. Callers with no job behind them pass `None`.
fn create_source_client(
    connection: &SourceConnectionRow,
    cancel: Option<&CancellationToken>,
) -> std::result::Result<Arc<dyn SourceRegistry>, String> {
    match connection.source_type.as_str() {
        "nexus" => {
            let (username, password) = match connection.auth_type.as_str() {
                "basic_auth" => basic_auth_credentials(connection_credentials(connection)?)?,
                // rows stored before create_connection refused this pair
                "api_token" => return Err(NEXUS_BASIC_AUTH_ONLY.to_string()),
                other => return Err(format!("Unknown auth type: {}", other)),
            };
            let config = NexusClientConfig {
                base_url: connection.url.clone(),
                auth: NexusAuth { username, password },
                cancel_token: cancel.cloned().unwrap_or_default(),
                ..Default::default()
            };
            let client = NexusClient::new(config)
                .map_err(|e| format!("Failed to create Nexus client: {}", e))?;
            Ok(Arc::new(client))
        }
        _ => {
            // Default: Artifactory
            let client = create_artifactory_client(connection)?;
            Ok(Arc::new(client))
        }
    }
}

/// The client for the source of `job`. Call it before the job changes state: a
/// connection that cannot be used must not leave the job running with no
/// worker. Such a connection is a 400 that says why, as in
/// `list_source_repositories`.
async fn job_source_client(
    state: &SharedState,
    job: &MigrationJobRow,
    cancel: Option<&CancellationToken>,
) -> Result<Arc<dyn SourceRegistry>> {
    let connection: SourceConnectionRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {SOURCE_CONNECTION_COLUMNS} FROM source_connections WHERE id = $1"
    )))
    .bind(job.source_connection_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound("Source connection not found".into()))?;

    create_source_client(&connection, cancel).map_err(|e| {
        AppError::Validation(format!("Invalid source connection configuration: {}", e))
    })
}

/// Decrypt a connection row's credentials, whichever key they were stored under.
fn connection_credentials(
    connection: &SourceConnectionRow,
) -> std::result::Result<ConnectionCredentials, String> {
    let keys =
        MigrationKeys::from_env().map_err(|e| format!("Failed to load encryption key: {}", e))?;

    let credentials_json = keys
        .decrypt(&connection.credentials_enc)
        .map_err(|e| format!("Failed to decrypt credentials: {}", e))?;

    serde_json::from_str(&credentials_json)
        .map_err(|e| format!("Failed to parse credentials: {}", e))
}

fn basic_auth_credentials(
    creds: ConnectionCredentials,
) -> std::result::Result<(String, String), String> {
    let username = creds
        .username
        .ok_or_else(|| "Username missing from credentials".to_string())?;
    let password = creds
        .password
        .ok_or_else(|| "Password missing from credentials".to_string())?;
    Ok((username, password))
}

/// Helper to create an Artifactory client from a connection row
fn create_artifactory_client(
    connection: &SourceConnectionRow,
) -> std::result::Result<ArtifactoryClient, String> {
    let creds = connection_credentials(connection)?;

    let auth = match connection.auth_type.as_str() {
        "api_token" => {
            let token = creds
                .token
                .ok_or_else(|| "API token missing from credentials".to_string())?;
            ArtifactoryAuth::ApiToken(token)
        }
        "basic_auth" => {
            let (username, password) = basic_auth_credentials(creds)?;
            ArtifactoryAuth::BasicAuth { username, password }
        }
        other => return Err(format!("Unknown auth type: {}", other)),
    };

    let config = ArtifactoryClientConfig {
        base_url: connection.url.clone(),
        auth,
        ..Default::default()
    };

    ArtifactoryClient::new(config).map_err(|e| format!("Failed to create client: {}", e))
}

/// List repositories from Artifactory source
#[utoipa::path(
    get,
    path = "/connections/{id}/repositories",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Connection ID")
    ),
    responses(
        (status = 200, description = "List of source repositories", body = Vec<SourceRepository>),
        (status = 404, description = "Connection not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn list_source_repositories(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<ListResponse<SourceRepository>>> {
    // Fetch connection (owner-scoped)
    let connection = load_connection_owned(&state, &auth, id).await?;

    // Create source registry client. A build failure here is a property of the
    // stored connection config (e.g. an http base_url under https_only, an
    // undecryptable credential, or an unknown auth type), not a server fault,
    // so surface it as a typed 400 rather than a generic 500 (issue #2097).
    let client = create_source_client(&connection, None).map_err(|e| {
        AppError::Validation(format!("Invalid source connection configuration: {}", e))
    })?;

    // List repositories from source
    let repos = client
        .list_repositories()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to list repositories: {}", e)))?;

    let items: Vec<SourceRepository> = repos
        .into_iter()
        .map(|r| SourceRepository {
            key: r.key,
            repo_type: r.repo_type,
            package_type: r.package_type,
            url: r.url.unwrap_or_default(),
            description: r.description,
        })
        .collect();

    Ok(Json(ListResponse {
        items,
        pagination: None,
    }))
}

/// List migration jobs
#[utoipa::path(
    get,
    path = "",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(ListMigrationsQuery),
    responses(
        (status = 200, description = "List of migration jobs", body = Vec<MigrationJobResponse>),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn list_migrations(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListMigrationsQuery>,
) -> Result<Json<ListResponse<MigrationJobResponse>>> {
    // Check if table exists
    let table_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_name = 'migration_jobs')",
    )
    .fetch_one(&state.db)
    .await
    .unwrap_or(false);

    if !table_exists {
        return Ok(Json(ListResponse {
            items: vec![],
            pagination: Some(MigrationPaginationInfo {
                page: 1,
                per_page: 20,
                total: 0,
                total_pages: 0,
            }),
        }));
    }

    // No cap on the page size here (none before either); the floor of 1
    // keeps `total_pages` below from dividing by zero.
    let (page, per_page, offset) = ak_gates::bounds::page_offset_i64(
        query.page.unwrap_or(1),
        query.per_page.unwrap_or(20),
        1,
        i64::MAX,
    );

    let (jobs, total) = fetch_migration_jobs(
        &state.db,
        auth.is_admin,
        auth.user_id,
        query.status.as_deref(),
        per_page,
        offset,
    )
    .await?;

    Ok(Json(ListResponse {
        items: jobs.into_iter().map(Into::into).collect(),
        pagination: Some(MigrationPaginationInfo {
            page,
            per_page,
            total,
            total_pages: total_pages(total, per_page),
        }),
    }))
}

/// Pages of `per_page` (at least 1) that hold `total` rows, rounded up. The
/// page size has no cap here, so nothing is added to it: that could overflow.
fn total_pages(total: i64, per_page: i64) -> i64 {
    total / per_page + i64::from(total % per_page != 0)
}

/// One page of migration jobs plus the total matching row count.
///
/// Non-admins see only the jobs they created; admins see all. `status` narrows
/// both the page and the count (#4800): the listing applied it while
/// `COUNT(*)` did not, so `?status=failed` paged over the failed jobs while
/// `pagination.total` — and the `total_pages` derived from it — still reported
/// every job the caller could see. One `($n IS NULL OR col = $n)` predicate in
/// both statements keeps them consistent, and the listing and its count share
/// the single ownership predicate from #4778. Runtime `sqlx::query_as`, so the
/// `.sqlx/` cache is unchanged.
async fn fetch_migration_jobs(
    db: &sqlx::PgPool,
    is_admin: bool,
    user_id: Uuid,
    status: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<MigrationJobRow>, i64)> {
    let jobs: Vec<MigrationJobRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {MIGRATION_JOB_COLUMNS} FROM migration_jobs \
         WHERE ($1 OR created_by = $2) AND ($3::text IS NULL OR status = $3) \
         ORDER BY created_at DESC LIMIT $4 OFFSET $5"
    )))
    .bind(is_admin)
    .bind(user_id)
    .bind(status)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await?;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM migration_jobs \
         WHERE ($1 OR created_by = $2) AND ($3::text IS NULL OR status = $3)",
    )
    .bind(is_admin)
    .bind(user_id)
    .bind(status)
    .fetch_one(db)
    .await?;

    Ok((jobs, total))
}

/// PostgreSQL SQLSTATE for a foreign-key violation.
const PG_FOREIGN_KEY_VIOLATION: &str = "23503";

/// FK constraint that fires when `migration_jobs.source_connection_id` does not
/// reference an existing row in `source_connections`.
const MIGRATION_JOB_CONNECTION_FK: &str = "migration_jobs_source_connection_id_fkey";

/// Allowed values for the `migration_jobs.job_type` CHECK constraint
/// (see migration `020_migration_tables.sql`).
const VALID_JOB_TYPES: [&str; 3] = ["full", "incremental", "assessment"];

/// Map an `INSERT` error from `migration_jobs` to an [`AppError`].
///
/// A foreign-key violation means the supplied `source_connection_id` does not
/// reference an existing connection; this is a client error and must surface as
/// [`AppError::NotFound`] (HTTP 404) rather than an opaque
/// [`AppError::Sqlx`] (HTTP 500 DATABASE_ERROR). All other database errors fall
/// through to the default `sqlx::Error -> AppError` conversion (HTTP 500).
fn map_create_migration_error(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(db_err) = &err {
        if db_err.code().as_deref() == Some(PG_FOREIGN_KEY_VIOLATION)
            && db_err.constraint() == Some(MIGRATION_JOB_CONNECTION_FK)
        {
            return AppError::NotFound("Source connection not found".to_string());
        }
    }
    AppError::from(err)
}

/// Create a new migration job
#[utoipa::path(
    post,
    path = "",
    context_path = "/api/v1/migrations",
    tag = "migration",
    request_body = CreateMigrationRequest,
    responses(
        (status = 201, description = "Migration job created successfully", body = MigrationJobResponse),
        (status = 400, description = "Invalid request (e.g. unknown job_type)"),
        (status = 404, description = "Source connection not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn create_migration(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<CreateMigrationRequest>,
) -> Result<(StatusCode, Json<MigrationJobResponse>)> {
    let job_type = req.job_type.unwrap_or_else(|| "full".to_string());

    // Validate job_type against the DB CHECK constraint up-front. Without this,
    // an unknown value triggers a Postgres check-constraint violation that
    // surfaces as an opaque 500 DATABASE_ERROR; reject it as a 400 instead.
    if !VALID_JOB_TYPES.contains(&job_type.as_str()) {
        return Err(AppError::Validation(format!(
            "Invalid job_type '{}'; expected one of: {}",
            job_type,
            VALID_JOB_TYPES.join(", ")
        )));
    }

    let config_json = serde_json::to_value(&req.config)?;

    // A job may only be created against a connection the caller owns (admins:
    // any). This both prevents launching a job on another tenant's connection
    // and returns the same 404 as an unknown connection for cross-owner ids.
    load_connection_owned(&state, &auth, req.source_connection_id).await?;

    // The migration_jobs.source_connection_id FK had no application-level
    // pre-check, so an unknown connection id raised a bare Postgres FK
    // violation that propagated as HTTP 500 DATABASE_ERROR on every such call.
    // Map that specific violation to 404 so callers get an actionable error and
    // the write path stops looking like a server fault (mirrors the federation
    // assign-repo fix in #1954). `created_by` is stamped with the caller so the
    // owner-scoped reads/writes below can match (previously left NULL).
    let job: MigrationJobRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "INSERT INTO migration_jobs (source_connection_id, job_type, config, created_by) \
         VALUES ($1, $2, $3, $4) RETURNING {MIGRATION_JOB_COLUMNS}"
    )))
    .bind(req.source_connection_id)
    .bind(&job_type)
    .bind(&config_json)
    .bind(auth.user_id)
    .fetch_one(&state.db)
    .await
    .map_err(map_create_migration_error)?;

    Ok((StatusCode::CREATED, Json(job.into())))
}

/// Get a specific migration job
#[utoipa::path(
    get,
    path = "/{id}",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 200, description = "Migration job details", body = MigrationJobResponse),
        (status = 404, description = "Migration job not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn get_migration(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<MigrationJobResponse>> {
    let job = load_job_owned(&state, &auth, id).await?;
    Ok(Json(job.into()))
}

/// Delete a migration job
#[utoipa::path(
    delete,
    path = "/{id}",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 204, description = "Migration job deleted successfully"),
        (status = 404, description = "Migration job not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn delete_migration(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    // Fold ownership into the DELETE so it stays a single atomic statement:
    // a non-owner (non-admin) deletes zero rows and gets the same 404 as a
    // missing job.
    let result =
        sqlx::query("DELETE FROM migration_jobs WHERE id = $1 AND ($2 OR created_by = $3)")
            .bind(id)
            .bind(auth.is_admin)
            .bind(auth.user_id)
            .execute(&state.db)
            .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("Migration job not found".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Start a migration job
#[utoipa::path(
    post,
    path = "/{id}/start",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 200, description = "Migration job started", body = MigrationJobResponse),
        (status = 404, description = "Migration job not found"),
        (status = 400, description = "The source connection cannot be used, for example because no configured key opens its credentials"),
        (status = 409, description = "Migration cannot be started (wrong state)"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn start_migration(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<MigrationJobResponse>> {
    // Gate the job by owner first so a cross-owner start returns 404 (not a
    // 409 that would leak the job's existence/state) and never spawns a worker.
    let job = load_job_owned(&state, &auth, id).await?;
    let cancel_token = state.shutdown_token.child_token();
    let client = job_source_client(&state, &job, Some(&cancel_token)).await?;

    let claim_token = Uuid::new_v4();
    let job: MigrationJobRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "UPDATE migration_jobs SET status = 'running', started_at = NOW(), {CLAIM_JOB_SET} \
         WHERE id = $1 AND status IN ('pending', 'ready') RETURNING {MIGRATION_JOB_COLUMNS}"
    )))
    .bind(id)
    .bind(WorkerIdentity::for_process().as_str())
    .bind(claim_token)
    .bind(JOB_CLAIM_TTL_SECS)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| {
        AppError::Conflict("Migration cannot be started (wrong state or not found)".into())
    })?;

    // Create and spawn the migration worker (shared with resume).
    spawn_migration_worker(&state, &job, client, cancel_token, claim_token, false);

    Ok(Json(job.into()))
}

/// Pause a migration job
#[utoipa::path(
    post,
    path = "/{id}/pause",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 200, description = "Migration job paused", body = MigrationJobResponse),
        (status = 409, description = "Migration cannot be paused (wrong state)"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn pause_migration(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<MigrationJobResponse>> {
    load_job_owned(&state, &auth, id).await?;

    let job: MigrationJobRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "UPDATE migration_jobs SET status = 'paused' \
         WHERE id = $1 AND status = 'running' RETURNING {MIGRATION_JOB_COLUMNS}"
    )))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| {
        AppError::Conflict("Migration cannot be paused (wrong state or not found)".into())
    })?;

    Ok(Json(job.into()))
}

/// Resume a paused migration job
#[utoipa::path(
    post,
    path = "/{id}/resume",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 200, description = "Migration job resumed", body = MigrationJobResponse),
        (status = 400, description = "The source connection cannot be used, for example because no configured key opens its credentials"),
        (status = 409, description = "Migration cannot be resumed (wrong state)"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn resume_migration(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<MigrationJobResponse>> {
    let job = load_job_owned(&state, &auth, id).await?;
    let cancel_token = state.shutdown_token.child_token();
    let client = job_source_client(&state, &job, Some(&cancel_token)).await?;

    let claim_token = Uuid::new_v4();
    let job: MigrationJobRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "UPDATE migration_jobs SET status = 'running', {CLAIM_JOB_SET}, \
         error_summary = NULLIF(error_summary, $5) \
         WHERE id = $1 AND status = 'paused' RETURNING {MIGRATION_JOB_COLUMNS}"
    )))
    .bind(id)
    .bind(WorkerIdentity::for_process().as_str())
    .bind(claim_token)
    .bind(JOB_CLAIM_TTL_SECS)
    .bind(WORKER_LOST)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| {
        AppError::Conflict("Migration cannot be resumed (wrong state or not found)".into())
    })?;

    // Spawn the worker in resume mode (shared with start).
    spawn_migration_worker(&state, &job, client, cancel_token, claim_token, true);

    Ok(Json(job.into()))
}

/// Cancel a migration job
#[utoipa::path(
    post,
    path = "/{id}/cancel",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 200, description = "Migration job cancelled", body = MigrationJobResponse),
        (status = 409, description = "Migration cannot be cancelled (wrong state)"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn cancel_migration(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<MigrationJobResponse>> {
    load_job_owned(&state, &auth, id).await?;

    let job: MigrationJobRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "UPDATE migration_jobs SET status = 'cancelled', finished_at = NOW() \
         WHERE id = $1 AND status IN ('pending', 'ready', 'running', 'paused', 'assessing') \
         RETURNING {MIGRATION_JOB_COLUMNS}"
    )))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| {
        AppError::Conflict("Migration cannot be cancelled (wrong state or not found)".into())
    })?;

    // Cancellation is a terminal transition, so materialise the migration
    // report for the audit trail. Operators (and compliance tooling) fetch
    // GET /{id}/report after a job stops; without this the report endpoint
    // would 404 forever for cancelled jobs. generate_report upserts on the
    // UNIQUE job_id, so this is safe even if a report already exists. A
    // failure here is logged but does not roll back the cancel: the job is
    // already cancelled and reporting is best-effort metadata.
    let service = MigrationService::new(state.db.clone());
    if let Err(e) = service.generate_report(job.id).await {
        tracing::error!(job_id = %job.id, error = %e, "Failed to generate migration report on cancel");
    }

    Ok(Json(job.into()))
}

/// Stream migration progress via Server-Sent Events
#[utoipa::path(
    get,
    path = "/{id}/stream",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 200, description = "SSE stream of migration progress"),
        (status = 404, description = "Migration job not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn stream_migration_progress(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Sse<impl Stream<Item = std::result::Result<Event, Infallible>>>> {
    // Verify the job exists AND the caller owns it (admins: any) before
    // streaming; a cross-owner subscription returns 404 like a missing job.
    load_job_owned(&state, &auth, id).await?;

    let db = state.db.clone();

    // Create SSE stream that polls for progress
    let stream = async_stream::stream! {
        // Send initial connection event
        yield Ok(Event::default().event("connected").data(format!(r#"{{"job_id":"{}"}}"#, id)));

        loop {
            // Fetch current progress
            let result: Option<(String, i32, i32, i32, i32, i64, i64)> = sqlx::query_as(
                r#"
                SELECT status, total_items, completed_items, failed_items, skipped_items,
                       total_bytes, transferred_bytes
                FROM migration_jobs
                WHERE id = $1
                "#,
            )
            .bind(id)
            .fetch_optional(&db)
            .await
            .ok()
            .flatten();

            match result {
                Some((status, total, completed, failed, skipped, total_bytes, transferred)) => {
                    // Calculate progress
                    let progress =
                        reported_progress_percent(&status, total, completed, failed, skipped);

                    // Create progress event
                    let event_data = serde_json::json!({
                        "job_id": id.to_string(),
                        "status": status,
                        "total_items": total,
                        "completed_items": completed,
                        "failed_items": failed,
                        "skipped_items": skipped,
                        "total_bytes": total_bytes,
                        "transferred_bytes": transferred,
                        "progress_percent": progress,
                    });

                    yield Ok(Event::default().event("progress").data(event_data.to_string()));

                    // Check if job is finished. Same predicate the reported
                    // percentage uses, so the stream cannot stop polling at a
                    // status the percentage still treats as in progress.
                    if is_terminal_status(&status) {
                        yield Ok(Event::default().event("complete").data(event_data.to_string()));
                        break;
                    }

                }
                None => {
                    // Job was deleted
                    yield Ok(Event::default().event("error").data(r#"{"message":"Job not found"}"#));
                    break;
                }
            }

            // Poll interval
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    };

    Ok(Sse::new(stream).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(std::time::Duration::from_secs(15))
            .text("ping"),
    ))
}

/// List migration items for a job
#[utoipa::path(
    get,
    path = "/{id}/items",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID"),
        ListItemsQuery,
    ),
    responses(
        (status = 200, description = "List of migration items", body = Vec<MigrationItemResponse>),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn list_migration_items(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Query(query): Query<ListItemsQuery>,
) -> Result<Json<ListResponse<MigrationItemResponse>>> {
    // Items are scoped to their parent job; gate on the job's owner.
    load_job_owned(&state, &auth, id).await?;

    // No cap on the page size here (none before either); the floor of 1
    // keeps `total_pages` below from dividing by zero.
    let (page, per_page, offset) = ak_gates::bounds::page_offset_i64(
        query.page.unwrap_or(1),
        query.per_page.unwrap_or(50),
        1,
        i64::MAX,
    );

    let (items, total) = fetch_migration_items(
        &state.db,
        id,
        query.status.as_deref(),
        query.item_type.as_deref(),
        per_page,
        offset,
    )
    .await?;

    Ok(Json(ListResponse {
        items: items.into_iter().map(Into::into).collect(),
        pagination: Some(MigrationPaginationInfo {
            page,
            per_page,
            total,
            total_pages: total_pages(total, per_page),
        }),
    }))
}

/// One page of a job's migration items plus the total matching row count.
///
/// `status` and `item_type` narrow both the page and the count (#4778); they
/// were accepted by the endpoint but never applied, so `status=failed` paged
/// through every item of the job. `($n::text IS NULL OR col = $n)` keeps one
/// statement for every filter combination. The `id` tie-breaker keeps paging
/// stable: items that never started share `started_at IS NULL`, and without
/// it rows could repeat or go missing across pages.
async fn fetch_migration_items(
    db: &sqlx::PgPool,
    job_id: Uuid,
    status: Option<&str>,
    item_type: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<MigrationItemRow>, i64)> {
    let items: Vec<MigrationItemRow> = sqlx::query_as(
        r#"
        SELECT id, job_id, item_type, source_path, target_path, status, size_bytes,
               checksum_source, checksum_target, metadata, error_message, retry_count,
               started_at, completed_at
        FROM migration_items
        WHERE job_id = $1
          AND ($2::text IS NULL OR status = $2)
          AND ($3::text IS NULL OR item_type = $3)
        ORDER BY started_at DESC NULLS LAST, id
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(job_id)
    .bind(status)
    .bind(item_type)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await?;

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM migration_items
        WHERE job_id = $1
          AND ($2::text IS NULL OR status = $2)
          AND ($3::text IS NULL OR item_type = $3)
        "#,
    )
    .bind(job_id)
    .bind(status)
    .bind(item_type)
    .fetch_one(db)
    .await?;

    Ok((items, total))
}

/// Fetch the persisted report row for a job, if one exists.
async fn fetch_migration_report(
    db: &sqlx::PgPool,
    job_id: Uuid,
) -> Result<Option<MigrationReportRow>> {
    Ok(sqlx::query_as(
        r#"
        SELECT id, job_id, generated_at, summary, warnings, errors, recommendations
        FROM migration_reports
        WHERE job_id = $1
        "#,
    )
    .bind(job_id)
    .fetch_optional(db)
    .await?)
}

/// Get migration report
#[utoipa::path(
    get,
    path = "/{id}/report",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID"),
        ReportQuery,
    ),
    responses(
        (status = 200, description = "Migration report", body = MigrationReportResponse),
        (status = 404, description = "Migration report not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn get_migration_report(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Query(query): Query<ReportQuery>,
) -> Result<impl IntoResponse> {
    // The report belongs to its parent job; gate on the job's owner.
    let job = load_job_owned(&state, &auth, id).await?;

    let report = match fetch_migration_report(&state.db, id).await? {
        Some(report) if report.summary.get("identity_phases").is_some() => report,
        _ if is_terminal_status(&job.status) => {
            // A report row is only materialised at a terminal transition. The
            // cancel path writes it inline, but a job that reached a terminal
            // state by another route (notably a *successful* completion) never
            // did, so the report endpoint would 404 forever for a job that
            // plainly finished (issue #2097). Synthesise it lazily on first
            // read. generate_report upserts on the UNIQUE job_id, so this is
            // idempotent and never duplicates a row. Refresh stored reports
            // that predate identity phase reporting from the same ledger.
            let service = MigrationService::new(state.db.clone());
            service
                .generate_report(id)
                .await
                .map_err(|e| AppError::Internal(format!("Failed to generate report: {}", e)))?;
            fetch_migration_report(&state.db, id)
                .await?
                .ok_or_else(|| AppError::NotFound("Migration report not found".into()))?
        }
        Some(report) => report,
        None => return Err(AppError::NotFound("Migration report not found".into())),
    };

    match query.format.as_deref() {
        Some("html") => {
            // TODO: Render HTML report
            Ok((
                StatusCode::OK,
                [("content-type", "text/html")],
                "<html><body>Report not yet implemented</body></html>".to_string(),
            )
                .into_response())
        }
        _ => {
            let response: MigrationReportResponse = report.into();
            Ok(Json(response).into_response())
        }
    }
}

/// Run pre-migration assessment
#[utoipa::path(
    post,
    path = "/{id}/assess",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 202, description = "Assessment started", body = MigrationJobResponse),
        (status = 400, description = "The source connection cannot be used, for example because no configured key opens its credentials"),
        (status = 409, description = "Cannot start assessment (wrong state)"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn run_assessment(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<MigrationJobResponse>)> {
    let job = load_job_owned(&state, &auth, id).await?;
    let client = job_source_client(&state, &job, None).await?;

    let job: MigrationJobRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "UPDATE migration_jobs SET status = 'assessing', job_type = 'assessment' \
         WHERE id = $1 AND status = 'pending' RETURNING {MIGRATION_JOB_COLUMNS}"
    )))
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| {
        AppError::Conflict("Cannot start assessment (wrong state or not found)".into())
    })?;

    let db = state.db.clone();
    let job_id = job.id;
    let connection_id = job.source_connection_id;
    let config: MigrationConfig = serde_json::from_value(job.config.clone()).unwrap_or_default();
    tokio::spawn(run_assessment_job(
        db,
        job_id,
        connection_id,
        client,
        config,
    ));

    Ok((StatusCode::ACCEPTED, Json(job.into())))
}

async fn run_assessment_job(
    db: sqlx::PgPool,
    job_id: Uuid,
    connection_id: Uuid,
    client: Arc<dyn SourceRegistry>,
    config: MigrationConfig,
) {
    let service = MigrationService::new(db.clone());
    let result = service
        .run_assessment(connection_id, &*client, &config)
        .await;
    let saved = match result {
        Ok(result) => service.save_assessment(job_id, &result).await,
        Err(error) => Err(error),
    };
    if let Err(error) = saved {
        tracing::error!(job_id = %job_id, %error, "Assessment worker failed");
        let _ = sqlx::query(
            "UPDATE migration_jobs SET status = 'failed', finished_at = NOW(), error_summary = $2
             WHERE id = $1 AND status = 'assessing'",
        )
        .bind(job_id)
        .bind(error.to_string())
        .execute(&db)
        .await;
    }
}

/// Get assessment results
#[utoipa::path(
    get,
    path = "/{id}/assessment",
    context_path = "/api/v1/migrations",
    tag = "migration",
    params(
        ("id" = Uuid, Path, description = "Migration job ID")
    ),
    responses(
        (status = 200, description = "Assessment results", body = AssessmentResult),
        (status = 404, description = "Migration job not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
async fn get_assessment(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<AssessmentResult>> {
    // Verify the job exists, is owned by the caller (admins: any), and load it.
    let job = load_job_owned(&state, &auth, id).await?;
    let identity_phases = MigrationService::saved_identity_assessments(&job.config);

    // Extract assessment results from the job's config JSON (saved by save_assessment)
    let assessment_json = job.config.get("assessment");
    if let Some(assessment) = assessment_json {
        if let Ok(service_result) = serde_json::from_value::<
            crate::services::migration_service::AssessmentResult,
        >(assessment.clone())
        {
            return Ok(Json(AssessmentResult {
                job_id: job.id,
                status: job.status,
                repositories: service_result
                    .repositories
                    .into_iter()
                    .map(|r| RepositoryAssessment {
                        key: r.key,
                        repo_type: r.repo_type,
                        package_type: r.package_type,
                        artifact_count: r.artifact_count,
                        artifact_count_exact: r.artifact_count_exact,
                        total_size_bytes: r.total_size_bytes,
                        compatibility: r.compatibility,
                        warnings: r.warnings,
                    })
                    .collect(),
                users_count: service_result.users_count,
                groups_count: service_result.groups_count,
                permissions_count: service_result.permissions_count,
                identity_phases,
                total_artifacts: service_result.total_artifacts,
                total_artifacts_exact: service_result.total_artifacts_exact,
                total_size_bytes: service_result.total_size_bytes,
                estimated_duration_seconds: service_result.estimated_duration_seconds,
                warnings: service_result.warnings,
                blockers: service_result.blockers,
            }));
        }
    }

    // Assessment not yet completed or results not available
    Ok(Json(AssessmentResult {
        job_id: job.id,
        status: job.status,
        repositories: vec![],
        users_count: 0,
        groups_count: 0,
        permissions_count: 0,
        identity_phases,
        total_artifacts: 0,
        total_artifacts_exact: false,
        total_size_bytes: 0,
        estimated_duration_seconds: 0,
        warnings: vec![],
        blockers: vec![],
    }))
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // SourceConnectionRow -> ConnectionResponse conversion
    // -----------------------------------------------------------------------

    #[test]
    fn test_connection_response_from_row() {
        let id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let row = SourceConnectionRow {
            id,
            name: "My Artifactory".to_string(),
            url: "https://artifactory.example.com".to_string(),
            auth_type: "api_token".to_string(),
            credentials_enc: vec![1, 2, 3],
            source_type: "artifactory".to_string(),
            created_at: now,
            created_by: Some(Uuid::new_v4()),
            verified_at: Some(now),
        };
        let response: ConnectionResponse = row.into();
        assert_eq!(response.id, id);
        assert_eq!(response.name, "My Artifactory");
        assert_eq!(response.url, "https://artifactory.example.com");
        assert_eq!(response.auth_type, "api_token");
        assert_eq!(response.source_type, "artifactory");
        assert!(response.verified_at.is_some());
        assert_eq!(response.credentials_key, "unreadable");
    }

    #[test]
    fn test_validate_connection_auth_type() {
        // Table-driven: accepted values must pass; anything the
        // source_connections_auth_type_check CHECK constraint would refuse
        // must map to a Validation error (HTTP 400), never reach the INSERT
        // and surface as an opaque 500 DATABASE_ERROR.
        let cases: &[(&str, bool)] = &[
            ("api_token", true),
            ("basic_auth", true),
            ("basic", false), // the persona's body shape -> previously 500
            ("token", false),
            ("", false),
            ("API_TOKEN", false), // case-sensitive
            ("' OR 1=1--", false),
        ];
        for &(auth_type, should_pass) in cases {
            let result = validate_connection_auth_type(auth_type);
            assert_eq!(
                result.is_ok(),
                should_pass,
                "auth_type {auth_type:?} expected pass={should_pass}, got {result:?}"
            );
            if !should_pass {
                assert!(
                    matches!(result, Err(AppError::Validation(_))),
                    "auth_type {auth_type:?} should yield Validation (400), got {result:?}"
                );
            }
        }
    }

    #[test]
    fn test_connection_response_no_verified_at() {
        let row = SourceConnectionRow {
            id: Uuid::new_v4(),
            name: "Nexus".to_string(),
            url: "https://nexus.local".to_string(),
            auth_type: "basic_auth".to_string(),
            credentials_enc: vec![],
            source_type: "nexus".to_string(),
            created_at: chrono::Utc::now(),
            created_by: None,
            verified_at: None,
        };
        let response: ConnectionResponse = row.into();
        assert!(response.verified_at.is_none());
        assert_eq!(response.source_type, "nexus");
    }

    // -----------------------------------------------------------------------
    // MigrationJobRow -> MigrationJobResponse conversion (progress calculation)
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_job_response_progress_zero_total() {
        let row = MigrationJobRow {
            id: Uuid::new_v4(),
            source_connection_id: Uuid::new_v4(),
            status: "pending".to_string(),
            job_type: "full".to_string(),
            config: serde_json::json!({}),
            total_items: 0,
            completed_items: 0,
            failed_items: 0,
            skipped_items: 0,
            total_bytes: 0,
            transferred_bytes: 0,
            started_at: None,
            finished_at: None,
            created_at: chrono::Utc::now(),
            created_by: None,
            error_summary: None,
        };
        let response: MigrationJobResponse = row.into();
        assert_eq!(response.progress_percent, 0.0);
        assert_eq!(response.status, "pending");
    }

    #[test]
    fn test_migration_job_response_progress_half_done() {
        let row = MigrationJobRow {
            id: Uuid::new_v4(),
            source_connection_id: Uuid::new_v4(),
            status: "running".to_string(),
            job_type: "full".to_string(),
            config: serde_json::json!({}),
            total_items: 100,
            completed_items: 40,
            failed_items: 5,
            skipped_items: 5,
            total_bytes: 1000,
            transferred_bytes: 500,
            started_at: Some(chrono::Utc::now()),
            finished_at: None,
            created_at: chrono::Utc::now(),
            created_by: None,
            error_summary: None,
        };
        let response: MigrationJobResponse = row.into();
        // done = 40 + 5 + 5 = 50, progress = 50/100 * 100 = 50.0
        assert!((response.progress_percent - 50.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_migration_job_response_progress_complete() {
        let row = MigrationJobRow {
            id: Uuid::new_v4(),
            source_connection_id: Uuid::new_v4(),
            status: "completed".to_string(),
            job_type: "full".to_string(),
            config: serde_json::json!({}),
            total_items: 200,
            completed_items: 195,
            failed_items: 3,
            skipped_items: 2,
            total_bytes: 50000,
            transferred_bytes: 50000,
            started_at: Some(chrono::Utc::now()),
            finished_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            created_by: None,
            error_summary: None,
        };
        let response: MigrationJobResponse = row.into();
        // done = 195 + 3 + 2 = 200, progress = 200/200 * 100 = 100.0
        assert!((response.progress_percent - 100.0).abs() < f64::EPSILON);
        assert!(response.finished_at.is_some());
    }

    #[test]
    fn test_migration_job_response_with_error() {
        let row = MigrationJobRow {
            id: Uuid::new_v4(),
            source_connection_id: Uuid::new_v4(),
            status: "failed".to_string(),
            job_type: "full".to_string(),
            config: serde_json::json!({"include_repos": ["docker-local"]}),
            total_items: 10,
            completed_items: 3,
            failed_items: 7,
            skipped_items: 0,
            total_bytes: 1024,
            transferred_bytes: 300,
            started_at: Some(chrono::Utc::now()),
            finished_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
            created_by: None,
            error_summary: Some("Connection timeout".to_string()),
        };
        let response: MigrationJobResponse = row.into();
        assert_eq!(response.status, "failed");
        assert_eq!(
            response.error_summary,
            Some("Connection timeout".to_string())
        );
        // done = 3 + 7 + 0 = 10, progress = 100%
        assert!((response.progress_percent - 100.0).abs() < f64::EPSILON);
    }

    // -----------------------------------------------------------------------
    // MigrationItemRow -> MigrationItemResponse conversion
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_item_response_from_row() {
        let job_id = Uuid::new_v4();
        let item_id = Uuid::new_v4();
        let row = MigrationItemRow {
            id: item_id,
            job_id,
            item_type: "artifact".to_string(),
            source_path: "docker-local/image:latest".to_string(),
            target_path: Some("docker-hosted/image:latest".to_string()),
            status: "completed".to_string(),
            size_bytes: 5000,
            checksum_source: Some("sha256:abc".to_string()),
            checksum_target: Some("sha256:abc".to_string()),
            metadata: Some(serde_json::json!({"format": "docker"})),
            error_message: None,
            retry_count: 0,
            started_at: Some(chrono::Utc::now()),
            completed_at: Some(chrono::Utc::now()),
        };
        let response: MigrationItemResponse = row.into();
        assert_eq!(response.id, item_id);
        assert_eq!(response.job_id, job_id);
        assert_eq!(response.item_type, "artifact");
        assert_eq!(response.status, "completed");
        assert_eq!(response.size_bytes, 5000);
        assert!(response.error_message.is_none());
    }

    #[test]
    fn test_migration_item_response_failed() {
        let row = MigrationItemRow {
            id: Uuid::new_v4(),
            job_id: Uuid::new_v4(),
            item_type: "artifact".to_string(),
            source_path: "npm-remote/express".to_string(),
            target_path: None,
            status: "failed".to_string(),
            size_bytes: 0,
            checksum_source: None,
            checksum_target: None,
            metadata: None,
            error_message: Some("Download failed: 404".to_string()),
            retry_count: 3,
            started_at: Some(chrono::Utc::now()),
            completed_at: None,
        };
        let response: MigrationItemResponse = row.into();
        assert_eq!(response.status, "failed");
        assert_eq!(
            response.error_message,
            Some("Download failed: 404".to_string())
        );
        assert_eq!(response.retry_count, 3);
        assert!(response.target_path.is_none());
    }

    // -----------------------------------------------------------------------
    // MigrationReportRow -> MigrationReportResponse conversion
    // -----------------------------------------------------------------------

    #[test]
    fn test_migration_history_coverage_openapi_7618() {
        let doc = serde_json::to_value(MigrationApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        let summary = &schemas["ReportSummary"];
        assert!(schemas["MigrationReportResponse"]["properties"]["summary"]
            .to_string()
            .contains("#/components/schemas/ReportSummary"));
        assert!(summary["properties"]["history_coverage"]
            .to_string()
            .contains("#/components/schemas/MigrationHistoryCoverage"));
        assert!(!summary["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == "history_coverage"));
        let props = &schemas["MigrationHistoryCoverage"]["properties"];
        for field in [
            "source_type",
            "download_events",
            "security_history",
            "earliest_reliable_at",
            "nexus_last_download_marker_requested",
        ] {
            assert!(props.get(field).is_some(), "missing {field}");
        }
        assert_eq!(
            schemas["MigrationHistoryStatus"]["enum"],
            serde_json::json!(["not_imported", "unknown"])
        );
    }

    #[test]
    fn test_migration_history_coverage_roundtrip_7618() {
        let mut summary = serde_json::json!({
            "duration_seconds": 9,
            "total_bytes_transferred": 4,
            "failed_items_omitted": 0,
            "identity_phases": {},
        });
        let legacy: ReportSummary = serde_json::from_value(summary.clone()).unwrap();
        assert!(legacy.history_coverage.is_none());
        assert!(serde_json::to_value(legacy)
            .unwrap()
            .get("history_coverage")
            .is_none());

        summary["history_coverage"] = serde_json::json!({
            "source_type": "nexus",
            "download_events": "not_imported",
            "security_history": "unknown",
            "earliest_reliable_at": null,
            "nexus_last_download_marker_requested": false,
        });
        let report: ReportSummary = serde_json::from_value(summary.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(report).unwrap()["history_coverage"],
            summary["history_coverage"]
        );
    }

    #[test]
    fn test_migration_report_response_from_row() {
        let job_id = Uuid::new_v4();
        let report_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let row = MigrationReportRow {
            id: report_id,
            job_id,
            generated_at: now,
            summary: serde_json::json!({"total": 100, "completed": 95}),
            warnings: serde_json::json!(["Low disk space"]),
            errors: serde_json::json!([]),
            recommendations: serde_json::json!(["Increase bandwidth"]),
        };
        let response: MigrationReportResponse = row.into();
        assert_eq!(response.id, report_id);
        assert_eq!(response.job_id, job_id);
        assert_eq!(response.summary["total"], 100);
        assert!(response.errors.as_array().unwrap().is_empty());
    }

    // -----------------------------------------------------------------------
    // ConnectionCredentials serialization/deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_connection_credentials_token() {
        let creds = ConnectionCredentials {
            token: Some("my-api-token".to_string()),
            username: None,
            password: None,
        };
        let json = serde_json::to_string(&creds).unwrap();
        let parsed: ConnectionCredentials = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token, Some("my-api-token".to_string()));
        assert!(parsed.username.is_none());
    }

    #[test]
    fn test_connection_credentials_basic() {
        let creds = ConnectionCredentials {
            token: None,
            username: Some("admin".to_string()),
            password: Some("secret".to_string()),
        };
        let json = serde_json::to_string(&creds).unwrap();
        let parsed: ConnectionCredentials = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.username, Some("admin".to_string()));
        assert_eq!(parsed.password, Some("secret".to_string()));
    }

    // -----------------------------------------------------------------------
    // MigrationPaginationInfo
    // -----------------------------------------------------------------------

    #[test]
    fn test_pagination_info() {
        let page_info = MigrationPaginationInfo {
            page: 2,
            per_page: 20,
            total: 100,
            total_pages: 5,
        };
        let json = serde_json::to_value(&page_info).unwrap();
        assert_eq!(json["page"], 2);
        assert_eq!(json["per_page"], 20);
        assert_eq!(json["total"], 100);
        assert_eq!(json["total_pages"], 5);
    }

    #[test]
    fn test_pagination_calculation() {
        let total = 57i64;
        let per_page = 20i64;
        assert_eq!(total_pages(total, per_page), 3);
    }

    #[test]
    fn test_pagination_calculation_exact() {
        let total = 40i64;
        let per_page = 20i64;
        assert_eq!(total_pages(total, per_page), 2);
    }

    #[test]
    fn test_pagination_calculation_huge_per_page() {
        assert_eq!(total_pages(0, i64::MAX), 0);
        assert_eq!(total_pages(2, i64::MAX), 1);
        assert_eq!(total_pages(i64::MAX, i64::MAX), 1);
        assert_eq!(total_pages(i64::MAX, 1), i64::MAX);
    }

    #[test]
    fn test_pagination_calculation_zero() {
        let total = 0i64;
        let per_page = 20i64;
        assert_eq!(total_pages(total, per_page), 0);
    }

    // -----------------------------------------------------------------------
    // ListMigrationsQuery defaults
    // -----------------------------------------------------------------------

    #[test]
    fn test_list_migrations_query_defaults() {
        let q: ListMigrationsQuery = serde_json::from_str(r#"{}"#).unwrap();
        assert!(q.status.is_none());
        assert!(q.page.is_none());
        assert!(q.per_page.is_none());
    }

    #[test]
    fn test_list_migrations_query_with_values() {
        let q: ListMigrationsQuery =
            serde_json::from_str(r#"{"status":"running","page":3,"per_page":10}"#).unwrap();
        assert_eq!(q.status, Some("running".to_string()));
        assert_eq!(q.page, Some(3));
        assert_eq!(q.per_page, Some(10));
    }

    // -----------------------------------------------------------------------
    // ListItemsQuery
    // -----------------------------------------------------------------------

    #[test]
    fn test_list_items_query() {
        let q: ListItemsQuery =
            serde_json::from_str(r#"{"status":"failed","item_type":"artifact"}"#).unwrap();
        assert_eq!(q.status, Some("failed".to_string()));
        assert_eq!(q.item_type, Some("artifact".to_string()));
    }

    // -----------------------------------------------------------------------
    // ReportQuery
    // -----------------------------------------------------------------------

    #[test]
    fn test_report_query_json() {
        let q: ReportQuery = serde_json::from_str(r#"{}"#).unwrap();
        assert!(q.format.is_none());
    }

    #[test]
    fn test_report_query_html() {
        let q: ReportQuery = serde_json::from_str(r#"{"format":"html"}"#).unwrap();
        assert_eq!(q.format, Some("html".to_string()));
    }

    // -----------------------------------------------------------------------
    // ConnectionTestResult
    // -----------------------------------------------------------------------

    #[test]
    fn test_connection_test_result_success() {
        let result = ConnectionTestResult {
            success: true,
            message: "Connection successful".to_string(),
            artifactory_version: Some("7.55.0".to_string()),
            license_type: Some("Enterprise".to_string()),
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["success"], true);
        assert_eq!(json["artifactory_version"], "7.55.0");
    }

    #[test]
    fn test_connection_test_result_failure() {
        let result = ConnectionTestResult {
            success: false,
            message: "Connection failed: timeout".to_string(),
            artifactory_version: None,
            license_type: None,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["success"], false);
        assert!(json["artifactory_version"].is_null());
    }

    // -----------------------------------------------------------------------
    // SourceRepository serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_source_repository_serialization() {
        let repo = SourceRepository {
            key: "docker-local".to_string(),
            repo_type: "local".to_string(),
            package_type: "docker".to_string(),
            url: "https://art.example.com/docker-local".to_string(),
            description: Some("Docker images".to_string()),
        };
        let json = serde_json::to_value(&repo).unwrap();
        assert_eq!(json["key"], "docker-local");
        assert_eq!(json["type"], "local"); // serde rename
        assert_eq!(json["package_type"], "docker");
    }

    // -----------------------------------------------------------------------
    // AssessmentResult
    // -----------------------------------------------------------------------

    #[test]
    fn test_assessment_result_empty() {
        let result = AssessmentResult {
            job_id: Uuid::new_v4(),
            status: "assessing".to_string(),
            repositories: vec![],
            users_count: 0,
            groups_count: 0,
            permissions_count: 0,
            identity_phases: Default::default(),
            total_artifacts: 0,
            total_artifacts_exact: false,
            total_size_bytes: 0,
            estimated_duration_seconds: 0,
            warnings: vec![],
            blockers: vec![],
        };
        let json = serde_json::to_value(&result).unwrap();
        assert!(json["repositories"].as_array().unwrap().is_empty());
        assert!(json["warnings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_repository_assessment() {
        let assessment = RepositoryAssessment {
            key: "npm-local".to_string(),
            repo_type: "local".to_string(),
            package_type: "npm".to_string(),
            artifact_count: 500,
            artifact_count_exact: true,
            total_size_bytes: 1024 * 1024 * 100,
            compatibility: "full".to_string(),
            warnings: vec!["Large repository".to_string()],
        };
        let json = serde_json::to_value(&assessment).unwrap();
        assert_eq!(json["key"], "npm-local");
        assert_eq!(json["type"], "local");
        assert_eq!(json["artifact_count"], 500);
    }

    // -----------------------------------------------------------------------
    // Offset calculation
    // -----------------------------------------------------------------------

    #[test]
    fn test_offset_calculation() {
        let page = 3i64;
        let per_page = 20i64;
        let offset = (page - 1) * per_page;
        assert_eq!(offset, 40);
    }

    #[test]
    fn test_offset_first_page() {
        let page = 1i64;
        let per_page = 50i64;
        let offset = (page - 1) * per_page;
        assert_eq!(offset, 0);
    }

    #[tokio::test]
    async fn test_create_connection_request_valid_payload_deserializes() {
        // Bug #1439 / A: a representative `create-connection` JSON body
        // (the same shape lifecycle-tests POST for remote/proxy/cleanup
        // subsuites) must deserialize cleanly. Needs no Postgres;
        // the DB-backed tests below cover the encryption and the INSERT.
        let body = serde_json::json!({
            "name": "test-remote",
            "url": "https://artifactory.example.com",
            "auth_type": "api_token",
            "credentials": {"token": "abc123"},
        });
        let req: CreateConnectionRequest =
            serde_json::from_value(body).expect("valid body must deserialize");
        assert_eq!(req.name, "test-remote");
        assert_eq!(req.auth_type, "api_token");
        assert_eq!(req.credentials.token.as_deref(), Some("abc123"));
        assert!(req.source_type.is_none());
    }

    // -----------------------------------------------------------------------
    // map_create_migration_error tests (FK violation -> 404, others -> 500)
    //
    // Regression for the 1.2.2 "migration write 500" finding: creating a
    // migration job with a `source_connection_id` that does not exist raised a
    // bare Postgres FK violation that surfaced as HTTP 500 DATABASE_ERROR on
    // every call. These tests pin the mapping without needing a live database
    // (mirrors the federation assign-repo fix in #1954).
    // -----------------------------------------------------------------------

    use sqlx::error::{DatabaseError, ErrorKind};
    use std::borrow::Cow;
    use std::error::Error as StdError;
    use std::fmt;

    /// Minimal in-memory `DatabaseError` for unit-testing the error mapper
    /// without a Postgres connection.
    #[derive(Debug)]
    struct MockDbError {
        message: String,
        code: Option<String>,
        constraint: Option<String>,
    }

    impl fmt::Display for MockDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl StdError for MockDbError {}

    impl DatabaseError for MockDbError {
        fn message(&self) -> &str {
            &self.message
        }
        fn code(&self) -> Option<Cow<'_, str>> {
            self.code.as_deref().map(Cow::Borrowed)
        }
        fn constraint(&self) -> Option<&str> {
            self.constraint.as_deref()
        }
        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> ErrorKind {
            ErrorKind::ForeignKeyViolation
        }
    }

    #[test]
    fn test_map_create_migration_error_fk_violation_returns_not_found() {
        let err = sqlx::Error::Database(Box::new(MockDbError {
            message: "insert or update on table \"migration_jobs\" violates foreign key \
                      constraint \"migration_jobs_source_connection_id_fkey\""
                .to_string(),
            code: Some(PG_FOREIGN_KEY_VIOLATION.to_string()),
            constraint: Some(MIGRATION_JOB_CONNECTION_FK.to_string()),
        }));
        let mapped = map_create_migration_error(err);
        match mapped {
            AppError::NotFound(msg) => assert!(
                msg.contains("Source connection not found"),
                "unexpected message: {msg}"
            ),
            other => panic!("expected NotFound (404), got {other:?}"),
        }
    }

    #[test]
    fn test_map_create_migration_error_other_fk_constraint_stays_database() {
        // An FK violation on some *other* constraint must not be masked as a
        // connection-not-found 404; it should remain a 500 DATABASE_ERROR.
        let err = sqlx::Error::Database(Box::new(MockDbError {
            message: "violates foreign key constraint \"migration_jobs_created_by_fkey\""
                .to_string(),
            code: Some(PG_FOREIGN_KEY_VIOLATION.to_string()),
            constraint: Some("migration_jobs_created_by_fkey".to_string()),
        }));
        let mapped = map_create_migration_error(err);
        assert!(
            matches!(mapped, AppError::Sqlx(_)),
            "unrelated FK constraint should stay a DB error, got {mapped:?}"
        );
    }

    #[test]
    fn test_map_create_migration_error_non_db_error_stays_database() {
        let mapped = map_create_migration_error(sqlx::Error::PoolClosed);
        assert!(
            matches!(mapped, AppError::Sqlx(_)),
            "non-database sqlx errors should stay DB errors, got {mapped:?}"
        );
    }

    #[test]
    fn test_valid_job_types_contains_full() {
        // job_type validation guards against a CHECK-constraint 500.
        assert!(VALID_JOB_TYPES.contains(&"full"));
        assert!(VALID_JOB_TYPES.contains(&"incremental"));
        assert!(VALID_JOB_TYPES.contains(&"assessment"));
        assert!(!VALID_JOB_TYPES.contains(&"bogus"));
    }

    // -----------------------------------------------------------------------
    // DB-backed tests: valid create persists; unknown connection id -> 404.
    //
    // These run only when DATABASE_URL is set (a migrated throwaway Postgres);
    // they skip otherwise so offline `cargo test` does not fail, and fail loud
    // under AK_TESTS_REQUIRE_DB when the database is missing or unreachable
    // (`tdh::try_pool`, #4801).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_create_migration_job_persists_with_valid_connection() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };

        // Seed a source connection to reference.
        let conn_id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type)
            VALUES ($1, $2, 'basic_auth', $3, 'nexus')
            RETURNING id
            "#,
        )
        .bind(format!("test-conn-{}", Uuid::new_v4()))
        .bind("http://nexus.local:8081")
        .bind(vec![1u8, 2, 3])
        .fetch_one(&pool)
        .await
        .expect("seed connection");

        // Insert a job exactly as the handler does and verify it persists.
        let config_json = serde_json::json!({});
        let job: MigrationJobRow = sqlx::query_as(
            r#"
            INSERT INTO migration_jobs (source_connection_id, job_type, config)
            VALUES ($1, $2, $3)
            RETURNING id, source_connection_id, status, job_type, config, total_items,
                      completed_items, failed_items, skipped_items, total_bytes,
                      transferred_bytes, started_at, finished_at, created_at, created_by,
                      error_summary
            "#,
        )
        .bind(conn_id)
        .bind("full")
        .bind(&config_json)
        .fetch_one(&pool)
        .await
        .map_err(map_create_migration_error)
        .expect("valid create must succeed");

        assert_eq!(job.source_connection_id, conn_id);
        assert_eq!(job.status, "pending");

        // Confirm the row is actually in the table.
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM migration_jobs WHERE id = $1)")
                .bind(job.id)
                .fetch_one(&pool)
                .await
                .expect("existence check");
        assert!(exists, "job row must be persisted");

        // Cleanup.
        let _ = sqlx::query("DELETE FROM migration_jobs WHERE id = $1")
            .bind(job.id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM source_connections WHERE id = $1")
            .bind(conn_id)
            .execute(&pool)
            .await;
    }

    #[tokio::test]
    async fn test_create_migration_job_unknown_connection_maps_to_not_found() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };

        let missing = Uuid::new_v4();
        let config_json = serde_json::json!({});
        let result: std::result::Result<MigrationJobRow, sqlx::Error> = sqlx::query_as(
            r#"
            INSERT INTO migration_jobs (source_connection_id, job_type, config)
            VALUES ($1, $2, $3)
            RETURNING id, source_connection_id, status, job_type, config, total_items,
                      completed_items, failed_items, skipped_items, total_bytes,
                      transferred_bytes, started_at, finished_at, created_at, created_by,
                      error_summary
            "#,
        )
        .bind(missing)
        .bind("full")
        .bind(&config_json)
        .fetch_one(&pool)
        .await;

        let err = result.expect_err("unknown connection id must fail the FK");
        match map_create_migration_error(err) {
            AppError::NotFound(_) => {}
            other => panic!("expected NotFound (404) for unknown connection, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Ownership predicate (pure logic, no DB).
    // -----------------------------------------------------------------------

    fn auth_for(user_id: Uuid, is_admin: bool) -> AuthExtension {
        AuthExtension {
            user_id,
            username: "u".to_string(),
            email: "u@test.local".to_string(),
            is_admin,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    #[test]
    fn test_caller_owns_own_row() {
        let me = Uuid::new_v4();
        let auth = auth_for(me, false);
        assert!(caller_owns(&auth, Some(me)));
    }

    #[test]
    fn test_caller_owns_other_row_denied_for_non_admin() {
        let auth = auth_for(Uuid::new_v4(), false);
        assert!(!caller_owns(&auth, Some(Uuid::new_v4())));
    }

    #[test]
    fn test_caller_owns_null_owner_invisible_to_non_admin() {
        // Pre-fix rows have created_by = NULL: owned by nobody -> fail-closed.
        let auth = auth_for(Uuid::new_v4(), false);
        assert!(!caller_owns(&auth, None));
    }

    #[test]
    fn test_caller_owns_admin_sees_everything() {
        let auth = auth_for(Uuid::new_v4(), true);
        assert!(caller_owns(&auth, Some(Uuid::new_v4())));
        assert!(caller_owns(&auth, None));
    }

    // -----------------------------------------------------------------------
    // DB-backed BOLA tests for the migration subsystem.
    //
    // These run only when DATABASE_URL points at a migrated throwaway Postgres
    // (the harness provisions one on :5513); they skip cleanly otherwise so
    // offline `cargo test` does not fail. They exercise the real handlers
    // through an axum Router with the bare `Extension<AuthExtension>` injected
    // exactly as the production `auth_middleware` does.
    // -----------------------------------------------------------------------

    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};

    /// Build the migration router with `state` and an injected bare
    /// `Extension<AuthExtension>` (migration handlers extract the non-Option
    /// form, as `auth_middleware` provides). `router_with_auth_ext` also injects
    /// the `Option<AuthExtension>` copy to match production exactly.
    fn app_as(state: SharedState, auth: AuthExtension) -> axum::Router {
        tdh::router_with_auth_ext(router(), state, auth)
    }

    /// Seed a source connection owned by `owner` and return its id.
    async fn seed_connection(pool: &sqlx::PgPool, owner: Uuid) -> Uuid {
        sqlx::query_scalar(
            r#"
            INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type, created_by)
            VALUES ($1, 'http://src.local', 'basic_auth', $2, 'nexus', $3)
            RETURNING id
            "#,
        )
        .bind(format!("bola-conn-{}", Uuid::new_v4()))
        .bind(vec![1u8, 2, 3])
        .bind(owner)
        .fetch_one(pool)
        .await
        .expect("seed connection")
    }

    /// Seed a migration job owned by `owner` against `conn` and return its id.
    async fn seed_job(pool: &sqlx::PgPool, conn: Uuid, owner: Uuid) -> Uuid {
        sqlx::query_scalar(
            r#"
            INSERT INTO migration_jobs (source_connection_id, job_type, config, created_by)
            VALUES ($1, 'full', '{}'::jsonb, $2)
            RETURNING id
            "#,
        )
        .bind(conn)
        .bind(owner)
        .fetch_one(pool)
        .await
        .expect("seed job")
    }

    /// Move a seeded job to `status` (the `INSERT` above seeds `'pending'`).
    async fn set_job_status(pool: &sqlx::PgPool, job: Uuid, status: &str) {
        sqlx::query("UPDATE migration_jobs SET status = $1 WHERE id = $2")
            .bind(status)
            .bind(job)
            .execute(pool)
            .await
            .expect("set job status");
    }

    async fn cleanup_user(pool: &sqlx::PgPool, user_id: Uuid) {
        // migration_jobs/source_connections created_by FK + jobs reference
        // connections; delete jobs first, then connections, then the user.
        let _ = sqlx::query(
            "DELETE FROM migration_jobs WHERE created_by = $1 OR source_connection_id IN \
             (SELECT id FROM source_connections WHERE created_by = $1)",
        )
        .bind(user_id)
        .execute(pool)
        .await;
        let _ = sqlx::query("DELETE FROM source_connections WHERE created_by = $1")
            .bind(user_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    #[tokio::test]
    async fn test_cross_user_get_connection_returns_404() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (victor, victor_name) = tdh::create_user(&pool).await;
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let victor_conn = seed_connection(&pool, victor).await;

        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/connections/{victor_conn}"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "marco must not read victor's connection"
        );

        let _ = victor_name;
        cleanup_user(&pool, victor).await;
        cleanup_user(&pool, marco).await;
    }

    #[tokio::test]
    async fn test_cross_user_delete_connection_returns_404() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (victor, _) = tdh::create_user(&pool).await;
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let victor_conn = seed_connection(&pool, victor).await;

        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/connections/{victor_conn}"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = tdh::send(app, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Victor's connection must still exist (not cascade-deleted).
        let still: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM source_connections WHERE id = $1)")
                .bind(victor_conn)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(still, "cross-user delete must not remove the row");

        cleanup_user(&pool, victor).await;
        cleanup_user(&pool, marco).await;
    }

    #[tokio::test]
    async fn test_cross_user_get_and_start_job_returns_404() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (glen, _) = tdh::create_user(&pool).await;
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let glen_conn = seed_connection(&pool, glen).await;
        let glen_job = seed_job(&pool, glen_conn, glen).await;

        let state = tdh::build_state(pool.clone(), "/tmp");

        let app = app_as(state.clone(), tdh::make_auth(marco, &marco_name));
        let (get_status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{glen_job}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(get_status, StatusCode::NOT_FOUND);

        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let (start_status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/{glen_job}/start"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            start_status,
            StatusCode::NOT_FOUND,
            "marco must not start glen's job"
        );

        // Glen's job must remain in its original 'pending' state.
        let status: String = sqlx::query_scalar("SELECT status FROM migration_jobs WHERE id = $1")
            .bind(glen_job)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "pending", "cross-user start must not run the job");

        cleanup_user(&pool, glen).await;
        cleanup_user(&pool, marco).await;
    }

    #[tokio::test]
    async fn test_list_isolates_per_user() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (victor, _) = tdh::create_user(&pool).await;
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let _victor_conn = seed_connection(&pool, victor).await;
        let marco_conn = seed_connection(&pool, marco).await;
        let _marco_job = seed_job(&pool, marco_conn, marco).await;
        let victor_conn2 = seed_connection(&pool, victor).await;
        let _victor_job = seed_job(&pool, victor_conn2, victor).await;

        let state = tdh::build_state(pool.clone(), "/tmp");

        // Connections list: only marco's one connection.
        let app = app_as(state.clone(), tdh::make_auth(marco, &marco_name));
        let (status, body) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri("/connections")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let items = v["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "marco must see only his own connection");
        assert_eq!(items[0]["id"], marco_conn.to_string());

        // Jobs list: only marco's one job.
        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let (status, body) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["items"].as_array().unwrap().len(),
            1,
            "marco must see only his own job"
        );
        assert_eq!(v["pagination"]["total"], 1, "count must be owner-scoped");

        cleanup_user(&pool, victor).await;
        cleanup_user(&pool, marco).await;
    }

    // Issue #4800: `?status=` narrowed the listed rows but the `COUNT(*)`
    // behind `pagination.total` ignored it, so the filtered list reported the
    // unfiltered row count (and `total_pages` derived from it).
    #[tokio::test]
    async fn test_list_migrations_status_filter_applies_to_total_4800() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let (victor, _) = tdh::create_user(&pool).await;
        let marco_conn = seed_connection(&pool, marco).await;
        let victor_conn = seed_connection(&pool, victor).await;

        for _ in 0..3 {
            let job = seed_job(&pool, marco_conn, marco).await;
            set_job_status(&pool, job, "failed").await;
        }
        for _ in 0..2 {
            let job = seed_job(&pool, marco_conn, marco).await;
            set_job_status(&pool, job, "completed").await;
        }
        for _ in 0..2 {
            seed_job(&pool, marco_conn, marco).await; // stays 'pending'
        }
        // Another user's failed job must not leak into marco's filtered count.
        let victor_job = seed_job(&pool, victor_conn, victor).await;
        set_job_status(&pool, victor_job, "failed").await;

        let state = tdh::build_state(pool.clone(), "/tmp");

        // The filtered page and the filtered count must agree.
        let v = get_json(
            state.clone(),
            marco,
            &marco_name,
            "/?status=failed".to_string(),
        )
        .await;
        let items = v["items"].as_array().unwrap();
        assert_eq!(items.len(), 3, "page lists the three failed jobs");
        assert!(
            items.iter().all(|job| job["status"] == "failed"),
            "listing itself is filtered"
        );
        assert_eq!(
            v["pagination"]["total"], 3,
            "total counts only the rows the filter matched"
        );
        // One page at the default `per_page = 20`.
        assert_eq!(
            v["pagination"]["total_pages"], 1,
            "total_pages follows the filtered total"
        );

        // The last filtered row lands on page 2 of the filtered list.
        let v = get_json(
            state.clone(),
            marco,
            &marco_name,
            "/?status=failed&per_page=2&page=2".to_string(),
        )
        .await;
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        assert_eq!(v["pagination"]["total"], 3);
        assert_eq!(
            v["pagination"]["total_pages"], 2,
            "three filtered rows are two pages of two"
        );

        // Another status narrows to its own rows.
        let v = get_json(
            state.clone(),
            marco,
            &marco_name,
            "/?status=completed".to_string(),
        )
        .await;
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(v["pagination"]["total"], 2);

        // No filter still counts every job the caller owns — not victor's.
        let v = get_json(state.clone(), marco, &marco_name, "/".to_string()).await;
        assert_eq!(v["pagination"]["total"], 7, "unfiltered total is unchanged");

        cleanup_user(&pool, victor).await;
        cleanup_user(&pool, marco).await;
    }

    #[tokio::test]
    async fn test_self_create_then_access_stamps_owner() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        // Marco creates a connection via the handler.
        let app = app_as(state.clone(), tdh::make_auth(marco, &marco_name));
        let create_body = serde_json::json!({
            "name": format!("marco-conn-{}", Uuid::new_v4()),
            "url": "http://src.local",
            "auth_type": "basic_auth",
            "credentials": {"username": "u", "password": "p"},
            "source_type": "nexus",
        });
        let (status, body) = tdh::send(
            app,
            Request::builder()
                .method(Method::POST)
                .uri("/connections")
                .header("content-type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let conn_id: Uuid = v["id"].as_str().unwrap().parse().unwrap();

        // created_by must be stamped to marco.
        let owner: Option<Uuid> =
            sqlx::query_scalar("SELECT created_by FROM source_connections WHERE id = $1")
                .bind(conn_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(owner, Some(marco), "create must stamp created_by");

        // Marco can GET his own connection.
        let app = app_as(state.clone(), tdh::make_auth(marco, &marco_name));
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/connections/{conn_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "owner must read his own connection");

        // Marco can DELETE his own connection.
        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/connections/{conn_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "owner must delete his own connection"
        );

        cleanup_user(&pool, marco).await;
    }

    #[tokio::test]
    async fn test_admin_sees_and_gets_across_users() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (victor, _) = tdh::create_user(&pool).await;
        let victor_conn = seed_connection(&pool, victor).await;
        let victor_job = seed_job(&pool, victor_conn, victor).await;

        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let mut admin_auth = tdh::make_auth(admin_id, &admin_name);
        admin_auth.is_admin = true;

        let state = tdh::build_state(pool.clone(), "/tmp");

        // Admin can GET victor's connection.
        let app = app_as(state.clone(), admin_auth.clone());
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/connections/{victor_conn}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "admin must read any connection");

        // Admin can GET victor's job.
        let app = app_as(state, admin_auth);
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{victor_job}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "admin must read any job");

        cleanup_user(&pool, victor).await;
        cleanup_user(&pool, admin_id).await;
    }

    /// Mark a seeded job terminal so the report endpoint can synthesise a
    /// report for it (mirrors what the worker does on successful completion).
    async fn mark_job_completed(pool: &sqlx::PgPool, job: Uuid) {
        sqlx::query(
            "UPDATE migration_jobs SET status = 'completed', \
             started_at = NOW() - INTERVAL '1 minute', finished_at = NOW() WHERE id = $1",
        )
        .bind(job)
        .execute(pool)
        .await
        .expect("mark job completed");
    }

    async fn report_row_count(pool: &sqlx::PgPool, job: Uuid) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM migration_reports WHERE job_id = $1")
            .bind(job)
            .fetch_one(pool)
            .await
            .expect("count reports")
    }

    /// Seed one migration item for `job`.
    async fn seed_item(pool: &sqlx::PgPool, job: Uuid, item_type: &str, path: &str, status: &str) {
        sqlx::query(
            "INSERT INTO migration_items (job_id, item_type, source_path, status) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(job)
        .bind(item_type)
        .bind(path)
        .bind(status)
        .execute(pool)
        .await
        .expect("seed migration item");
    }

    /// GET `uri` on the migration router as `user` and decode the JSON body.
    async fn get_json(
        state: SharedState,
        user: Uuid,
        name: &str,
        uri: String,
    ) -> serde_json::Value {
        let app = app_as(state, tdh::make_auth(user, name));
        let (status, body) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&body).unwrap()
    }

    // Issue #4778: `status` and `item_type` were parsed and never applied, so
    // `?status=failed` returned every item of the job and the pagination total
    // counted all of them.
    #[tokio::test]
    async fn test_list_items_applies_status_and_item_type_filters_4778() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let conn = seed_connection(&pool, marco).await;
        let job = seed_job(&pool, conn, marco).await;
        seed_item(&pool, job, "artifact", "a/ok-1", "completed").await;
        seed_item(&pool, job, "artifact", "a/ok-2", "completed").await;
        seed_item(&pool, job, "artifact", "a/bad-1", "failed").await;
        seed_item(&pool, job, "artifact", "a/bad-2", "failed").await;
        seed_item(&pool, job, "repository", "repo-bad", "failed").await;
        seed_item(&pool, job, "repository", "repo-ok", "completed").await;

        let state = tdh::build_state(pool.clone(), "/tmp");
        let paths = |v: &serde_json::Value| -> Vec<String> {
            let mut p: Vec<String> = v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["source_path"].as_str().unwrap().to_string())
                .collect();
            p.sort();
            p
        };

        let v = get_json(
            state.clone(),
            marco,
            &marco_name,
            format!("/{job}/items?status=failed"),
        )
        .await;
        assert_eq!(paths(&v), vec!["a/bad-1", "a/bad-2", "repo-bad"]);
        assert_eq!(v["pagination"]["total"], 3, "total counts only matches");

        let v = get_json(
            state.clone(),
            marco,
            &marco_name,
            format!("/{job}/items?item_type=repository"),
        )
        .await;
        assert_eq!(paths(&v), vec!["repo-bad", "repo-ok"]);
        assert_eq!(v["pagination"]["total"], 2);

        let v = get_json(
            state.clone(),
            marco,
            &marco_name,
            format!("/{job}/items?status=failed&item_type=artifact"),
        )
        .await;
        assert_eq!(paths(&v), vec!["a/bad-1", "a/bad-2"]);
        assert_eq!(v["pagination"]["total"], 2);

        // No filter still lists the whole job.
        let v = get_json(state.clone(), marco, &marco_name, format!("/{job}/items")).await;
        assert_eq!(v["pagination"]["total"], 6);

        // Pages of unstarted items (all `started_at IS NULL`) neither repeat
        // nor drop rows: the `id` tie-breaker makes the order total.
        let mut seen = Vec::new();
        for page in 1..=3 {
            let v = get_json(
                state.clone(),
                marco,
                &marco_name,
                format!("/{job}/items?per_page=2&page={page}"),
            )
            .await;
            seen.extend(paths(&v));
        }
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 6, "every item appears on exactly one page");

        cleanup_user(&pool, marco).await;
    }

    // Issue #4778: the report lists at most `REPORT_FAILED_ITEMS_CAP` failed
    // items and used to give no sign that more existed.
    #[tokio::test]
    async fn test_report_counts_failed_items_omitted_by_cap_4778() {
        use crate::services::migration_service::REPORT_FAILED_ITEMS_CAP;
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let conn = seed_connection(&pool, marco).await;
        let job = seed_job(&pool, conn, marco).await;
        let extra = 3;
        sqlx::query(
            "INSERT INTO migration_items (job_id, item_type, source_path, status, error_message) \
             SELECT $1, 'artifact', 'f/' || g, 'failed', 'boom' \
             FROM generate_series(1, $2::int) g",
        )
        .bind(job)
        .bind((REPORT_FAILED_ITEMS_CAP + extra) as i32)
        .execute(&pool)
        .await
        .expect("seed failed items");
        seed_item(&pool, job, "artifact", "ok", "completed").await;
        mark_job_completed(&pool, job).await;

        let state = tdh::build_state(pool.clone(), "/tmp");
        let v = get_json(state, marco, &marco_name, format!("/{job}/report")).await;
        assert_eq!(
            v["errors"].as_array().map(Vec::len),
            Some(REPORT_FAILED_ITEMS_CAP as usize),
            "the listed failures stay capped"
        );
        assert_eq!(
            v["summary"]["failed_items_omitted"], extra,
            "the report says how many failures it left out: {}",
            v["summary"]
        );

        cleanup_user(&pool, marco).await;
    }

    // Issue #2097 Gap 1: a report must be readable after a *successful*
    // migration (previously 404), and re-reading must not duplicate the row.
    #[tokio::test]
    async fn test_completed_job_report_synthesized_and_idempotent() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let conn = seed_connection(&pool, marco).await;
        let job = seed_job(&pool, conn, marco).await;
        mark_job_completed(&pool, job).await;

        let state = tdh::build_state(pool.clone(), "/tmp");

        // First read materialises the report lazily -> 200, not 404.
        let app = app_as(state.clone(), tdh::make_auth(marco, &marco_name));
        let (status, body) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{job}/report"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "completed job must expose its report"
        );
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["job_id"], job.to_string());
        assert_eq!(report_row_count(&pool, job).await, 1);

        // Second read must reuse the same row (idempotent upsert).
        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{job}/report"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            report_row_count(&pool, job).await,
            1,
            "re-reading must not duplicate the report row"
        );

        cleanup_user(&pool, marco).await;
    }

    #[tokio::test]
    async fn test_7617_report_upgrades_legacy_summary_and_surfaces_failed_grant() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (owner, name) = tdh::create_user(&pool).await;
        let connection = seed_connection(&pool, owner).await;
        let job = seed_job(&pool, connection, owner).await;
        sqlx::query("UPDATE migration_jobs SET config = $2 WHERE id = $1")
            .bind(job)
            .bind(serde_json::json!({
                "include_users": true,
                "include_groups": false,
                "include_permissions": true,
                "assessment": {
                    "repositories": [],
                    "total_artifacts": 1,
                    "total_size_bytes": 4,
                    "users_count": 0,
                    "groups_count": 0,
                    "permissions_count": 0,
                    "estimated_duration_seconds": 1,
                    "warnings": [],
                    "blockers": []
                }
            }))
            .execute(&pool)
            .await
            .unwrap();
        let old_report_id: Uuid =
            sqlx::query_scalar("INSERT INTO migration_reports (job_id) VALUES ($1) RETURNING id")
                .bind(job)
                .fetch_one(&pool)
                .await
                .unwrap();
        seed_item(&pool, job, "artifact", "local/file", "completed").await;
        sqlx::query(
            "INSERT INTO migration_items (job_id, item_type, source_path, status, error_message)
             VALUES ($1, 'permission', 'grant', 'failed', 'grant write failed')",
        )
        .bind(job)
        .execute(&pool)
        .await
        .unwrap();
        mark_job_completed(&pool, job).await;

        let state = tdh::build_state(pool.clone(), "/tmp");
        let assessment = get_json(state.clone(), owner, &name, format!("/{job}/assessment")).await;
        let report = get_json(state, owner, &name, format!("/{job}/report")).await;
        assert_eq!(report["id"], old_report_id.to_string());
        assert_eq!(report["summary"]["artifacts"]["migrated"], 1);
        assert_eq!(report["summary"]["permissions"]["failed"], 1);
        assert_eq!(report["errors"][0]["message"], "grant write failed");
        let phases = &report["summary"]["identity_phases"];
        assert_eq!(
            phases["users"]["assessment"],
            assessment["identity_phases"]["users"]
        );
        assert_eq!(phases["users"]["assessment"]["status"], "unassessed");
        assert!(phases["users"]["assessment"]["source_count"].is_null());
        assert_eq!(phases["users"]["execution"], "unsupported");
        assert_eq!(phases["groups"]["execution"], "disabled");
        assert_eq!(phases["permissions"]["execution"], "failed");
        assert_eq!(report["warnings"][0]["code"], "IDENTITY_IMPORT_UNSUPPORTED");
        assert_eq!(report_row_count(&pool, job).await, 1);

        cleanup_user(&pool, owner).await;
    }

    #[tokio::test]
    async fn test_7617_cancelled_assessment_cannot_publish_late_results_or_failure() {
        use std::time::Duration;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state(pool.clone(), "/tmp");
        let (owner, name) = tdh::create_user(&pool).await;
        let connection = seed_connection(&pool, owner).await;

        for fail_listing in [false, true] {
            let job = seed_job(&pool, connection, owner).await;
            set_job_status(&pool, job, "assessing").await;
            let server = MockServer::start().await;
            let delayed_path = if fail_listing {
                "/api/repositories"
            } else {
                Mock::given(method("GET"))
                    .and(path("/api/repositories"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
                    .mount(&server)
                    .await;
                "/api/security/users"
            };
            let mock = Mock::given(method("GET"))
                .and(path(delayed_path))
                .respond_with(
                    ResponseTemplate::new(if fail_listing { 403 } else { 200 })
                        .set_body_json(serde_json::json!([]))
                        .set_delay(Duration::from_secs(2)),
                )
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            let worker = tokio::spawn(run_assessment_job(
                pool.clone(),
                job,
                connection,
                Arc::new(ArtifactoryClient::for_tests(server.uri())),
                MigrationConfig {
                    include_users: true,
                    ..MigrationConfig::default()
                },
            ));

            tokio::time::timeout(Duration::from_secs(5), mock.wait_until_satisfied())
                .await
                .expect("assessment reached the delayed listing");
            let (response, _) = tdh::send(
                app_as(state.clone(), tdh::make_auth(owner, &name)),
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/{job}/cancel"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(response, StatusCode::OK);
            worker.await.unwrap();

            let job = get_json(state.clone(), owner, &name, format!("/{job}")).await;
            assert_eq!(job["status"], "cancelled");
            assert!(job["config"].get("assessment").is_none());
            assert!(job["error_summary"].is_null());
        }

        cleanup_user(&pool, owner).await;
    }

    // A non-terminal (e.g. pending) job has no report and must still 404 --
    // lazy synthesis only applies to terminal jobs.
    #[tokio::test]
    async fn test_non_terminal_job_report_is_404() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let conn = seed_connection(&pool, marco).await;
        let job = seed_job(&pool, conn, marco).await; // status = 'pending'

        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{job}/report"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            report_row_count(&pool, job).await,
            0,
            "no report must be created for a running job"
        );

        cleanup_user(&pool, marco).await;
    }

    // The cancel path must still materialise a report (preserved behaviour).
    #[tokio::test]
    async fn test_cancel_then_report_available() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let conn = seed_connection(&pool, marco).await;
        let job = seed_job(&pool, conn, marco).await; // 'pending' -> cancellable

        let state = tdh::build_state(pool.clone(), "/tmp");

        let app = app_as(state.clone(), tdh::make_auth(marco, &marco_name));
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::POST)
                .uri(format!("/{job}/cancel"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "owner must cancel his own job");

        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{job}/report"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "cancelled job must expose a report");

        cleanup_user(&pool, marco).await;
    }

    /// Credentials that no configured key opens, for example after a key was
    /// changed, are a 400 that names the variable, and the job keeps its state.
    #[tokio::test]
    async fn test_unreadable_credentials_name_the_key_and_leave_the_job_alone() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let conn = seed_connection(&pool, marco).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let mut outcomes = Vec::new();
        for (action, before) in [
            ("start", "pending"),
            ("resume", "paused"),
            ("assess", "pending"),
        ] {
            let job = seed_job(&pool, conn, marco).await;
            set_job_status(&pool, job, before).await;
            let (status, body) = tdh::send(
                app_as(state.clone(), tdh::make_auth(marco, &marco_name)),
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/{job}/{action}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            let after: String =
                sqlx::query_scalar("SELECT status FROM migration_jobs WHERE id = $1")
                    .bind(job)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let body = String::from_utf8_lossy(&body).into_owned();
            outcomes.push((action, before, status, body, after));
        }
        cleanup_user(&pool, marco).await;

        for (action, before, status, body, after) in outcomes {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{action}: {body}");
            assert!(
                body.contains("MIGRATION_ENCRYPTION_KEY"),
                "{action}: {body}"
            );
            assert_eq!(after, before, "{action} must not change the job");
        }
    }

    // Issue #2097 Gap 2: an unbuildable source client (here, undecryptable
    // credentials) must surface as a typed 4xx, not a generic 500.
    #[tokio::test]
    async fn test_list_source_repositories_bad_config_returns_4xx() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        // seed_connection stores non-decryptable credentials_enc, so
        // create_source_client fails to build the client.
        let conn = seed_connection(&pool, marco).await;

        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = app_as(state, tdh::make_auth(marco, &marco_name));
        let (status, _) = tdh::send(
            app,
            Request::builder()
                .method(Method::GET)
                .uri(format!("/connections/{conn}/repositories"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "bad source config must map to 400, not 500"
        );

        cleanup_user(&pool, marco).await;
    }

    /// Credentials as releases before GHSA-jjvh-93qm-xp34 stored them when
    /// `MIGRATION_ENCRYPTION_KEY` was not set. They must keep working, and
    /// they open whatever keys this test run has in its environment.
    fn stored_before_jjvh(credentials_json: &str) -> Vec<u8> {
        crate::services::encryption::encrypt_credentials(
            credentials_json,
            "artifact-keeper-default-migration-key-dev-only",
        )
    }

    fn encryption_key_available() -> bool {
        crate::config::secret_env_present("MIGRATION_ENCRYPTION_KEY")
            || crate::config::secret_env_present("JWT_SECRET")
    }

    fn nexus_row(url: &str, auth_type: &str, creds: serde_json::Value) -> SourceConnectionRow {
        SourceConnectionRow {
            id: Uuid::new_v4(),
            name: "nexus".into(),
            url: url.into(),
            auth_type: auth_type.into(),
            credentials_enc: stored_before_jjvh(&creds.to_string()),
            source_type: "nexus".into(),
            created_at: chrono::Utc::now(),
            created_by: None,
            verified_at: None,
        }
    }

    #[test]
    fn test_nexus_source_client_refuses_api_token_5479() {
        let row = nexus_row(
            "https://nexus.example.com",
            "api_token",
            serde_json::json!({"token": "t"}),
        );
        let err = create_source_client(&row, None)
            .err()
            .expect("an api_token Nexus row must not build a client with empty Basic creds");
        assert!(err.contains("basic_auth"), "{err}");

        let row = nexus_row(
            "https://nexus.example.com",
            "basic_auth",
            serde_json::json!({"password": "p"}),
        );
        let err = create_source_client(&row, None)
            .err()
            .expect("username is required");
        assert!(err.contains("Username missing"), "{err}");
    }

    async fn post_connection(
        state: SharedState,
        auth: AuthExtension,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let (status, body) = tdh::send(
            app_as(state, auth),
            Request::builder()
                .method(Method::POST)
                .uri("/connections")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// GHSA-jjvh-93qm-xp34: with `MIGRATION_ENCRYPTION_KEY` unset, stored
    /// credentials opened with a passphrase published in the source.
    #[tokio::test]
    async fn test_created_connection_is_not_encrypted_with_the_built_in_key() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        if !encryption_key_available() {
            eprintln!("skipping: neither MIGRATION_ENCRYPTION_KEY nor JWT_SECRET is set");
            return;
        }
        let (owner, owner_name) = tdh::create_user(&pool).await;
        let (status, v) = post_connection(
            tdh::build_state(pool.clone(), "/tmp"),
            tdh::make_auth(owner, &owner_name),
            serde_json::json!({
                "name": format!("key-{}", Uuid::new_v4()),
                "url": "https://nexus.example.com",
                "auth_type": "basic_auth",
                "credentials": {"username": "u", "password": "p"},
                "source_type": "nexus",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        assert_eq!(v["credentials_key"], "current", "{v}");
        let id: Uuid = v["id"].as_str().unwrap().parse().unwrap();
        let row: SourceConnectionRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
            "SELECT {SOURCE_CONNECTION_COLUMNS} FROM source_connections WHERE id = $1"
        )))
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        cleanup_user(&pool, owner).await;

        let built_in = crate::services::encryption::decrypt_credentials(
            &row.credentials_enc,
            "artifact-keeper-default-migration-key-dev-only",
        );
        assert!(
            built_in.is_err(),
            "the stored credentials open with the public built-in key"
        );
        let creds = connection_credentials(&row).expect("the backend reads them back");
        assert_eq!(creds.username.as_deref(), Some("u"));
        assert_eq!(creds.password.as_deref(), Some("p"));
    }

    #[tokio::test]
    async fn test_create_nexus_connection_trims_url_and_refuses_api_token_5479() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        if !encryption_key_available() {
            eprintln!("skipping: neither MIGRATION_ENCRYPTION_KEY nor JWT_SECRET is set");
            return;
        }
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp");

        let (status, v) = post_connection(
            state.clone(),
            tdh::make_auth(marco, &marco_name),
            serde_json::json!({
                "name": format!("nexus-token-{}", Uuid::new_v4()),
                "url": "https://nexus.example.com",
                "auth_type": "api_token",
                "credentials": {"token": "t"},
                "source_type": "nexus",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert!(v.to_string().contains("basic_auth"), "{v}");

        let (status, v) = post_connection(
            state,
            tdh::make_auth(marco, &marco_name),
            serde_json::json!({
                "name": format!("nexus-slash-{}", Uuid::new_v4()),
                "url": "https://nexus.example.com/ ",
                "auth_type": "basic_auth",
                "credentials": {"username": "u", "password": "p"},
                "source_type": "nexus",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        assert_eq!(v["url"], "https://nexus.example.com");

        cleanup_user(&pool, marco).await;
    }

    async fn test_seeded_connection(
        pool: &sqlx::PgPool,
        owner: (Uuid, &str),
        row: SourceConnectionRow,
    ) -> serde_json::Value {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type, created_by) \
             VALUES ($1, $2, $3, $4, 'nexus', $5) RETURNING id",
        )
        .bind(format!("nexus-test-{}", Uuid::new_v4()))
        .bind(&row.url)
        .bind(&row.auth_type)
        .bind(&row.credentials_enc)
        .bind(owner.0)
        .fetch_one(pool)
        .await
        .unwrap();
        let (status, body) = tdh::send(
            app_as(
                tdh::build_state(pool.clone(), "/tmp"),
                tdh::make_auth(owner.0, owner.1),
            ),
            Request::builder()
                .method(Method::POST)
                .uri(format!("/connections/{id}/test"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn test_nexus_connection_test_names_nexus_and_hides_userinfo_5479() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (marco, marco_name) = tdh::create_user(&pool).await;
        let creds = serde_json::json!({"username": "u", "password": "p"});

        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/service/rest/v1/status/writable"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        let url = format!("{}/", up.uri());
        let v = test_seeded_connection(
            &pool,
            (marco, &marco_name),
            nexus_row(&url, "basic_auth", creds.clone()),
        )
        .await;
        assert_eq!(
            v["success"], true,
            "a trailing slash must not break the test: {v}"
        );

        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&down)
            .await;
        let url = down.uri().replacen("://", "://admin:s3cret@", 1);
        let v = test_seeded_connection(
            &pool,
            (marco, &marco_name),
            nexus_row(&url, "basic_auth", creds),
        )
        .await;
        let message = v["message"].as_str().unwrap();
        assert_eq!(v["success"], false);
        assert!(message.starts_with("Nexus ping to "), "{message}");
        assert!(message.contains(&down.uri()), "{message}");
        assert!(
            !message.contains("s3cret") && !message.contains("admin@"),
            "{message}"
        );

        let v = test_seeded_connection(
            &pool,
            (marco, &marco_name),
            nexus_row(&url, "api_token", serde_json::json!({"token": "t"})),
        )
        .await;
        assert_eq!(v["success"], false);
        assert!(v["message"].as_str().unwrap().contains("basic_auth"), "{v}");

        cleanup_user(&pool, marco).await;
    }

    // -----------------------------------------------------------------------
    // #6253: a job whose replica died is paused by the janitor and resumable
    // -----------------------------------------------------------------------

    /// Seed a `running` job of `owner` whose worker claim, held by `claimed_by`,
    /// expires `expires_in_secs` from now (negative: already lapsed). The
    /// connection decrypts, so `/resume` can build a client for it.
    async fn seed_claimed_running_job(
        pool: &sqlx::PgPool,
        owner: Uuid,
        claimed_by: &str,
        expires_in_secs: f64,
    ) -> Uuid {
        let creds = serde_json::json!({"username": "u", "password": "p"}).to_string();
        let conn: Uuid = sqlx::query_scalar(
            "INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type, created_by) \
             VALUES ($1, 'http://127.0.0.1:9', 'basic_auth', $2, 'nexus', $3) RETURNING id",
        )
        .bind(format!("claim-conn-{}", Uuid::new_v4()))
        .bind(stored_before_jjvh(&creds))
        .bind(owner)
        .fetch_one(pool)
        .await
        .expect("seed connection");
        let job = seed_job(pool, conn, owner).await;
        sqlx::query(
            "UPDATE migration_jobs SET status = 'running', claimed_by = $2, \
             claim_token = gen_random_uuid(), \
             claim_expires_at = NOW() + make_interval(secs => $3) WHERE id = $1",
        )
        .bind(job)
        .bind(claimed_by)
        .bind(expires_in_secs)
        .execute(pool)
        .await
        .expect("claim job");
        job
    }

    async fn job_status_and_summary(pool: &sqlx::PgPool, job: Uuid) -> (String, Option<String>) {
        sqlx::query_as("SELECT status, error_summary FROM migration_jobs WHERE id = $1")
            .bind(job)
            .fetch_one(pool)
            .await
            .expect("read job")
    }

    fn resume_request(job: Uuid) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri(format!("/{job}/resume"))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn test_janitor_pauses_job_whose_worker_was_lost_and_resume_takes_it_6253() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (owner, owner_name) = tdh::create_user(&pool).await;
        let job = seed_claimed_running_job(&pool, owner, "gone-pod:1:x", -600.0).await;

        // The janitor pauses every lapsed job in the shared test database, so
        // another test's janitor can pause this one first and leave this call
        // a count of 0. Assert on this job's own row, not on the count.
        MigrationService::new(pool.clone())
            .pause_stale_running_jobs()
            .await
            .expect("janitor");
        assert_eq!(
            job_status_and_summary(&pool, job).await,
            ("paused".to_string(), Some(WORKER_LOST.to_string()))
        );

        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = app_as(state, tdh::make_auth(owner, &owner_name));
        let (status, _) = tdh::send(app, resume_request(job)).await;
        assert_eq!(status, StatusCode::OK, "a paused job must resume");

        let (claimed_by, has_token, summary): (Option<String>, bool, Option<String>) =
            sqlx::query_as(
                "SELECT claimed_by, claim_token IS NOT NULL, error_summary \
                 FROM migration_jobs WHERE id = $1",
            )
            .bind(job)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            claimed_by.as_deref(),
            Some(WorkerIdentity::for_process().as_str()),
            "the resuming replica must own the job"
        );
        assert!(has_token);
        assert_eq!(summary, None, "resume must clear the worker-lost summary");

        cleanup_user(&pool, owner).await;
    }

    #[tokio::test]
    async fn test_janitor_leaves_job_with_live_worker_running_6253() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (owner, owner_name) = tdh::create_user(&pool).await;
        let job = seed_claimed_running_job(&pool, owner, "live-pod:1:x", 240.0).await;

        MigrationService::new(pool.clone())
            .pause_stale_running_jobs()
            .await
            .expect("janitor");
        assert_eq!(
            job_status_and_summary(&pool, job).await,
            ("running".to_string(), None)
        );

        let state = tdh::build_state(pool.clone(), "/tmp");
        let app = app_as(state, tdh::make_auth(owner, &owner_name));
        let (status, _) = tdh::send(app, resume_request(job)).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "a running job is not resumable"
        );

        cleanup_user(&pool, owner).await;
    }

    #[tokio::test]
    async fn test_shutdown_pauses_only_the_jobs_of_this_replica_6253() {
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (owner, _) = tdh::create_user(&pool).await;
        let replica = format!("stopping-pod:1:{}", Uuid::new_v4());
        let ours = seed_claimed_running_job(&pool, owner, &replica, 240.0).await;
        let theirs = seed_claimed_running_job(&pool, owner, "other-pod:1:x", 240.0).await;

        crate::services::migration_service::pause_jobs_on_shutdown(pool.clone(), &replica).await;

        assert_eq!(job_status_and_summary(&pool, ours).await.0, "paused");
        assert_eq!(job_status_and_summary(&pool, theirs).await.0, "running");

        cleanup_user(&pool, owner).await;
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_connections,
        create_connection,
        get_connection,
        delete_connection,
        test_connection,
        list_source_repositories,
        list_migrations,
        create_migration,
        get_migration,
        delete_migration,
        start_migration,
        pause_migration,
        resume_migration,
        cancel_migration,
        stream_migration_progress,
        list_migration_items,
        get_migration_report,
        run_assessment,
        get_assessment,
    ),
    components(schemas(
        SourceConnectionRow,
        MigrationJobRow,
        MigrationItemRow,
        MigrationReportRow,
        CreateConnectionRequest,
        ConnectionCredentials,
        ConnectionResponse,
        ConnectionTestResult,
        SourceRepository,
        CreateMigrationRequest,
        MigrationConfig,
        MigrationPaginationInfo,
        MigrationJobResponse,
        MigrationItemResponse,
        MigrationReportResponse,
        ReportSummary,
        AssessmentResult,
        RepositoryAssessment,
    ))
)]
pub struct MigrationApiDoc;
