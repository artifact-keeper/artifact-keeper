//! Admin handlers (backups, system settings).

use crate::services::audit_service::{
    audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
};
use crate::services::guest_access_policy::{
    GuestAccessSource, ResolvedGuestAccess, GUEST_ACCESS_SETTING_KEY,
};
use crate::services::hidden_nav_items;
use crate::services::token_expiry_policy::{self, ApiTokenExpiryPolicy, TokenPolicySource};
use crate::services::totp_policy::{self, check_policy_activation, TotpPolicy, TotpPolicySource};
use crate::services::upstream_pause::{self, UpstreamPauseSource, UpstreamPauseState};
use axum::{
    extract::{Extension, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::backup_service::{
    BackupService, BackupStatus, BackupType, CreateBackupRequest as ServiceCreateBackup,
    RestoreOptions,
};
use crate::services::storage_service::StorageService;

/// Create admin routes
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/backups", get(list_backups).post(create_backup))
        .route("/backups/:id", get(get_backup).delete(delete_backup))
        .route("/backups/:id/execute", post(execute_backup))
        .route("/backups/:id/restore", post(restore_backup))
        .route("/backups/:id/cancel", post(cancel_backup))
        .route("/settings", get(get_settings).post(update_settings))
        .route(
            "/settings/totp-policy",
            get(get_totp_policy).put(update_totp_policy),
        )
        .route(
            "/settings/token-policy",
            get(get_token_policy).put(update_token_policy),
        )
        .route(
            "/settings/system",
            get(get_runtime_settings).patch(update_runtime_settings),
        )
        .route("/stats", get(get_system_stats))
        .route("/storage/ledger/backfill", post(backfill_storage_ledger))
        .route("/downloads", get(list_downloads))
        .route("/downloads/by-ip/:ip", get(list_downloads_by_ip))
        .route("/downloads/by-user/:user_id", get(list_downloads_by_user))
        .route("/cleanup", post(run_cleanup))
        .route("/reindex", post(trigger_reindex))
        .route("/packages/backfill", post(backfill_packages))
        .route("/rescan-for-inventory", post(rescan_for_inventory))
        .route("/storage-backends", get(list_storage_backends))
        .route("/audit", get(list_audit_logs))
        .route(
            "/proxy-scan-verdicts/:digest",
            get(get_proxy_scan_verdicts).delete(delete_proxy_scan_verdicts),
        )
        .route(
            "/npm/upstream-feed/status",
            get(get_npm_upstream_feed_status),
        )
}

// ---------------------------------------------------------------------------
// npm upstream change-feed status (#3069)
// ---------------------------------------------------------------------------

/// Status of the npm upstream change-feed consumer (#2249): effective
/// configuration, persisted cursor, leadership and the last feed error.
///
/// Read-only; the feed is configured through `NPM_UPSTREAM_FEED_ENABLED` /
/// `NPM_UPSTREAM_FEED_URL`. `consumer_running`, `is_leader` and `last_error`
/// describe only the replica that answered, which `replica_id` names; behind a
/// load balancer successive calls may hit different replicas.
/// `cluster_leader_active`, `cursor` and `last_poll_at` are cluster-wide.
#[utoipa::path(
    get,
    path = "/npm/upstream-feed/status",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "npm upstream change-feed status", body = crate::services::upstream_feed::NpmUpstreamFeedStatus),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin privileges required"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_npm_upstream_feed_status(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<crate::services::upstream_feed::NpmUpstreamFeedStatus>> {
    if !auth.is_admin {
        return Err(AppError::Authorization(
            "Admin privileges required".to_string(),
        ));
    }
    let status = crate::services::upstream_feed::npm_feed_status(
        &state.config,
        &state.db,
        &state.upstream_feed_status,
    )
    .await?;
    Ok(Json(status))
}

// ---------------------------------------------------------------------------
// Audit log query endpoint (#2366 functional audit log)
// ---------------------------------------------------------------------------

/// Default page size for the audit-log query when the caller does not specify.
const AUDIT_DEFAULT_PER_PAGE: u32 = 50;
/// Hard cap on page size so a single query cannot pull an unbounded slice.
const AUDIT_MAX_PER_PAGE: u32 = 200;

/// Normalize/clamp audit-query pagination into a `(offset, limit, page,
/// per_page)` tuple.
///
/// Pure (no I/O) so the coverage gate exercises the pagination arithmetic even
/// where Postgres is unavailable. `page` is 1-based and floored at 1;
/// `per_page` defaults to [`AUDIT_DEFAULT_PER_PAGE`] and is clamped to
/// `1..=AUDIT_MAX_PER_PAGE`.
pub(crate) fn audit_page_bounds(page: Option<u32>, per_page: Option<u32>) -> (i64, i64, u32, u32) {
    let page = page.unwrap_or(1).max(1);
    let per_page = per_page
        .unwrap_or(AUDIT_DEFAULT_PER_PAGE)
        .clamp(1, AUDIT_MAX_PER_PAGE);
    let offset = i64::from(page - 1) * i64::from(per_page);
    (offset, i64::from(per_page), page, per_page)
}

/// Filters for `GET /api/v1/admin/audit`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct AuditLogQuery {
    /// Filter by acting/subject user id.
    pub user_id: Option<Uuid>,
    /// Filter by action string (e.g. `LOGIN`, `USER_CREATED`, `ARTIFACT_DOWNLOADED`).
    pub action: Option<String>,
    /// Filter by resource type (e.g. `user`, `repository`, `artifact`).
    pub resource_type: Option<String>,
    /// Filter by the affected resource id.
    pub resource_id: Option<Uuid>,
    /// Filter by exact correlation ID (#2414) — the request's
    /// `X-Correlation-ID` / trace ID as stored on each audit event.
    pub correlation_id: Option<String>,
    /// Inclusive lower time bound (RFC 3339).
    pub from: Option<chrono::DateTime<chrono::Utc>>,
    /// Inclusive upper time bound (RFC 3339).
    pub to: Option<chrono::DateTime<chrono::Utc>>,
    /// 1-based page index (default 1).
    pub page: Option<u32>,
    /// Page size (default 50, max 200).
    pub per_page: Option<u32>,
}

/// A single audit-log row in a query response.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditLogItem {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    /// Username of the acting user, embedded server-side (#2392). `null` for
    /// system/non-user actors and for actors that have since been deleted.
    pub actor_username: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<Uuid>,
    pub details: Option<serde_json::Value>,
    pub ip_address: Option<String>,
    /// Request correlation ID (#2414): a string — caller-supplied values and
    /// W3C trace IDs are not UUIDs.
    pub correlation_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<crate::services::audit_service::AuditLogEntryWithActor> for AuditLogItem {
    fn from(e: crate::services::audit_service::AuditLogEntryWithActor) -> Self {
        Self {
            id: e.id,
            user_id: e.user_id,
            actor_username: e.actor_username,
            action: e.action,
            resource_type: e.resource_type,
            resource_id: e.resource_id,
            details: e.details,
            ip_address: e.ip_address,
            correlation_id: e.correlation_id,
            created_at: e.created_at,
        }
    }
}

/// Paginated audit-log query response.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditLogListResponse {
    pub items: Vec<AuditLogItem>,
    pub total: i64,
    pub page: u32,
    pub per_page: u32,
}

/// Query the audit log (admin only).
///
/// Returns recorded audit events ordered newest-first, filtered by any
/// combination of actor/user, action, resource type/id, and time range, with
/// page/per_page pagination. Backed by the `audit_log` table and
/// [`AuditService::query`]; admin-only both via the `/admin` `admin_middleware`
/// and a defense-in-depth check here (#2366).
#[utoipa::path(
    get,
    path = "/audit",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(AuditLogQuery),
    responses(
        (status = 200, description = "Audit events", body = AuditLogListResponse),
        (status = 403, description = "Admin privileges required"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_audit_logs(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<AuditLogListResponse>> {
    // Defense-in-depth: the `/admin` nest already enforces `admin_middleware`,
    // but never rely on a single gate for a security-sensitive read.
    if !auth.is_admin {
        return Err(AppError::Authorization(
            "Admin privileges required".to_string(),
        ));
    }

    let (offset, limit, page, per_page) = audit_page_bounds(query.page, query.per_page);

    let audit_service = crate::services::audit_service::AuditService::new(state.db.clone());
    let (entries, total) = audit_service
        .query(
            query.user_id,
            query.action.as_deref(),
            query.resource_type.as_deref(),
            query.resource_id,
            query.correlation_id.as_deref(),
            query.from,
            query.to,
            offset,
            limit,
        )
        .await?;

    Ok(Json(AuditLogListResponse {
        items: entries.into_iter().map(AuditLogItem::from).collect(),
        total,
        page,
        per_page,
    }))
}

/// List available storage backends.
///
/// Returns the names of all configured and available storage backends.
/// Requires admin privileges.
#[utoipa::path(
    get,
    path = "/storage-backends",
    context_path = "/api/v1/admin",
    tag = "admin",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Available storage backends", body = Vec<String>),
        (status = 403, description = "Admin privileges required"),
    )
)]
pub async fn list_storage_backends(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<Vec<String>>> {
    if !auth.is_admin {
        return Err(AppError::Authorization(
            "Admin privileges required".to_string(),
        ));
    }
    let mut backends = vec!["filesystem".to_string()];
    for name in ["s3", "azure", "gcs"] {
        if state.storage_registry.is_available(name) {
            backends.push(name.to_string());
        }
    }
    Ok(Json(backends))
}

#[derive(Debug, Deserialize, IntoParams, ToSchema)]
pub struct ListBackupsQuery {
    pub status: Option<String>,
    #[serde(rename = "type")]
    pub backup_type: Option<String>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateBackupRequest {
    #[serde(rename = "type")]
    pub backup_type: Option<String>,
    /// Explicit allow-list of repository ids to include in the backup.
    ///
    /// When omitted every repository is backed up (subject to
    /// `exclude_repositories`).
    pub repository_ids: Option<Vec<Uuid>>,
    /// Repository ids to exclude from a full or incremental backup (#2772).
    ///
    /// Airgapped or bandwidth-limited deployments use this to keep specific
    /// repositories out of the backup. When omitted or empty nothing is
    /// excluded, so existing behavior is unchanged. If `repository_ids` is
    /// also supplied the excluded ids are removed from that include list;
    /// otherwise every repository except the excluded ones is backed up.
    pub exclude_repositories: Option<Vec<Uuid>>,
    /// Optional RFC3339 lower bound on artifact modification time (#2789).
    ///
    /// When set, the (typically incremental) backup includes only artifacts
    /// whose `updated_at` is at or after this timestamp, capturing just the
    /// changes made from the given date/time to now. When omitted every
    /// artifact is included, so backup behavior is unchanged.
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    /// Optional custom name/label for the backup archive (#2790).
    ///
    /// When provided it becomes the identifying part of the archive
    /// filename. Restricted to letters, digits, `.`, `_`, and `-`; when
    /// omitted the archive keeps its default `{uuid}` name.
    pub name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BackupResponse {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub backup_type: String,
    pub status: String,
    pub storage_path: Option<String>,
    pub size_bytes: i64,
    pub artifact_count: i64,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub error_message: Option<String>,
    pub created_by: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BackupListResponse {
    pub items: Vec<BackupResponse>,
    pub total: i64,
}

pub(crate) fn parse_backup_type(s: &str) -> Option<BackupType> {
    match s.to_lowercase().as_str() {
        "full" => Some(BackupType::Full),
        "incremental" => Some(BackupType::Incremental),
        "metadata" => Some(BackupType::Metadata),
        _ => None,
    }
}

pub(crate) fn parse_backup_status(s: &str) -> Option<BackupStatus> {
    match s.to_lowercase().as_str() {
        "pending" => Some(BackupStatus::Pending),
        "in_progress" => Some(BackupStatus::InProgress),
        "completed" => Some(BackupStatus::Completed),
        "failed" => Some(BackupStatus::Failed),
        "cancelled" => Some(BackupStatus::Cancelled),
        _ => None,
    }
}

/// List backups
#[utoipa::path(
    get,
    path = "/backups",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(ListBackupsQuery),
    responses(
        (status = 200, description = "List of backups", body = BackupListResponse),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_backups(
    State(state): State<SharedState>,
    Query(query): Query<ListBackupsQuery>,
) -> Result<Json<BackupListResponse>> {
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).min(100);
    let offset = ((page - 1) * per_page) as i64;

    let status = query.status.as_ref().and_then(|s| parse_backup_status(s));
    let backup_type = query
        .backup_type
        .as_ref()
        .and_then(|t| parse_backup_type(t));

    let storage = Arc::new(StorageService::from_config(&state.config).await?);
    let service = BackupService::new(state.db.clone(), storage);
    let (backups, total) = service
        .list(status, backup_type, offset, per_page as i64)
        .await?;

    let items = backups
        .into_iter()
        .map(|b| BackupResponse {
            id: b.id,
            backup_type: format!("{:?}", b.backup_type).to_lowercase(),
            status: b.status.to_string(),
            storage_path: b.storage_path,
            size_bytes: b.size_bytes.unwrap_or(0),
            artifact_count: b.artifact_count.unwrap_or(0),
            started_at: b.started_at,
            completed_at: b.completed_at,
            error_message: b.error_message,
            created_by: b.created_by,
            created_at: b.created_at,
        })
        .collect();

    Ok(Json(BackupListResponse { items, total }))
}

/// Get backup by ID
#[utoipa::path(
    get,
    path = "/backups/{id}",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Backup ID")
    ),
    responses(
        (status = 200, description = "Backup details", body = BackupResponse),
        (status = 404, description = "Backup not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_backup(
    State(state): State<SharedState>,
    Path(id): Path<Uuid>,
) -> Result<Json<BackupResponse>> {
    let storage = Arc::new(StorageService::from_config(&state.config).await?);
    let service = BackupService::new(state.db.clone(), storage);
    let backup = service.get_by_id(id).await?;

    Ok(Json(BackupResponse {
        id: backup.id,
        backup_type: format!("{:?}", backup.backup_type).to_lowercase(),
        status: backup.status.to_string(),
        storage_path: backup.storage_path,
        size_bytes: backup.size_bytes.unwrap_or(0),
        artifact_count: backup.artifact_count.unwrap_or(0),
        started_at: backup.started_at,
        completed_at: backup.completed_at,
        error_message: backup.error_message,
        created_by: backup.created_by,
        created_at: backup.created_at,
    }))
}

/// Create backup
#[utoipa::path(
    post,
    path = "/backups",
    context_path = "/api/v1/admin",
    tag = "admin",
    request_body = CreateBackupRequest,
    responses(
        (status = 200, description = "Backup created", body = BackupResponse),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_backup(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<CreateBackupRequest>,
) -> Result<Json<BackupResponse>> {
    let backup_type = payload
        .backup_type
        .as_ref()
        .and_then(|t| parse_backup_type(t))
        .unwrap_or(BackupType::Full);

    let storage = Arc::new(StorageService::from_config(&state.config).await?);
    let service = BackupService::new(state.db.clone(), storage);

    let backup = service
        .create(ServiceCreateBackup {
            backup_type,
            repository_ids: payload.repository_ids,
            exclude_repository_ids: payload.exclude_repositories,
            since: payload.since,
            created_by: Some(auth.user_id),
            name: payload.name,
        })
        .await?;

    Ok(Json(BackupResponse {
        id: backup.id,
        backup_type: format!("{:?}", backup.backup_type).to_lowercase(),
        status: backup.status.to_string(),
        storage_path: backup.storage_path,
        size_bytes: backup.size_bytes.unwrap_or(0),
        artifact_count: backup.artifact_count.unwrap_or(0),
        started_at: backup.started_at,
        completed_at: backup.completed_at,
        error_message: backup.error_message,
        created_by: backup.created_by,
        created_at: backup.created_at,
    }))
}

/// Execute a pending backup
///
/// Answers with the backup resource as persisted after the run. A run that
/// FAILED is reported as `status = "failed"` with `error_message` naming the
/// cause — it is not a transport-level error, because the request was
/// understood and carried out and the outcome belongs to the backup (#3327).
/// Clients must read `status`, not just the HTTP code. `500` is reserved for
/// the cases where no run outcome exists to report at all.
#[utoipa::path(
    post,
    path = "/backups/{id}/execute",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Backup ID")
    ),
    responses(
        (status = 200, description = "Backup run finished; `status` is `completed` or `failed` and `error_message` carries the cause of a failure", body = BackupResponse),
        (status = 404, description = "Backup not found"),
        (status = 409, description = "Another backup is already in progress"),
        (status = 500, description = "The run could not be started or its outcome could not be recorded")
    ),
    security(("bearer_auth" = []))
)]
pub async fn execute_backup(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<Json<BackupResponse>> {
    // Two distinct handles, deliberately (#3171):
    //  * `archive_root` is the prefix-less handle backup ARCHIVES have always
    //    been written to/read from; it must stay prefix-less or existing
    //    archives become unreachable.
    //  * `source` reads ARTIFACT BYTES and must carry the configured
    //    `S3_PREFIX`, because that is where primary storage wrote them.
    let archive_root = Arc::new(StorageService::from_config(&state.config).await?);
    let archive_storage =
        StorageService::backup_archive_from_config(&state.config, &archive_root).await?;
    let source = Arc::new(StorageService::artifact_source_from_config(&state.config).await?);
    let service = BackupService::with_archive_storage(state.db.clone(), source, archive_storage)
        .with_storage_registry(state.storage_registry.clone());

    // `execute_run`, not `execute`: a run that ends FAILED has already recorded
    // its own terminal state and the message naming what went wrong, and that
    // is what the caller is answered with. Collapsing it into an `Err` here
    // produced a bare `500 {"code":"INTERNAL_ERROR"}` whose body threw away the
    // very message the failure exists to deliver (#3327).
    let run = service.execute_run(id).await?;
    if let Some(ref message) = run.failure {
        tracing::warn!(
            backup_id = %id,
            "backup run finished in state failed: {}",
            message
        );
    }
    let backup = run.backup;

    Ok(Json(BackupResponse {
        id: backup.id,
        backup_type: format!("{:?}", backup.backup_type).to_lowercase(),
        status: backup.status.to_string(),
        storage_path: backup.storage_path,
        size_bytes: backup.size_bytes.unwrap_or(0),
        artifact_count: backup.artifact_count.unwrap_or(0),
        started_at: backup.started_at,
        completed_at: backup.completed_at,
        error_message: backup.error_message,
        created_by: backup.created_by,
        created_at: backup.created_at,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RestoreRequest {
    pub restore_database: Option<bool>,
    pub restore_artifacts: Option<bool>,
    pub target_repository_id: Option<Uuid>,
    /// Accept an archive whose integrity cannot be established (#3373).
    ///
    /// A restore refuses an archive it cannot check: since #3373 every backup
    /// records its payload checksum on the `backups` row, outside the archive,
    /// and the archive's contents are verified against it before any row is
    /// ingested. Archives captured before that column existed fall back to the
    /// checksum in their own manifest; one carrying neither cannot be verified
    /// at all, and this flag is the deliberate, audited way to restore it
    /// anyway. It never waives a checksum that is present and does not match.
    #[serde(default)]
    pub allow_unverified_archive: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RestoreResponse {
    pub tables_restored: Vec<String>,
    pub artifacts_restored: i32,
    pub errors: Vec<String>,
    /// What the archive's contents were checked against (#3373):
    /// `recorded` (the digest on the `backups` row, the strong case),
    /// `manifest` (the archive's own checksum -- detects corruption, not
    /// tampering), or `waived` (`allow_unverified_archive` was set).
    pub integrity_anchor: String,
    /// `completed` when nothing is missing, `partial` when `errors` names
    /// something the restore could not bring back (#5654). Clients must read
    /// this, not just the HTTP code.
    pub status: String,
    /// Categories of data the archive does not carry, so this restore did not
    /// restore them (#5654): e.g. `webhook_deliveries`, `package_metadata`.
    /// See `docs/operations/backup-and-restore.md`.
    pub excluded: Vec<String>,
}

/// Restore from backup
#[utoipa::path(
    post,
    path = "/backups/{id}/restore",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Backup ID")
    ),
    request_body = RestoreRequest,
    responses(
        (status = 200, description = "Restore ran; `status` is `completed` only when nothing \
                                      is missing, `partial` when `errors` names what did not \
                                      come back (e.g. artifact or blob bytes the archive lacks, \
                                      or the images of an archive from before 1.12.0)",
         body = RestoreResponse),
        (status = 400, description = "Archive integrity could not be established, or an \
                                      unsupported option was supplied"),
        (status = 404, description = "Backup not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn restore_backup(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
    Json(payload): Json<RestoreRequest>,
) -> Result<Json<RestoreResponse>> {
    // As in `execute_backup`: archives keep the prefix-less handle, artifact
    // bytes are restored through the prefixed artifact-source handle so they
    // land at the keys the rest of the system reads them from (#3171).
    let archive_root = Arc::new(
        StorageService::from_config(&state.config)
            .await
            .map_err(|e: AppError| e)?,
    );
    let archive_storage =
        StorageService::backup_archive_from_config(&state.config, &archive_root).await?;
    let source = Arc::new(StorageService::artifact_source_from_config(&state.config).await?);
    let service = BackupService::with_archive_storage(state.db.clone(), source, archive_storage)
        .with_storage_registry(state.storage_registry.clone());

    let options = RestoreOptions {
        restore_database: payload.restore_database.unwrap_or(true),
        restore_artifacts: payload.restore_artifacts.unwrap_or(true),
        target_repository_id: payload.target_repository_id,
        allow_unverified_archive: payload.allow_unverified_archive,
        actor: Some(auth.user_id),
    };

    let result = service.restore(id, options).await?;

    Ok(Json(RestoreResponse {
        tables_restored: result.tables_restored,
        artifacts_restored: result.artifacts_restored,
        errors: result.errors,
        integrity_anchor: result.integrity_anchor.to_string(),
        status: result.status.to_string(),
        excluded: result.excluded,
    }))
}

/// Cancel a running backup
#[utoipa::path(
    post,
    path = "/backups/{id}/cancel",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Backup ID")
    ),
    responses(
        (status = 200, description = "Backup cancelled"),
        (status = 404, description = "Backup not found"),
        (status = 409, description = "Backup is not in a cancellable state"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn cancel_backup(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    let storage = Arc::new(StorageService::from_config(&state.config).await?);
    let service = BackupService::new(state.db.clone(), storage);

    service.cancel(id).await?;
    Ok(())
}

/// Delete a backup
#[utoipa::path(
    delete,
    path = "/backups/{id}",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(
        ("id" = Uuid, Path, description = "Backup ID")
    ),
    responses(
        (status = 200, description = "Backup deleted"),
        (status = 404, description = "Backup not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_backup(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Path(id): Path<Uuid>,
) -> Result<()> {
    let storage = Arc::new(StorageService::from_config(&state.config).await?);
    let archive_storage =
        StorageService::backup_archive_from_config(&state.config, &storage).await?;
    let service = BackupService::with_archive_storage(state.db.clone(), storage, archive_storage);

    service.delete(id).await?;
    Ok(())
}

/// `GET /api/v1/admin/settings` (#5652): the settings in force. Every field is
/// the value the server applies, not merely what was last stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SystemSettings {
    /// Read-only (`STORAGE_BACKEND`).
    pub storage_backend: String,
    /// Read-only (`STORAGE_PATH`).
    pub storage_path: String,
    /// Read-only deployment environment name, sourced from the `ENVIRONMENT`
    /// config value.
    #[serde(default)]
    pub environment: String,
    /// Read-only: the upload size limit in force, from `MAX_UPLOAD_SIZE`
    /// (bytes, `0` = no limit). It cannot be changed through this API.
    pub max_upload_size_bytes: i64,
    /// Backup retention window in days, applied by `POST /api/v1/admin/cleanup`
    /// with `cleanup_old_backups`: completed backups older than this, beyond
    /// the newest `backup_retention_count`, are deleted. `0..=36500`.
    pub retention_days: i32,
    /// `audit_log` retention in days, applied hourly; `0` = off. `0..=36500`.
    pub audit_retention_days: i32,
    /// Completed backups `POST /api/v1/admin/cleanup` always keeps. `1..=10000`.
    pub backup_retention_count: i32,
    /// Minutes without a heartbeat after which a peer is marked offline, by
    /// the background detector and by `POST /api/v1/admin/cleanup`.
    /// `1..=10080`. `PEER_STALE_THRESHOLD_MINUTES` pins it when set.
    pub edge_stale_threshold_minutes: i32,
    /// Build records that finished (or, never finished, were created) more
    /// than this many days ago are deleted hourly, `0` = off. `0..=36500`.
    #[serde(default)]
    pub build_retention_days: i32,
    /// Only the newest this many finished builds per build name and owner are kept,
    /// applied hourly, `0` = off. `0..=100000`.
    #[serde(default)]
    pub build_retention_keep_last: i32,
    /// Template for the "request an exception" link every gate refusal carries
    /// (`security.exception_request_url`). Absent/empty falls back to the
    /// AK-native deep link, which needs `AK_EXTERNAL_URL`; where that is unset
    /// the fallback yields nothing and refusals carry no link at all, so this
    /// is the only way to turn the link on for such a deployment.
    #[serde(default)]
    pub exception_request_url: Option<String>,
}

/// `POST /api/v1/admin/settings` body (#5652). Every field is optional: an
/// absent one keeps its value. The read-only fields of [`SystemSettings`] may
/// be sent back unchanged (so a client can post the `GET` body); a different
/// value is refused with `400`. `allow_anonymous_download` was never enforced
/// and has been removed: sending it is a `400` (use the guest-access setting).
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct UpdateSystemSettingsRequest {
    // `storage_backend`, `storage_path` and `environment` are read-only and
    // ignored when sent (like any other unknown field).
    /// Read-only: accepted only when equal to the value in force.
    pub max_upload_size_bytes: Option<i64>,
    pub retention_days: Option<i32>,
    pub audit_retention_days: Option<i32>,
    pub backup_retention_count: Option<i32>,
    pub edge_stale_threshold_minutes: Option<i32>,
    pub build_retention_days: Option<i32>,
    pub build_retention_keep_last: Option<i32>,
    /// Exception request link template; an empty string clears it.
    pub exception_request_url: Option<String>,
}

/// Fields removed from `POST /api/v1/admin/settings` (#5652), with the reason
/// the `400` gives.
const REMOVED_SETTINGS: &[(&str, &str)] = &[(
    "allow_anonymous_download",
    "allow_anonymous_download was never enforced and has been removed; anonymous \
     access is the guest-access setting (PATCH /api/v1/admin/settings/system \
     `guest_access_enabled`, or AK_GUEST_ACCESS_ENABLED)",
)];

/// The writable settings: `(key, min, max)`.
const SETTING_RANGES: &[(&str, i64, i64)] = &[
    ("retention_days", 0, 36_500),
    ("audit_retention_days", 0, 36_500),
    ("backup_retention_count", 1, 10_000),
    ("edge_stale_threshold_minutes", 1, 10_080),
    (
        crate::services::build_retention::BUILD_RETENTION_DAYS_SETTING,
        0,
        crate::services::build_retention::BUILD_RETENTION_MAX_DAYS as i64,
    ),
    (
        crate::services::build_retention::BUILD_RETENTION_KEEP_LAST_SETTING,
        0,
        100_000,
    ),
];

/// Defaults for a writable setting that was never stored.
const DEFAULT_RETENTION_DAYS: i32 = 365;
/// #4718: retention is off (0) until a period is saved.
const DEFAULT_AUDIT_RETENTION_DAYS: i32 = 0;
const DEFAULT_BACKUP_RETENTION_COUNT: i32 = 10;

fn effective_upload_limit(state: &SharedState) -> i64 {
    i64::try_from(state.config.max_upload_size_bytes).unwrap_or(i64::MAX)
}

fn stored_i32(value: &serde_json::Value, default: i32) -> i32 {
    value
        .as_i64()
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(default)
}

/// Get system settings
#[utoipa::path(
    get,
    path = "/settings",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "System settings in force", body = SystemSettings),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_settings(State(state): State<SharedState>) -> Result<Json<SystemSettings>> {
    let settings = sqlx::query_as!(
        SystemSettingsRow,
        r#"
        SELECT key, value
        FROM system_settings
        WHERE key IN (
            'allow_anonymous_download',
            'max_upload_size_bytes',
            'retention_days',
            'audit_retention_days',
            'backup_retention_count',
            'edge_stale_threshold_minutes'
        )
        "#
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let env_threshold = crate::services::sync_worker::stale_threshold_from_env();
    let mut stored_threshold = None;
    let mut result = SystemSettings {
        storage_backend: state.config.storage_backend.clone(),
        storage_path: state.config.storage_path.clone(),
        environment: state.config.environment.clone(),
        // #5652: the limit in force, not a stored value nothing reads.
        max_upload_size_bytes: effective_upload_limit(&state),
        retention_days: DEFAULT_RETENTION_DAYS,
        audit_retention_days: DEFAULT_AUDIT_RETENTION_DAYS,
        backup_retention_count: DEFAULT_BACKUP_RETENTION_COUNT,
        edge_stale_threshold_minutes: 0,
        build_retention_days: 0,
        build_retention_keep_last: 0,
        exception_request_url: None,
    };

    let build_retention = crate::services::build_retention::configured_policy(&state.db).await?;
    result.build_retention_days = build_retention.days.unwrap_or(0);
    result.build_retention_keep_last = build_retention.keep_last.unwrap_or(0);
    // Read separately and WITHOUT the macro on purpose: widening the key list
    // in the `query_as!` above would invalidate its committed `.sqlx` entry,
    // and regenerating that cache is lossy.
    result.exception_request_url = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT value FROM system_settings WHERE key = $1",
    )
    .bind(crate::services::exception_queue::EXCEPTION_URL_SETTING_KEY)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .and_then(|v| v.as_str().map(str::to_string));

    for row in settings {
        match row.key.as_str() {
            "retention_days" => {
                result.retention_days = stored_i32(&row.value, result.retention_days);
            }
            "audit_retention_days" => {
                result.audit_retention_days = stored_i32(&row.value, result.audit_retention_days);
            }
            "backup_retention_count" => {
                result.backup_retention_count =
                    stored_i32(&row.value, result.backup_retention_count);
            }
            "edge_stale_threshold_minutes" => stored_threshold = Some(row.value),
            // `allow_anonymous_download` and `max_upload_size_bytes` rows
            // were never read by anything (#5652); left in place, ignored.
            _ => {}
        }
    }
    result.edge_stale_threshold_minutes = crate::services::sync_worker::resolve_stale_threshold(
        env_threshold,
        stored_threshold.as_ref(),
    );

    Ok(Json(result))
}

struct SystemSettingsRow {
    key: String,
    value: serde_json::Value,
}

/// Validate an update against the settings in force; `400` naming the field.
fn validate_settings_update(
    body: &serde_json::Value,
    request: &UpdateSystemSettingsRequest,
    current: &SystemSettings,
    stale_threshold_pinned: bool,
) -> Result<()> {
    if let Some(obj) = body.as_object() {
        for (field, reason) in REMOVED_SETTINGS {
            if obj.contains_key(*field) {
                return Err(AppError::Validation((*reason).to_string()));
            }
        }
    }
    if let Some(bytes) = request.max_upload_size_bytes {
        if bytes != current.max_upload_size_bytes {
            return Err(AppError::Validation(format!(
                "max_upload_size_bytes is read-only: the upload limit is set by the \
                 MAX_UPLOAD_SIZE environment variable (in force: {} bytes)",
                current.max_upload_size_bytes
            )));
        }
    }
    // Only a value that changes is range-checked (and written): posting back
    // a `GET` body that carries an out-of-range value stored before 1.12.0
    // changes nothing and is not refused for it.
    for (key, _, v) in changed_settings(request, current) {
        let Some((_, min, max)) = SETTING_RANGES.iter().find(|(k, _, _)| *k == key) else {
            continue;
        };
        if i64::from(v) < *min || i64::from(v) > *max {
            return Err(AppError::Validation(format!(
                "{key} must be between {min} and {max}, got {v}"
            )));
        }
    }
    if let Some((_, after)) = changed_exception_request_url(request, current) {
        crate::services::exception_queue::validate_url_template(&after)?;
    }
    if let Some(v) = request.edge_stale_threshold_minutes {
        if stale_threshold_pinned && v != current.edge_stale_threshold_minutes {
            return Err(AppError::Validation(format!(
                "edge_stale_threshold_minutes is pinned by the PEER_STALE_THRESHOLD_MINUTES \
                 environment variable (in force: {} minutes)",
                current.edge_stale_threshold_minutes
            )));
        }
    }
    Ok(())
}

/// The writable settings the update changes: `(key, before, after)`.
fn changed_settings(
    request: &UpdateSystemSettingsRequest,
    current: &SystemSettings,
) -> Vec<(&'static str, i32, i32)> {
    [
        (
            "retention_days",
            current.retention_days,
            request.retention_days,
        ),
        (
            "audit_retention_days",
            current.audit_retention_days,
            request.audit_retention_days,
        ),
        (
            "backup_retention_count",
            current.backup_retention_count,
            request.backup_retention_count,
        ),
        (
            "edge_stale_threshold_minutes",
            current.edge_stale_threshold_minutes,
            request.edge_stale_threshold_minutes,
        ),
        (
            crate::services::build_retention::BUILD_RETENTION_DAYS_SETTING,
            current.build_retention_days,
            request.build_retention_days,
        ),
        (
            crate::services::build_retention::BUILD_RETENTION_KEEP_LAST_SETTING,
            current.build_retention_keep_last,
            request.build_retention_keep_last,
        ),
    ]
    .into_iter()
    .filter_map(|(key, before, after)| match after {
        Some(after) if after != before => Some((key, before, after)),
        _ => None,
    })
    .collect()
}

/// `SETTING_CHANGED` details for one `POST /api/v1/admin/settings` field.
fn system_setting_audit_details(key: &str, before: i32, after: i32) -> serde_json::Value {
    serde_json::json!({
        "key": key,
        "old_value": before.to_string(),
        "new_value": after.to_string(),
        "setting": key,
        "from": before,
        "to": after,
    })
}

/// Update system settings
///
/// Partial update: absent fields keep their value. Values are range-checked,
/// read-only fields may only be echoed back unchanged, and each changed field
/// writes one `SETTING_CHANGED` audit row (#5652).
#[utoipa::path(
    post,
    path = "/settings",
    context_path = "/api/v1/admin",
    tag = "admin",
    request_body = UpdateSystemSettingsRequest,
    responses(
        (status = 200, description = "Settings updated; the settings in force", body = SystemSettings),
        (status = 400, description = "A value is out of range, a read-only field differs from the value in force, or a removed field was sent", body = crate::api::openapi::ErrorResponse),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_settings(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<SystemSettings>> {
    let request: UpdateSystemSettingsRequest = serde_json::from_value(body.clone())
        .map_err(|e| AppError::Validation(format!("invalid settings body: {e}")))?;
    let current = get_settings(State(state.clone())).await?.0;
    let pinned = crate::services::sync_worker::stale_threshold_from_env().is_some();
    validate_settings_update(&body, &request, &current, pinned)?;

    for (key, before, after) in changed_settings(&request, &current) {
        sqlx::query!(
            r#"
            INSERT INTO system_settings (key, value)
            VALUES ($1, $2)
            ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()
            "#,
            key,
            serde_json::json!(after)
        )
        .execute(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        audit_setting_changed(
            &state,
            &auth,
            key,
            system_setting_audit_details(key, before, after),
        )
        .await;
    }

    if let Some((before, after)) = changed_exception_request_url(&request, &current) {
        let key = crate::services::exception_queue::EXCEPTION_URL_SETTING_KEY;
        sqlx::query(
            "INSERT INTO system_settings (key, value) VALUES ($1, $2) \
             ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()",
        )
        .bind(key)
        .bind(serde_json::json!(after))
        .execute(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        audit_setting_changed(
            &state,
            &auth,
            key,
            serde_json::json!({
                "key": key,
                "old_value": before,
                "new_value": after,
                "setting": key,
                "from": before,
                "to": after,
            }),
        )
        .await;
    }

    get_settings(State(state)).await
}

/// `(before, after)` when the update changes the exception request link. The
/// value is trimmed, and an unset link reads as the empty string.
fn changed_exception_request_url(
    request: &UpdateSystemSettingsRequest,
    current: &SystemSettings,
) -> Option<(String, String)> {
    let after = request.exception_request_url.as_deref()?.trim().to_string();
    let before = current.exception_request_url.clone().unwrap_or_default();
    (after != before).then_some((before, after))
}

// ---------------------------------------------------------------------------
// TOTP (2FA) enforcement policy (#2805)
// ---------------------------------------------------------------------------

/// Current 2FA enforcement policy plus the context an operator needs before
/// tightening it.
#[derive(Debug, Serialize, ToSchema)]
pub struct TotpPolicyResponse {
    /// The policy in force.
    pub policy: TotpPolicy,
    /// Whether it comes from the `TOTP_POLICY` environment variable (in which
    /// case `PUT` is refused) or from the database.
    pub source: TotpPolicySource,
    /// Whether `PUT` can change the policy at all right now.
    pub editable: bool,
    /// Local (password-authenticating, non-service) administrators.
    pub local_admins: i64,
    /// How many of those already have TOTP enabled. Under
    /// `required_for_admins`, `local_admins - local_admins_with_totp` is the
    /// number of administrators who will be sent through forced enrollment at
    /// their next sign-in.
    pub local_admins_with_totp: i64,
    /// Local (password-authenticating, non-service) users, admins included.
    pub local_users: i64,
    /// How many of those already have TOTP enabled.
    pub local_users_with_totp: i64,
    /// Whether the *calling* administrator has TOTP enabled. Tightening the
    /// policy requires this.
    pub caller_totp_enabled: bool,
}

/// Request body for `PUT /admin/settings/totp-policy`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTotpPolicyRequest {
    pub policy: TotpPolicy,
}

/// Counts of local (password) accounts and how many have TOTP enrolled.
struct LocalTotpCounts {
    admins: i64,
    admins_with_totp: i64,
    users: i64,
    users_with_totp: i64,
}

/// Population the policy can actually apply to: active, local-provider,
/// non-service accounts. SSO/LDAP/CI users and service accounts are exempt, so
/// counting them here would overstate the blast radius of a policy change.
async fn local_totp_counts(db: &sqlx::PgPool) -> Result<LocalTotpCounts> {
    let row = sqlx::query!(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE is_admin)                     as "admins!",
            COUNT(*) FILTER (WHERE is_admin AND totp_enabled)    as "admins_with_totp!",
            COUNT(*)                                             as "users!",
            COUNT(*) FILTER (WHERE totp_enabled)                 as "users_with_totp!"
        FROM users
        WHERE is_active = true
          AND is_service_account = false
          AND auth_provider = 'local'
        "#
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(LocalTotpCounts {
        admins: row.admins,
        admins_with_totp: row.admins_with_totp,
        users: row.users,
        users_with_totp: row.users_with_totp,
    })
}

async fn build_totp_policy_response(
    state: &SharedState,
    caller_id: Uuid,
) -> Result<TotpPolicyResponse> {
    let (policy, source) = totp_policy::effective_policy(&state.db, state.config.totp_policy).await;
    let counts = local_totp_counts(&state.db).await?;
    let caller_totp_enabled =
        sqlx::query_scalar!("SELECT totp_enabled FROM users WHERE id = $1", caller_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .unwrap_or(false);

    Ok(TotpPolicyResponse {
        policy,
        source,
        editable: source == TotpPolicySource::Database,
        local_admins: counts.admins,
        local_admins_with_totp: counts.admins_with_totp,
        local_users: counts.users,
        local_users_with_totp: counts.users_with_totp,
        caller_totp_enabled,
    })
}

/// Read the system-wide 2FA enforcement policy.
#[utoipa::path(
    get,
    path = "/settings/totp-policy",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "Current 2FA enforcement policy", body = TotpPolicyResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_totp_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<TotpPolicyResponse>> {
    Ok(Json(
        build_totp_policy_response(&state, auth.user_id).await?,
    ))
}

/// Change the system-wide 2FA enforcement policy.
///
/// Tightening the policy requires the calling administrator to have TOTP
/// enabled — that is the lockout-safety guard: it guarantees at least one
/// administrator whose (pre-existing, already-working) sign-in path survives the
/// change. Loosening is never refused. A policy change does **not** invalidate
/// existing sessions or refresh tokens; it takes effect at the next interactive
/// password login, so the administrator making the change keeps their session.
#[utoipa::path(
    put,
    path = "/settings/totp-policy",
    context_path = "/api/v1/admin",
    tag = "admin",
    request_body = UpdateTotpPolicyRequest,
    responses(
        (status = 200, description = "Policy updated", body = TotpPolicyResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Refused: policy pinned by TOTP_POLICY, or the calling admin has not enrolled in TOTP", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_totp_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<UpdateTotpPolicyRequest>,
) -> Result<Json<TotpPolicyResponse>> {
    let current = build_totp_policy_response(&state, auth.user_id).await?;

    if let Err(refusal) = check_policy_activation(
        current.policy,
        payload.policy,
        current.source == TotpPolicySource::Environment,
        current.caller_totp_enabled,
    ) {
        return Err(AppError::Conflict(refusal.message().to_string()));
    }

    totp_policy::store_policy(&state.db, payload.policy, auth.user_id).await?;

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::new(AuditAction::TotpPolicyChanged, ResourceType::User)
            .user(auth.user_id)
            .resource(auth.user_id)
            .actor_name(&auth.username)
            .details(serde_json::json!({
                "from": current.policy.as_str(),
                "to": payload.policy.as_str(),
                "local_admins": current.local_admins,
                "local_admins_with_totp": current.local_admins_with_totp,
            })),
    )
    .await;

    Ok(Json(
        build_totp_policy_response(&state, auth.user_id).await?,
    ))
}

// ---------------------------------------------------------------------------
// Runtime system settings: guest access (#867), hidden navigation (#4574)
// ---------------------------------------------------------------------------

/// Runtime-managed system settings: guest access and the web UI navigation
/// entries hidden for every user.
#[derive(Debug, Serialize, ToSchema)]
pub struct RuntimeSettingsResponse {
    /// Whether anonymous (unauthenticated) access is allowed right now. This
    /// is the value the guest-access guard enforces.
    pub guest_access_enabled: bool,
    /// Where that value comes from: `environment` (`AK_GUEST_ACCESS_ENABLED`
    /// set explicitly -- it wins), `database` (set through this API) or
    /// `default` (neither; guests allowed).
    pub guest_access_source: GuestAccessSource,
    /// The value stored through this API, if any. Reported even while the
    /// environment pins the setting: it takes over once the env var is unset.
    pub guest_access_stored: Option<bool>,
    /// Whether a `PATCH` changes the effective value now. `false` while
    /// `AK_GUEST_ACCESS_ENABLED` pins it; the write is still stored.
    pub guest_access_editable: bool,
    /// Web UI navigation entries hidden for every user (#4574). Display only:
    /// a hidden page stays reachable by URL and keeps its permission checks.
    /// Empty (the default) means every entry is shown.
    pub hidden_nav_items: Vec<String>,
    /// Whether every scheduled job that contacts an upstream on its own is
    /// paused (#5288): curation sync, environment re-evaluation, the npm
    /// replication feed, peer replication transfers and scheduled `mirror`
    /// passes (#5342).
    pub upstream_jobs_paused: bool,
    /// Where that value comes from: `environment` (`UPSTREAM_JOBS_PAUSED=true`
    /// pins it on), `database` (set through this API), `default` (neither) or
    /// `unavailable`.
    pub upstream_jobs_paused_source: UpstreamPauseSource,
    /// The value stored through this API, if any.
    pub upstream_jobs_paused_stored: Option<bool>,
}

/// Request body for `PATCH /admin/settings/system`. Omitted fields are left
/// unchanged; unknown fields are rejected so a typo is not a silent no-op.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateRuntimeSettingsRequest {
    /// Allow (`true`) or refuse (`false`) anonymous access server-wide.
    pub guest_access_enabled: Option<bool>,
    /// Replace the list of web UI navigation entries hidden for every user
    /// (#4574). The identifiers are opaque to the server (the web UI sends
    /// route paths such as `/peers`); each must be 1-128 characters of ASCII
    /// letters, digits, `/`, `-`, `_` or `.`, at most 200 entries. An empty
    /// list shows every entry again.
    pub hidden_nav_items: Option<Vec<String>>,
    /// Pause (`true`) or resume (`false`) every scheduled job that contacts an
    /// upstream (#5288). Takes effect on each job's next tick. While
    /// `UPSTREAM_JOBS_PAUSED=true` the jobs stay paused whatever is stored.
    pub upstream_jobs_paused: Option<bool>,
}

fn runtime_settings_response(
    resolved: ResolvedGuestAccess,
    pinned: bool,
    hidden_nav_items: Vec<String>,
    upstream: UpstreamPauseState,
) -> RuntimeSettingsResponse {
    RuntimeSettingsResponse {
        guest_access_enabled: resolved.enabled,
        guest_access_source: resolved.source,
        guest_access_stored: resolved.stored,
        guest_access_editable: !pinned,
        hidden_nav_items,
        upstream_jobs_paused: upstream.paused,
        upstream_jobs_paused_source: upstream.source,
        upstream_jobs_paused_stored: upstream.stored,
    }
}

/// Fresh read of the #5288 switch for the admin endpoints; a read error is a
/// 503, as for [`read_hidden_nav_items`].
async fn read_upstream_pause(db: &sqlx::PgPool) -> Result<UpstreamPauseState> {
    upstream_pause::try_state(db).await.map_err(|e| {
        tracing::warn!(error = %e, "failed to read the upstream_jobs_paused setting");
        AppError::ServiceUnavailable(
            "the upstream_jobs_paused setting could not be read; retry shortly".to_string(),
        )
    })
}

/// Audit `details` for an `upstream_jobs_paused` write (#5288).
fn upstream_pause_audit_details(
    before: UpstreamPauseState,
    after: UpstreamPauseState,
) -> serde_json::Value {
    serde_json::json!({
        "setting": upstream_pause::UPSTREAM_JOBS_PAUSED_SETTING,
        "from": before.paused,
        "to": after.paused,
        "stored_from": before.stored,
        "stored_to": after.stored,
        "source": after.source,
    })
}

/// Write a `SETTING_CHANGED` audit entry for a runtime setting. The resource
/// is the acting admin, as for every runtime-settings write.
async fn audit_setting_changed(
    state: &SharedState,
    auth: &AuthExtension,
    key: &str,
    details: serde_json::Value,
) {
    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::new(AuditAction::SettingChanged, ResourceType::Setting)
            .user(auth.user_id)
            .resource(auth.user_id)
            .actor_name(&auth.username)
            .resource_name(key)
            .details(details),
    )
    .await;
}

/// Audit `details` for a hidden-navigation write (#4574).
fn hidden_nav_items_audit_details(before: &[String], after: &[String]) -> serde_json::Value {
    serde_json::json!({
        "setting": hidden_nav_items::HIDDEN_NAV_ITEMS_SETTING_KEY,
        "from": before,
        "to": after,
    })
}

/// Fresh read of the hidden navigation entries for the admin endpoints. Like
/// [`read_guest_access`], a database error is a 503 here: the admin form must
/// not be seeded from a guessed value. (`/system/config` fails open instead.)
async fn read_hidden_nav_items(db: &sqlx::PgPool) -> Result<Vec<String>> {
    hidden_nav_items::try_load(db).await.map_err(|e| {
        tracing::warn!(error = %e, "failed to read the hidden navigation items");
        AppError::ServiceUnavailable(
            "the navigation setting could not be read; retry shortly".to_string(),
        )
    })
}

/// Audit `details` for a guest-access write: old -> new effective value, the
/// stored value before/after, and the source after the write (so an entry
/// written while the env var pins the value says it changed nothing yet).
fn guest_access_audit_details(
    before: ResolvedGuestAccess,
    after: ResolvedGuestAccess,
) -> serde_json::Value {
    serde_json::json!({
        "setting": GUEST_ACCESS_SETTING_KEY,
        "from": before.enabled,
        "to": after.enabled,
        "stored_from": before.stored,
        "stored_to": after.stored,
        "source": after.source,
        "effective_changed": before.enabled != after.enabled,
    })
}

/// Fresh read of the guest-access setting for the admin endpoints. A database
/// error is a 503, never the cached or fail-closed fallback the guard serves:
/// an admin must not be shown (or audit against) a value that was not read.
async fn read_guest_access(
    policy: &crate::services::guest_access_policy::GuestAccessPolicy,
) -> Result<ResolvedGuestAccess> {
    policy.try_refresh().await.map_err(|e| {
        tracing::warn!(error = %e, "failed to read the guest-access setting");
        AppError::ServiceUnavailable(
            "the guest-access setting could not be read; retry shortly".to_string(),
        )
    })
}

/// Read the runtime system settings (guest access and its source, hidden
/// navigation entries).
#[utoipa::path(
    get,
    path = "/settings/system",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "Runtime system settings", body = RuntimeSettingsResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 503, description = "The setting could not be read", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_runtime_settings(
    State(state): State<SharedState>,
) -> Result<Json<RuntimeSettingsResponse>> {
    let policy = &state.guest_access_policy;
    // Bypass the cache: an operator checking the setting wants the database's
    // answer, not a cached or fallback one -- a read failure is a 503.
    let resolved = read_guest_access(policy).await?;
    let hidden = read_hidden_nav_items(&state.db).await?;
    let upstream = read_upstream_pause(&state.db).await?;
    Ok(Json(runtime_settings_response(
        resolved,
        policy.is_env_pinned(),
        hidden,
        upstream,
    )))
}

/// Change runtime system settings. Takes effect immediately: the replica that
/// serves the request enforces the new guest-access value on its next request,
/// and other replicas within the policy cache TTL (5 s). No restart.
///
/// `AK_GUEST_ACCESS_ENABLED`, when set explicitly, still wins (it is the
/// break-glass): the value is stored but `guest_access_editable` is `false`
/// and the effective value does not change until the env var is unset.
///
/// `hidden_nav_items` replaces the list of web UI navigation entries hidden
/// for every user. It is validated before anything is written, so an invalid
/// list leaves both settings untouched.
#[utoipa::path(
    patch,
    path = "/settings/system",
    context_path = "/api/v1/admin",
    tag = "admin",
    request_body = UpdateRuntimeSettingsRequest,
    responses(
        (status = 200, description = "Settings updated", body = RuntimeSettingsResponse),
        (status = 400, description = "No setting to update", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 503, description = "The setting could not be read", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_runtime_settings(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<UpdateRuntimeSettingsRequest>,
) -> Result<Json<RuntimeSettingsResponse>> {
    if payload.guest_access_enabled.is_none()
        && payload.hidden_nav_items.is_none()
        && payload.upstream_jobs_paused.is_none()
    {
        return Err(AppError::Validation(
            "no setting to update; supported fields: guest_access_enabled, hidden_nav_items, \
             upstream_jobs_paused"
                .to_string(),
        ));
    }
    let new_hidden = payload
        .hidden_nav_items
        .map(hidden_nav_items::normalize)
        .transpose()
        .map_err(AppError::Validation)?;

    let policy = &state.guest_access_policy;
    // Read both before writing either, so a failed read cannot leave one
    // setting written and the request reported as failed.
    let before = read_guest_access(policy).await?;
    let hidden_before = read_hidden_nav_items(&state.db).await?;
    let upstream_before = read_upstream_pause(&state.db).await?;

    let guest = match payload.guest_access_enabled {
        Some(enabled) => {
            let after = policy.store(enabled, auth.user_id).await?;
            audit_setting_changed(
                &state,
                &auth,
                GUEST_ACCESS_SETTING_KEY,
                guest_access_audit_details(before, after),
            )
            .await;
            after
        }
        None => before,
    };

    let hidden = match new_hidden {
        Some(items) => {
            hidden_nav_items::store(&state.db, &items, auth.user_id)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            audit_setting_changed(
                &state,
                &auth,
                hidden_nav_items::HIDDEN_NAV_ITEMS_SETTING_KEY,
                hidden_nav_items_audit_details(&hidden_before, &items),
            )
            .await;
            items
        }
        None => hidden_before,
    };

    let upstream = match payload.upstream_jobs_paused {
        Some(paused) => {
            upstream_pause::store(&state.db, paused, auth.user_id)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            let after = read_upstream_pause(&state.db).await?;
            audit_setting_changed(
                &state,
                &auth,
                upstream_pause::UPSTREAM_JOBS_PAUSED_SETTING,
                upstream_pause_audit_details(upstream_before, after),
            )
            .await;
            after
        }
        None => upstream_before,
    };

    Ok(Json(runtime_settings_response(
        guest,
        policy.is_env_pinned(),
        hidden,
        upstream,
    )))
}

// ---------------------------------------------------------------------------
// API token expiration policy (#3460)
// ---------------------------------------------------------------------------

/// Current API token expiration policy plus the inventory an operator needs
/// before (or after) tightening it: how many live tokens already exist with
/// no expiration. Enabling the policy never touches those rows — they are
/// surfaced here so an administrator can rotate them deliberately.
#[derive(Debug, Serialize, ToSchema)]
pub struct TokenPolicyResponse {
    /// The policy in force.
    pub policy: ApiTokenExpiryPolicy,
    /// Whether it comes from the `API_TOKEN_EXPIRATION_*` environment
    /// variables (in which case `PUT` is refused) or from the database.
    pub source: TokenPolicySource,
    /// Whether `PUT` can change the policy at all right now.
    pub editable: bool,
    /// Live (unrevoked, active-owner) never-expiring tokens held by regular
    /// users. These predate or bypass the policy and are unaffected by it;
    /// rotate them via the existing token-revocation endpoints.
    pub non_expiring_user_tokens: i64,
    /// Live never-expiring tokens held by service accounts (CI credentials —
    /// exempt from enforcement unless `apply_to_service_accounts` is set).
    pub non_expiring_service_account_tokens: i64,
}

/// Request body for `PUT /admin/settings/token-policy`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateTokenPolicyRequest {
    pub policy: ApiTokenExpiryPolicy,
}

/// Live never-expiring tokens, split by holder class (users vs service
/// accounts), counting only tokens that can still authenticate (unrevoked,
/// owner active).
async fn live_non_expiring_token_counts(db: &sqlx::PgPool) -> Result<(i64, i64)> {
    let row: (i64, i64) = sqlx::query_as(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE NOT u.is_service_account),
            COUNT(*) FILTER (WHERE u.is_service_account)
        FROM api_tokens at
        JOIN users u ON u.id = at.user_id
        WHERE at.expires_at IS NULL
          AND at.revoked_at IS NULL
          AND u.is_active
        "#,
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(row)
}

async fn build_token_policy_response(state: &SharedState) -> Result<TokenPolicyResponse> {
    let (policy, source) =
        token_expiry_policy::effective_policy(&state.db, state.config.api_token_expiry_policy)
            .await;
    let (users, service_accounts) = live_non_expiring_token_counts(&state.db).await?;
    Ok(TokenPolicyResponse {
        policy,
        source,
        editable: source == TokenPolicySource::Database,
        non_expiring_user_tokens: users,
        non_expiring_service_account_tokens: service_accounts,
    })
}

/// Read the API token expiration policy.
#[utoipa::path(
    get,
    path = "/settings/token-policy",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "Current API token expiration policy", body = TokenPolicyResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_token_policy(
    State(state): State<SharedState>,
) -> Result<Json<TokenPolicyResponse>> {
    Ok(Json(build_token_policy_response(&state).await?))
}

/// Change the API token expiration policy.
///
/// Takes effect immediately for NEW token mints only; tokens that already
/// exist keep whatever `expires_at` (including none) they were minted with,
/// so enabling enforcement can never invalidate a credential a pipeline is
/// already running on. The response's `non_expiring_*` counts are the
/// inventory to rotate manually if the security posture requires it.
#[utoipa::path(
    put,
    path = "/settings/token-policy",
    context_path = "/api/v1/admin",
    tag = "admin",
    request_body = UpdateTokenPolicyRequest,
    responses(
        (status = 200, description = "Policy updated", body = TokenPolicyResponse),
        (status = 400, description = "Inconsistent policy (range/default contradiction)", body = crate::api::openapi::ErrorResponse),
        (status = 403, description = "Admin privileges required", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Refused: policy pinned by API_TOKEN_EXPIRATION_* environment variables", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_token_policy(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(payload): Json<UpdateTokenPolicyRequest>,
) -> Result<Json<TokenPolicyResponse>> {
    let current = build_token_policy_response(&state).await?;
    if current.source == TokenPolicySource::Environment {
        return Err(AppError::Conflict(
            "The API token expiration policy is pinned by the API_TOKEN_EXPIRATION_* \
             environment variables and cannot be changed through the API. Unset \
             API_TOKEN_EXPIRATION_REQUIRED and restart to manage it here."
                .to_string(),
        ));
    }
    payload.policy.validate().map_err(AppError::Validation)?;

    token_expiry_policy::store_policy(&state.db, &payload.policy, auth.user_id).await?;

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::new(AuditAction::ApiTokenPolicyChanged, ResourceType::User)
            .user(auth.user_id)
            .resource(auth.user_id)
            .actor_name(&auth.username)
            .details(serde_json::json!({
                "from": current.policy,
                "to": payload.policy,
                "non_expiring_user_tokens": current.non_expiring_user_tokens,
                "non_expiring_service_account_tokens":
                    current.non_expiring_service_account_tokens,
            })),
    )
    .await;

    Ok(Json(build_token_policy_response(&state).await?))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SystemStats {
    pub total_repositories: i64,
    /// Rows in `artifacts` (for OCI repositories that is manifests only —
    /// layer/config blobs are content-addressed objects, not artifacts).
    /// Unlike the byte total, this count still includes legacy backfilled
    /// `proxy-cache/%` rows.
    pub total_artifacts: i64,
    /// All stored bytes, summed from `repository_usage_ledger`
    /// (`hosted_bytes + proxy_bytes + oci_bytes`) — the same source the
    /// per-repository `storage_used_bytes` figures are read from, so the
    /// dashboard total is consistent with the per-repo column by
    /// construction (#3134). Includes OCI layer/config blob bytes
    /// (`oci_blobs`) and proxy-cached bytes; `proxy_storage_bytes` below is
    /// a *breakdown* of this total, not a disjoint bucket.
    pub total_storage_bytes: i64,
    /// Every recorded download: hosted artifact downloads
    /// (`download_statistics`) plus proxy pull-through serves
    /// (`proxy_download_statistics`). Before #4539 this counted hosted
    /// downloads only, so an all-proxy deployment reported zero.
    pub total_downloads: i64,
    /// Proxy pull-through serves. A **breakdown of** `total_downloads`, not a
    /// disjoint bucket (the same relation `proxy_storage_bytes` has to
    /// `total_storage_bytes`): hosted downloads are the difference (#4539).
    pub proxy_download_count: i64,
    pub total_users: i64,
    pub active_peers: i64,
    pub pending_sync_tasks: i64,
    /// Count of proxy-cached (pull-through) objects, tracked in
    /// `proxy_cache_artifacts` rather than `artifacts`. This COUNT is disjoint
    /// from `total_artifacts`, which reads only the hosted tables.
    pub proxy_artifact_count: i64,
    /// Bytes held by proxy-cached objects. Since #3134 this is a **breakdown
    /// of** `total_storage_bytes`, not a disjoint bucket: the ledger's
    /// `proxy_bytes` component is already inside that total, so a dashboard
    /// that adds the two double-counts the cache (#3650). The count above and
    /// the bytes here therefore do NOT compose the same way — only the count
    /// is disjoint.
    pub proxy_storage_bytes: i64,
    /// The instance storage quota against `total_storage_bytes`
    /// (`STORAGE_QUOTA_BYTES`; `enabled: false` when unset).
    pub storage_quota: crate::services::quota::StorageQuotaStatus,
    /// This month's download transfer against `TRANSFER_QUOTA_BYTES`.
    pub transfer_quota: crate::services::quota::TransferQuotaStatus,
    /// `MAX_UPLOAD_SIZE` in bytes (`0` = no limit).
    pub max_upload_bytes: u64,
    /// `QUOTA_HELP_URL`, when configured.
    pub quota_help_url: Option<String>,
}

/// Get system statistics
#[utoipa::path(
    get,
    path = "/stats",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "System statistics", body = SystemStats),
        (status = 403, description = "Admin privileges required, or the token is repository-scoped"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_system_stats(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<SystemStats>> {
    // Instance-wide totals across every repository (#4550).
    auth.require_unscoped_admin("instance-wide system statistics")?;
    let mut conn = state
        .db
        .acquire()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    let mut stats = collect_system_stats(&mut conn).await?;
    drop(conn);
    let quotas = crate::services::quota::QuotaOverview::collect(&state).await?;
    stats.storage_quota = quotas.storage_quota;
    stats.transfer_quota = quotas.transfer_quota;
    stats.max_upload_bytes = quotas.max_upload_bytes;
    stats.quota_help_url = quotas.quota_help_url;
    Ok(Json(stats))
}

/// The queries behind [`get_system_stats`], run over one connection.
///
/// Taking a connection rather than the pool lets a test run the handler's
/// exact queries inside its own REPEATABLE READ transaction, where rows
/// other tests commit concurrently are invisible, so its before/after deltas
/// are exact (#4250).
///
/// #3094: two statements, neither of which reads a large table. The four
/// counts that used to be a `COUNT(*)` over the catalogue and the download
/// history (`artifacts`, `proxy_cache_artifacts`, `download_statistics`,
/// `proxy_download_statistics`) come from the trigger-kept
/// `row_count_deltas` (migration 414, [`crate::services::row_counts`]). They
/// are exact, the same figures the live counts return; a table not seeded
/// yet (the first moments after the upgrade) falls back to its live count.
/// Everything else is small or indexed and is read in one statement: the
/// repository, user and online-peer counts, the pending sync tasks (a
/// partial index on `status = 'pending'`), and the byte totals from the
/// usage ledger (one row per repository).
async fn collect_system_stats(conn: &mut sqlx::PgConnection) -> Result<SystemStats> {
    use crate::services::row_counts;

    let counted = row_counts::read(&mut *conn).await?;

    // #3134: byte totals come from the usage ledger, not a raw `artifacts`
    // aggregate. The `artifacts` table holds no OCI layer/config blobs (only
    // manifests land there — blobs live in `oci_blobs`), so summing it
    // under-reported a docker repository by orders of magnitude. The ledger's
    // per-repository components are maintained by the migration-182 triggers
    // and trued up by `reconcile_all_usage_ledgers` from the authoritative
    // 3-way source sums (`artifacts` excluding legacy `proxy-cache/%` keys +
    // `proxy_cache_artifacts` + `oci_blobs`), and are exactly what the
    // per-repository `storage_used_bytes` column and quota admission already
    // read — one accounting implementation, so the dashboard total equals the
    // sum of the per-repo figures by construction. This is the logical
    // (per-repository) figure: a blob cross-repo-mounted into N repositories
    // counts once per repository, matching quota; physical dedup on shared
    // backends is the storage-GC footprint report's concern. Virtual
    // repositories own no rows in the source tables, so nothing is
    // double-counted (#2785).
    let (
        repo_count,
        user_count,
        active_edge_count,
        pending_sync_count,
        storage_total,
        storage_proxy,
    ): (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM repositories),
            (SELECT COUNT(*) FROM users),
            (SELECT COUNT(*) FROM peer_instances WHERE status = 'online'),
            (SELECT COUNT(*) FROM sync_tasks WHERE status = 'pending'),
            COALESCE(SUM(hosted_bytes + proxy_bytes + oci_bytes), 0)::BIGINT,
            COALESCE(SUM(proxy_bytes), 0)::BIGINT
        FROM repository_usage_ledger
        "#,
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let artifact_count = counted_or_live(conn, counted.artifacts, row_counts::ARTIFACTS).await?;
    let proxy_count = counted_or_live(
        conn,
        counted.proxy_cache_artifacts,
        row_counts::PROXY_CACHE_ARTIFACTS,
    )
    .await?;
    let hosted_download_count = counted_or_live(
        conn,
        counted.download_statistics,
        row_counts::DOWNLOAD_STATISTICS,
    )
    .await?;
    let proxy_download_count = counted_or_live(
        conn,
        counted.proxy_download_statistics,
        row_counts::PROXY_DOWNLOAD_STATISTICS,
    )
    .await?;
    Ok(SystemStats {
        total_repositories: repo_count,
        total_artifacts: artifact_count,
        total_storage_bytes: storage_total,
        total_downloads: hosted_download_count + proxy_download_count,
        proxy_download_count,
        total_users: user_count,
        active_peers: active_edge_count,
        pending_sync_tasks: pending_sync_count,
        proxy_artifact_count: proxy_count,
        proxy_storage_bytes: storage_proxy,
        // Filled in by `get_system_stats`, which holds the configuration.
        storage_quota: crate::services::quota::StorageQuotaStatus::unset(storage_total),
        transfer_quota: crate::services::quota::TransferQuotaStatus::unset(),
        max_upload_bytes: 0,
        quota_help_url: None,
    })
}

/// A trigger-kept count, or the live `COUNT(*)` for a table that has not
/// been seeded yet (#3094).
async fn counted_or_live(
    conn: &mut sqlx::PgConnection,
    counted: Option<i64>,
    table: crate::services::row_counts::CountedTable,
) -> Result<i64> {
    match counted {
        Some(n) => Ok(n),
        None => sqlx::query_scalar(table.live_count_sql)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string())),
    }
}

/// One repository's before/after in a ledger backfill (#3650).
#[derive(Debug, Serialize, ToSchema)]
pub struct LedgerBackfillRepository {
    pub repository_id: Uuid,
    pub repository_key: String,
    /// Ledger total before the backfill, or `null` when the repository had no
    /// ledger row at all. A database restored from backup is the `null` case:
    /// the restore inserts `artifacts` / `oci_blobs` / `proxy_cache_artifacts`
    /// rows without firing migration 182's triggers, so no ledger row is ever
    /// written for them.
    pub before_total_bytes: Option<i64>,
    /// Ledger total after the backfill: `hosted + proxy + oci`, the same sum
    /// `/admin/stats.total_storage_bytes` aggregates.
    pub after_total_bytes: i64,
    /// `artifacts` bytes, excluding soft-deleted rows and legacy
    /// `proxy-cache/%` keys — migration 182's `hosted_bytes` rule verbatim.
    pub after_hosted_bytes: i64,
    /// `proxy_cache_artifacts` bytes (every row counts). A breakdown of
    /// `after_total_bytes`, not a disjoint bucket.
    pub after_proxy_bytes: i64,
    /// `oci_blobs` bytes (every row counts; a `pending_delete_at` marker is
    /// not a deletion and does not change the figure).
    pub after_oci_bytes: i64,
    /// `after_total_bytes - before_total_bytes`, counting a missing row as 0.
    pub drift_bytes: i64,
}

/// Result of `POST /api/v1/admin/storage/ledger/backfill` (#3650).
#[derive(Debug, Serialize, ToSchema)]
pub struct LedgerBackfillResponse {
    pub repositories_checked: i64,
    /// Repositories whose ledger total changed.
    pub repositories_repaired: i64,
    /// Repositories deleted between the scan and their recompute. Not an
    /// error — the ledger row went with them.
    pub repositories_skipped: i64,
    /// Sum of the absolute per-repository corrections, in bytes.
    pub total_drift_bytes: i64,
    /// `/admin/stats.total_storage_bytes` as it read before the backfill.
    pub before_total_storage_bytes: i64,
    /// `/admin/stats.total_storage_bytes` as it reads after the backfill.
    pub after_total_storage_bytes: i64,
    /// Per-repository detail, ordered by repository key.
    pub repositories: Vec<LedgerBackfillRepository>,
}

/// Recompute `repository_usage_ledger` from the authoritative source tables.
///
/// **When you need this.** The ledger is maintained by migration 182's
/// row-level triggers, and `/admin/stats.total_storage_bytes` sums it (#3134).
/// A database **restored from backup** inserts its rows without firing those
/// triggers, so nothing populates the ledger for the restored catalogue and
/// the storage headline reflects only what the instance has written *since*
/// the restore — it can understate the real figure by orders of magnitude.
/// The blobs are present and served correctly; only the accounting is wrong.
/// Run this once after a restore.
///
/// **What it recomputes**, mirroring the ledger trigger rules exactly
/// (migration 182, amended by 288): `hosted_bytes` = `artifacts` with
/// `is_deleted = false`, `storage_key NOT LIKE 'proxy-cache/%'` and
/// `storage_key NOT LIKE 'oci-manifests/%'` (an OCI manifest row records the
/// image size, whose bytes `oci_bytes` already counts, #4483); `proxy_bytes` = every
/// `proxy_cache_artifacts` row; `oci_bytes` = every `oci_blobs` row. It is an
/// absolute recompute per repository, so it is idempotent: on a consistent
/// instance every row is rewritten with the value it already held and
/// `total_drift_bytes` comes back `0`.
///
/// **It is safe to run `/storage-gc` on an unreconciled ledger.** The storage
/// GC and blob GC orphan rules do NOT read `repository_usage_ledger` at any
/// point: `ORPHAN_PREDICATE_SQL` and `BLOB_PROTECTED_BY_REFS_SQL`
/// (`services/storage_gc_service.rs`) test `artifacts`, `oci_tags`,
/// `oci_blobs`, `oci_manifest_refs` and `manifest_blob_refs` only, and the
/// ledger is pure accounting with no say in what is reachable. A stale ledger
/// therefore cannot make a live blob look unreferenced, and no guard against
/// running GC before the backfill is needed (#3650).
///
/// **Cost.** O(repositories) transactions, each recomputing three aggregates
/// over that repository's rows, and the response carries one entry per
/// repository. Admin only.
#[utoipa::path(
    post,
    path = "/storage/ledger/backfill",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "Ledger recomputed", body = LedgerBackfillResponse),
        (status = 401, description = "Admin privileges required"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn backfill_storage_ledger(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<LedgerBackfillResponse>> {
    if !auth.is_admin {
        return Err(AppError::Unauthorized(
            "Admin privileges required".to_string(),
        ));
    }

    let report = state
        .create_repository_service()
        .backfill_usage_ledgers()
        .await?;

    Ok(Json(build_ledger_backfill_response(&report)))
}

/// Shape a [`UsageLedgerBackfillReport`] into the wire response.
///
/// Pure (no I/O) so the arithmetic every operator reads off this endpoint —
/// the drift sum, the repaired count, the before/after headline — is covered
/// without a database.
pub(crate) fn build_ledger_backfill_response(
    report: &crate::services::repository_service::UsageLedgerBackfillReport,
) -> LedgerBackfillResponse {
    let repositories: Vec<LedgerBackfillRepository> = report
        .rows
        .iter()
        .map(|row| LedgerBackfillRepository {
            repository_id: row.repository_id,
            repository_key: row.repository_key.clone(),
            before_total_bytes: row.before_total_bytes,
            after_total_bytes: row.after_total_bytes(),
            after_hosted_bytes: row.hosted_bytes,
            after_proxy_bytes: row.proxy_bytes,
            after_oci_bytes: row.oci_bytes,
            drift_bytes: row.drift_bytes(),
        })
        .collect();

    LedgerBackfillResponse {
        repositories_checked: repositories.len() as i64,
        repositories_repaired: repositories.iter().filter(|r| r.drift_bytes != 0).count() as i64,
        repositories_skipped: report.repositories_skipped as i64,
        total_drift_bytes: repositories.iter().map(|r| r.drift_bytes.abs()).sum(),
        // The headline is a sum over ledger ROWS, so a repository that had no
        // row contributed nothing to it before the backfill — exactly what
        // `before_total_bytes: None` means, and why it folds in as 0 here.
        before_total_storage_bytes: repositories
            .iter()
            .map(|r| r.before_total_bytes.unwrap_or(0))
            .sum(),
        after_total_storage_bytes: repositories.iter().map(|r| r.after_total_bytes).sum(),
        repositories,
    }
}

/// Query parameters for the download-telemetry listing (#2365).
#[derive(Debug, Default, Deserialize, ToSchema, IntoParams)]
pub struct ListDownloadsQuery {
    /// Filter to downloads of one artifact.
    pub artifact_id: Option<Uuid>,
    /// Filter to downloads by one user.
    pub user_id: Option<Uuid>,
    /// Filter on whether the download was attributed to a user: `all`
    /// (default), `anonymous` (no user, `user_id` is null) or `authenticated`
    /// (any user). `anonymous` together with `user_id` is rejected (#4839).
    pub downloader: Option<DownloaderFilter>,
    /// Filter to downloads from one client IP (exact match).
    pub ip: Option<String>,
    /// Inclusive lower bound on `downloaded_at` (RFC 3339).
    pub from: Option<String>,
    /// Inclusive upper bound on `downloaded_at` (RFC 3339).
    pub to: Option<String>,
    /// Filter to one source: `hosted` (a hosted artifact) or `proxy` (a
    /// pull-through serve from a Remote repository). Omitted: both (#4539).
    pub source: Option<DownloadSource>,
    /// Filter to downloads served from one repository: the artifact's
    /// repository for a hosted download, the Remote repository for a proxy
    /// serve (#4539).
    pub repository_id: Option<Uuid>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

/// Which downloaders the listing returns (#4839). Anonymous downloads are
/// recorded with a null `user_id`, which the UUID-typed `user_id` filter
/// cannot select.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DownloaderFilter {
    /// Every download, attributed or not.
    #[default]
    All,
    /// Only downloads with no authenticated user (`user_id` is null).
    Anonymous,
    /// Only downloads attributed to a user.
    Authenticated,
}

/// Where a download event was recorded (#4539). Hosted artifacts and proxy
/// pull-through serves live in two tables (`download_statistics`, keyed on the
/// `artifacts` row, and `proxy_download_statistics`, keyed on the Remote
/// repository and path, since proxied content has no `artifacts` row); the
/// listing returns both, and this says which one a row came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DownloadSource {
    Hosted,
    Proxy,
}

impl DownloadSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Hosted => "hosted",
            Self::Proxy => "proxy",
        }
    }
}

impl TryFrom<String> for DownloadSource {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "hosted" => Ok(Self::Hosted),
            "proxy" => Ok(Self::Proxy),
            other => Err(format!("unknown download source `{other}`")),
        }
    }
}

/// One attributed download event: a hosted artifact download or a proxy
/// pull-through serve (#4539).
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct DownloadRecord {
    #[sqlx(try_from = "String")]
    pub source: DownloadSource,
    /// The hosted artifact downloaded. `null` for a proxy serve: proxied
    /// content has no `artifacts` row.
    pub artifact_id: Option<Uuid>,
    /// The repository that served the download: the artifact's repository,
    /// or the Remote repository a proxy serve was recorded under.
    pub repository_id: Option<Uuid>,
    /// The artifact's path in that repository, or the proxied path.
    pub path: Option<String>,
    pub user_id: Option<Uuid>,
    /// Username of the downloader, when the download was authenticated and
    /// the user still exists.
    pub username: Option<String>,
    /// Resolved client IP; NULL for legacy rows and unresolvable clients.
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub downloaded_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DownloadListResponse {
    pub downloads: Vec<DownloadRecord>,
    pub total: i64,
    pub page: u32,
    pub per_page: u32,
}

/// Parse an optional RFC 3339 query timestamp, rejecting malformed input.
/// Shared with the blast-radius endpoints (`admin_security`, #2364).
pub(crate) fn parse_rfc3339_bound(
    value: Option<&str>,
    name: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
    value
        .map(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&chrono::Utc))
                .map_err(|e| AppError::Validation(format!("invalid `{name}` timestamp: {e}")))
        })
        .transpose()
}

/// Append the shared WHERE clauses for the download-telemetry queries.
fn push_download_filters(
    builder: &mut sqlx::QueryBuilder<sqlx::Postgres>,
    query: &ListDownloadsQuery,
    from: Option<chrono::DateTime<chrono::Utc>>,
    to: Option<chrono::DateTime<chrono::Utc>>,
) {
    builder.push(" WHERE TRUE");
    if let Some(source) = query.source {
        builder.push(" AND d.source = ").push_bind(source.as_str());
    }
    if let Some(artifact_id) = query.artifact_id {
        builder.push(" AND d.artifact_id = ").push_bind(artifact_id);
    }
    if let Some(repository_id) = query.repository_id {
        builder
            .push(" AND COALESCE(d.repository_id, a.repository_id) = ")
            .push_bind(repository_id);
    }
    if let Some(user_id) = query.user_id {
        builder.push(" AND d.user_id = ").push_bind(user_id);
    }
    match query.downloader.unwrap_or_default() {
        DownloaderFilter::All => {}
        DownloaderFilter::Anonymous => {
            builder.push(" AND d.user_id IS NULL");
        }
        DownloaderFilter::Authenticated => {
            builder.push(" AND d.user_id IS NOT NULL");
        }
    }
    if let Some(ip) = &query.ip {
        builder.push(" AND d.ip_address = ").push_bind(ip);
    }
    if let Some(from) = from {
        builder.push(" AND d.downloaded_at >= ").push_bind(from);
    }
    if let Some(to) = to {
        builder.push(" AND d.downloaded_at <= ").push_bind(to);
    }
}

/// Every recorded download event, hosted and proxy, as one relation `d`
/// (#4539), with the hosted artifact row joined as `a` so a hosted event
/// reports its repository and path too. Read-time `UNION ALL` of the two
/// tables: neither hot-path INSERT changes, and a filter on `d` is pushed down
/// into both branches (a `source` filter prunes the other branch outright).
/// The `artifacts` join is a primary-key lookup the planner drops when no
/// `a` column is referenced.
const DOWNLOAD_EVENTS_FROM: &str = " FROM ( \
     SELECT 'hosted'::TEXT AS source, artifact_id, NULL::UUID AS repository_id, \
            NULL::TEXT AS path, user_id, ip_address, user_agent, downloaded_at \
       FROM download_statistics \
     UNION ALL \
     SELECT 'proxy'::TEXT, NULL::UUID, repository_id, path, \
            user_id, ip_address, user_agent, downloaded_at \
       FROM proxy_download_statistics \
     ) d LEFT JOIN artifacts a ON a.id = d.artifact_id";

/// `downloader=anonymous` selects rows with no user, so pairing it with a
/// `user_id` (query or path) can only ever match nothing: refuse it instead
/// of answering an empty page (#4839).
fn validate_downloader_filter(query: &ListDownloadsQuery) -> Result<()> {
    if query.downloader == Some(DownloaderFilter::Anonymous) && query.user_id.is_some() {
        return Err(AppError::Validation(
            "`downloader=anonymous` cannot be combined with `user_id`".to_string(),
        ));
    }
    Ok(())
}

/// Shared listing core for the three download-telemetry endpoints.
async fn query_downloads(
    db: &sqlx::PgPool,
    query: &ListDownloadsQuery,
) -> Result<DownloadListResponse> {
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);
    let offset = ((page - 1) * per_page) as i64;
    let from = parse_rfc3339_bound(query.from.as_deref(), "from")?;
    let to = parse_rfc3339_bound(query.to.as_deref(), "to")?;
    validate_downloader_filter(query)?;

    let mut count_builder = sqlx::QueryBuilder::new("SELECT COUNT(*)");
    count_builder.push(DOWNLOAD_EVENTS_FROM);
    push_download_filters(&mut count_builder, query, from, to);
    let total: i64 = count_builder
        .build_query_scalar()
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let mut builder = sqlx::QueryBuilder::new(
        "SELECT d.source, d.artifact_id, \
         COALESCE(d.repository_id, a.repository_id) AS repository_id, \
         COALESCE(d.path, a.path) AS path, \
         d.user_id, u.username, d.ip_address, d.user_agent, d.downloaded_at",
    );
    builder.push(DOWNLOAD_EVENTS_FROM);
    builder.push(" LEFT JOIN users u ON u.id = d.user_id");
    push_download_filters(&mut builder, query, from, to);
    builder
        .push(" ORDER BY d.downloaded_at DESC LIMIT ")
        .push_bind(per_page as i64)
        .push(" OFFSET ")
        .push_bind(offset);
    let downloads: Vec<DownloadRecord> = builder
        .build_query_as()
        .fetch_all(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(DownloadListResponse {
        downloads,
        total,
        page,
        per_page,
    })
}

/// Gate for the `/downloads*` listings: they return client IPs, users and
/// paths from every repository, hosted and proxy, so a repository-scoped
/// admin token is refused like on the hold queues (#4550, #4273).
fn require_download_attribution_admin(auth: &AuthExtension) -> Result<()> {
    auth.require_unscoped_admin("download attribution across repositories")
}

/// List attributed downloads (client IP + user), filterable by artifact,
/// user, IP, and time range (#2365). Covers hosted artifact downloads and
/// proxy pull-through serves alike, each row marked with its `source`
/// (#4539). Admin-only: download attribution is sensitive.
#[utoipa::path(
    get,
    path = "/downloads",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(ListDownloadsQuery),
    responses(
        (status = 200, description = "Attributed download events", body = DownloadListResponse),
        (status = 400, description = "Invalid filter parameter"),
        (status = 403, description = "Admin privileges required, or the token is repository-scoped")
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_downloads(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ListDownloadsQuery>,
) -> Result<Json<DownloadListResponse>> {
    require_download_attribution_admin(&auth)?;
    Ok(Json(query_downloads(&state.db, &query).await?))
}

/// Downloads originating from one client IP: "what did this network
/// location pull?" (#2365).
#[utoipa::path(
    get,
    path = "/downloads/by-ip/{ip}",
    context_path = "/api/v1/admin",
    tag = "admin",
    // NOTE: enumerate the query filters instead of `params(ListDownloadsQuery)`
    // so the `ip` filter is not emitted a second time alongside the `{ip}` path
    // parameter. A duplicate parameter name (path + query) is valid OpenAPI but
    // makes the openapi-generator Rust client generate the path parameter as
    // `Option<&str>`, which fails to compile. The path IP overrides the filter
    // anyway (see handler body), so dropping the redundant `ip` query is a no-op
    // for callers.
    params(
        ("ip" = String, Path, description = "Client IP address"),
        ("artifact_id" = Option<Uuid>, Query, description = "Filter to downloads of one artifact"),
        ("source" = Option<DownloadSource>, Query, description = "Filter to `hosted` or `proxy` downloads"),
        ("repository_id" = Option<Uuid>, Query, description = "Filter to downloads served from one repository"),
        ("user_id" = Option<Uuid>, Query, description = "Filter to downloads by one user"),
        ("downloader" = Option<DownloaderFilter>, Query, description = "`all` (default), `anonymous` (no user) or `authenticated` (any user); `anonymous` with `user_id` is rejected"),
        ("from" = Option<String>, Query, description = "Inclusive lower bound on downloaded_at (RFC 3339)"),
        ("to" = Option<String>, Query, description = "Inclusive upper bound on downloaded_at (RFC 3339)"),
        ("page" = Option<u32>, Query),
        ("per_page" = Option<u32>, Query),
    ),
    responses(
        (status = 200, description = "Downloads from the IP", body = DownloadListResponse),
        (status = 400, description = "Invalid IP address"),
        (status = 403, description = "Admin privileges required, or the token is repository-scoped")
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_downloads_by_ip(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(ip): Path<String>,
    Query(query): Query<ListDownloadsQuery>,
) -> Result<Json<DownloadListResponse>> {
    require_download_attribution_admin(&auth)?;
    let ip: std::net::IpAddr = ip
        .parse()
        .map_err(|_| AppError::Validation("invalid IP address".to_string()))?;
    let query = ListDownloadsQuery {
        ip: Some(ip.to_string()),
        ..query
    };
    Ok(Json(query_downloads(&state.db, &query).await?))
}

/// Downloads performed by one user: "what did this user pull?" (#2365).
#[utoipa::path(
    get,
    path = "/downloads/by-user/{user_id}",
    context_path = "/api/v1/admin",
    tag = "admin",
    // See list_downloads_by_ip: enumerate the query filters so the `user_id`
    // filter is not emitted alongside the `{user_id}` path parameter (a
    // duplicate name breaks the openapi-generator Rust client). The path
    // user_id overrides the filter anyway.
    params(
        ("user_id" = Uuid, Path, description = "User id"),
        ("artifact_id" = Option<Uuid>, Query, description = "Filter to downloads of one artifact"),
        ("source" = Option<DownloadSource>, Query, description = "Filter to `hosted` or `proxy` downloads"),
        ("repository_id" = Option<Uuid>, Query, description = "Filter to downloads served from one repository"),
        ("ip" = Option<String>, Query, description = "Filter to downloads from one client IP (exact match)"),
        ("downloader" = Option<DownloaderFilter>, Query, description = "`all` (default) or `authenticated`; `anonymous` is rejected because the path names a user"),
        ("from" = Option<String>, Query, description = "Inclusive lower bound on downloaded_at (RFC 3339)"),
        ("to" = Option<String>, Query, description = "Inclusive upper bound on downloaded_at (RFC 3339)"),
        ("page" = Option<u32>, Query),
        ("per_page" = Option<u32>, Query),
    ),
    responses(
        (status = 200, description = "Downloads by the user", body = DownloadListResponse),
        (status = 400, description = "Invalid filter parameter, or `downloader=anonymous` with a user"),
        (status = 403, description = "Admin privileges required, or the token is repository-scoped")
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_downloads_by_user(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(user_id): Path<Uuid>,
    Query(query): Query<ListDownloadsQuery>,
) -> Result<Json<DownloadListResponse>> {
    require_download_attribution_admin(&auth)?;
    let query = ListDownloadsQuery {
        user_id: Some(user_id),
        ..query
    };
    Ok(Json(query_downloads(&state.db, &query).await?))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CleanupRequest {
    pub cleanup_audit_logs: Option<bool>,
    pub cleanup_old_backups: Option<bool>,
    pub cleanup_stale_peers: Option<bool>,
    pub cleanup_stale_uploads: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CleanupResponse {
    pub audit_logs_deleted: i64,
    pub backups_deleted: i64,
    pub peers_marked_offline: i64,
    pub stale_uploads_deleted: i64,
}

/// Whether a manual cleanup deletes audit rows: requested, and a positive
/// retention period. `audit_retention_days <= 0` means retention is off
/// (#4718), as for the scheduled job; `cleanup(0)` would otherwise delete
/// every audit row.
fn audit_cleanup_applies(requested: Option<bool>, audit_retention_days: i32) -> bool {
    requested.unwrap_or(false) && audit_retention_days > 0
}

/// Run cleanup tasks
#[utoipa::path(
    post,
    path = "/cleanup",
    context_path = "/api/v1/admin",
    tag = "admin",
    request_body = CleanupRequest,
    responses(
        (status = 200, description = "Cleanup completed", body = CleanupResponse),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn run_cleanup(
    State(state): State<SharedState>,
    Extension(_auth): Extension<AuthExtension>,
    Json(request): Json<CleanupRequest>,
) -> Result<Json<CleanupResponse>> {
    let mut result = CleanupResponse {
        audit_logs_deleted: 0,
        backups_deleted: 0,
        peers_marked_offline: 0,
        stale_uploads_deleted: 0,
    };

    // Get settings for cleanup
    let settings = get_settings(State(state.clone())).await?.0;

    if audit_cleanup_applies(request.cleanup_audit_logs, settings.audit_retention_days) {
        use crate::services::audit_service::AuditService;
        let audit_service = AuditService::new(state.db.clone());
        result.audit_logs_deleted =
            audit_service.cleanup(settings.audit_retention_days).await? as i64;
    }

    if request.cleanup_old_backups.unwrap_or(false) {
        let storage = Arc::new(StorageService::from_config(&state.config).await?);
        let archive_storage =
            StorageService::backup_archive_from_config(&state.config, &storage).await?;
        let backup_service =
            BackupService::with_archive_storage(state.db.clone(), storage, archive_storage);
        result.backups_deleted = backup_service
            .cleanup(settings.backup_retention_count, settings.retention_days)
            .await? as i64;
    }

    if request.cleanup_stale_peers.unwrap_or(false) {
        use crate::services::peer_instance_service::PeerInstanceService;
        let peer_service = PeerInstanceService::new(state.db.clone());
        result.peers_marked_offline = peer_service
            .mark_stale_offline(settings.edge_stale_threshold_minutes)
            .await? as i64;
    }

    if request.cleanup_stale_uploads.unwrap_or(false) {
        use crate::api::handlers::incus::{cleanup_stale_sessions, sweep_orphan_staging_files};
        result.stale_uploads_deleted = cleanup_stale_sessions(&state.db, 24)
            .await
            .map_err(AppError::Internal)?;
        // #1573: also reap crash-orphaned staging files that never reached a
        // DB session row, on the same max-age threshold as the reaper above.
        result.stale_uploads_deleted +=
            sweep_orphan_staging_files(&state.config.storage_path, 24).await;
    }

    Ok(Json(result))
}

/// Query parameters for `POST /api/v1/admin/packages/backfill`.
#[derive(Debug, Deserialize, ToSchema, IntoParams)]
pub struct PackagesBackfillQuery {
    /// Restrict the walk to one repository. Omit to walk every hosted
    /// repository in a catalog-eligible format.
    pub repository_key: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PackagesBackfillResponse {
    pub message: String,
    /// Live artifact rows considered.
    pub artifacts_scanned: i64,
    /// Catalog upserts performed.
    pub packages_registered: i64,
    /// Rows with no derivable package coordinates (index/sidecar rows).
    pub artifacts_skipped: i64,
    /// Rows whose upsert errored; the walk continues past them.
    pub artifacts_failed: i64,
}

/// Backfill the package catalog from existing artifacts (#3659).
///
/// The native format handlers only started writing `packages` /
/// `package_versions` when their catalog registration landed, so anything
/// published before that upgrade is invisible on the Packages page until it is
/// re-published. This replays those publishes through the very same upsert the
/// handlers call, so it is idempotent and safe to run repeatedly.
///
/// Deliberately synchronous and simple: it walks live artifact rows in pages
/// and upserts as it goes. Requires admin privileges. An optional
/// `repository_key` scopes the walk to one repository. Naming a hosted generic
/// repository repairs artifact and catalog coordinates for confirmed legacy
/// chunked uploads; an unscoped walk skips generic repositories.
#[utoipa::path(
    post,
    path = "/packages/backfill",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(PackagesBackfillQuery),
    responses(
        (status = 200, description = "Backfill completed", body = PackagesBackfillResponse),
        (status = 401, description = "Admin privileges required"),
        (status = 404, description = "Repository not found"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn backfill_packages(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<PackagesBackfillQuery>,
) -> Result<Json<PackagesBackfillResponse>> {
    if !auth.is_admin {
        return Err(AppError::Unauthorized(
            "Admin privileges required".to_string(),
        ));
    }

    let repository_id = match query.repository_key.as_deref() {
        None => None,
        Some(key) => Some(
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM repositories WHERE key = $1 AND key NOT LIKE '~deleting~%'",
            )
            .bind(key)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or_else(|| AppError::NotFound(format!("Repository '{key}' not found")))?,
        ),
    };

    let report = crate::services::package_service::PackageService::new(state.db.clone())
        .backfill_catalog(repository_id)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(PackagesBackfillResponse {
        message: "Package catalog backfill completed".to_string(),
        artifacts_scanned: report.artifacts_scanned,
        packages_registered: report.packages_registered,
        artifacts_skipped: report.artifacts_skipped,
        artifacts_failed: report.artifacts_failed,
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReindexResponse {
    pub message: String,
    pub artifacts_indexed: i64,
    pub repositories_indexed: i64,
}

/// Trigger a full OpenSearch reindex of all artifacts and repositories.
///
/// Requires admin privileges and Meilisearch to be configured.
#[utoipa::path(
    post,
    path = "/reindex",
    context_path = "/api/v1/admin",
    tag = "admin",
    responses(
        (status = 200, description = "Reindex completed", body = ReindexResponse),
        (status = 401, description = "Admin privileges required"),
        (status = 409, description = "A full reindex is already running"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []))
)]
pub async fn trigger_reindex(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<ReindexResponse>> {
    if !auth.is_admin {
        return Err(AppError::Unauthorized(
            "Admin privileges required".to_string(),
        ));
    }

    let search = state
        .search_service
        .as_ref()
        .ok_or_else(|| AppError::Internal("Search engine is not configured".to_string()))?;

    let lease = crate::services::opensearch_service::acquire_reindex_lease(&state.db)
        .await
        .map_err(super::search::reindex_lease_unavailable)?
        .ok_or_else(super::search::reindex_running)?;
    let (artifacts, repositories) = search.full_reindex_leased(&state.db, lease).await?;

    Ok(Json(ReindexResponse {
        message: "Full reindex completed successfully".to_string(),
        artifacts_indexed: artifacts as i64,
        repositories_indexed: repositories as i64,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RescanForInventoryRequest {
    /// Maximum number of artifacts to enqueue in this call. Operators
    /// run the endpoint repeatedly to drain large backfills without
    /// stalling a single HTTP worker; the handler returns the actual
    /// number enqueued so the caller can detect when work is done.
    /// Defaults to 100. Hard-capped at 1000 to avoid pathological inputs.
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RescanForInventoryResponse {
    /// Number of artifacts whose latest scan had no inventory rows and
    /// for which a rescan was enqueued in this call.
    pub artifacts_enqueued: i64,
    /// Echo of the requested (or defaulted) limit, useful for clients
    /// driving the loop programmatically.
    pub limit: i64,
}

/// Enqueue rescans for artifacts whose latest scan has no scan_packages
/// inventory rows.
///
/// Targets pre-#903 (migration 085) scans, and any post-#903 scan whose
/// inventory was lost or never produced. The SBOM read path falls back to
/// `scan_findings` for these artifacts and produces a vulnerability-only
/// component list, which is exactly the bug #903 set out to fix. This
/// endpoint is the one-shot operator command for rebuilding the
/// inventory across a whole instance after upgrading. (#1155)
///
/// Requires admin privileges and a configured scanner service. Returns
/// 503 if the scanner is not configured (operationally normal on
/// minimal stacks, not a server bug).
///
/// The handler is dispatch-and-return: scans run on background tokio
/// tasks. Callers poll the response.artifacts_enqueued value across
/// repeated calls to drive a full backfill, stopping when a call
/// returns zero.
/// Bound on simultaneously in-flight rescan tasks across all calls of
/// the rescan-for-inventory endpoint. Each permit corresponds to one
/// background scan; the cap exists so a polling admin (or a stolen
/// admin token) cannot pin every Tokio worker on scanner I/O and
/// starve normal upload traffic. 16 leaves headroom for parallel
/// rescans on a default 8-vCPU runtime without monopolising the pool.
///
/// Back-pressure model: dispatch is unbounded (`tokio::spawn` per
/// artifact), but each task awaits a permit before doing scanner work.
/// A tight polling loop will accumulate parked tasks proportional to
/// the dispatch rate; the resulting memory is bounded by the operator
/// pacing because each call returns immediately and exposes
/// `artifacts_enqueued`. We do NOT acquire pre-spawn / 503-on-contention
/// here: the dispatch-and-return contract is the point of the endpoint
/// (callers poll until `artifacts_enqueued == 0`).
const RESCAN_INFLIGHT_CAP: usize = 16;

fn rescan_inflight_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(RESCAN_INFLIGHT_CAP)))
}

#[utoipa::path(
    post,
    path = "/rescan-for-inventory",
    context_path = "/api/v1/admin",
    tag = "admin",
    request_body(content = RescanForInventoryRequest, description = "Optional; empty body uses defaults"),
    responses(
        (status = 200, description = "Rescans enqueued", body = RescanForInventoryResponse),
        (status = 403, description = "Admin privileges required"),
        (status = 503, description = "Scanner service not configured"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn rescan_for_inventory(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    body: Option<Json<RescanForInventoryRequest>>,
) -> Result<Json<RescanForInventoryResponse>> {
    if !auth.is_admin {
        return Err(AppError::Authorization(
            "Admin privileges required".to_string(),
        ));
    }

    let scanner = state
        .scanner_service
        .as_ref()
        .ok_or_else(|| AppError::ServiceUnavailable("Scanner service not configured".to_string()))?
        .clone();

    // Cap the limit at 1000 to bound work per call regardless of what the
    // caller asks for. The default of 100 matches the typical operator
    // pace: each rescan eats scanner capacity, so 100 is enough to keep
    // a backfill moving without crowding out new uploads.
    let requested_limit = body.as_ref().and_then(|b| b.0.limit).unwrap_or(100);
    let limit = requested_limit.clamp(1, 1000);

    let scan_result_service =
        crate::services::scan_result_service::ScanResultService::new(state.db.clone());
    let artifact_ids = scan_result_service
        .list_artifacts_missing_inventory(limit)
        .await?;
    let enqueued = artifact_ids.len() as i64;

    tracing::info!(
        actor_user_id = %auth.user_id,
        actor_username = %auth.username,
        limit,
        enqueued,
        "admin.rescan_for_inventory: dispatching background rescans"
    );

    if state.config.scan_queue_enabled {
        crate::services::scan_queue::ScanQueue::new(state.db.clone())
            // Behind new uploads, like a repository rescan
            .enqueue_hosted_rescans(
                &artifact_ids,
                true,
                crate::services::scan_queue::PRIORITY_BACKFILL,
            )
            .await?;
        return Ok(Json(RescanForInventoryResponse {
            artifacts_enqueued: enqueued,
            limit,
        }));
    }

    let semaphore = rescan_inflight_semaphore().clone();
    for artifact_id in artifact_ids {
        let scanner_for_spawn = scanner.clone();
        let permit_sem = semaphore.clone();
        tokio::spawn(async move {
            // Acquire a permit before doing scanner work. Bounds total
            // in-flight rescans across all callers of this endpoint so
            // a tight polling loop can't pin every Tokio worker. The
            // permit is held for the duration of the scan and released
            // on task completion (success or failure).
            // Nothing in this binary calls `close()` on the semaphore, so
            // the only way `acquire_owned` errors is if a future change
            // adds an explicit shutdown path. Bail quietly if that happens.
            let _permit = match permit_sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };
            // Use `force = true` (via scan_artifact_with_options) so the
            // repo's scan-enabled config doesn't block the backfill. The
            // operator already chose to rescan; respecting per-repo config
            // here would silently skip exactly the repos the inventory
            // gap most likely affects.
            //
            // `bypass_dedup = true` (#1469) is required here too: the
            // inventory backfill is the user-visible "rescan to populate
            // SBOM rows" admin path. If a prior scan completed with zero
            // findings due to a silent extraction failure, the cached row
            // would short-circuit this rescan too and the inventory would
            // stay empty.
            if let Err(e) = scanner_for_spawn
                .scan_artifact_with_options(artifact_id, true, true)
                .await
            {
                tracing::error!(
                    artifact_id = %artifact_id,
                    error = %e,
                    "rescan-for-inventory: scan failed"
                );
            }
        });
    }

    Ok(Json(RescanForInventoryResponse {
        artifacts_enqueued: enqueued,
        limit,
    }))
}

// ---------------------------------------------------------------------------
// Proxy scan verdict inspect / invalidate (#3244)
// ---------------------------------------------------------------------------

/// Normalize an operator-supplied content digest for the `proxy_scan_results`
/// key: accepts either `sha256:<64 hex>` or the bare 64-hex form (the stored
/// shape), lowercases it, and rejects anything else. Pure so the validation is
/// unit-testable without a DB.
pub(crate) fn normalize_verdict_digest(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// One stored `proxy_scan_results` row, as returned by the admin
/// inspect/invalidate endpoints (#3244).
#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyScanVerdictItem {
    pub checksum_sha256: String,
    pub scan_type: String,
    pub verdict: String,
    pub findings_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub max_severity: Option<String>,
    pub scanner_version: Option<String>,
    pub scanned_at: chrono::DateTime<chrono::Utc>,
}

impl From<crate::services::proxy_scan_service::ProxyScanRow> for ProxyScanVerdictItem {
    fn from(r: crate::services::proxy_scan_service::ProxyScanRow) -> Self {
        Self {
            checksum_sha256: r.checksum_sha256,
            scan_type: r.scan_type,
            verdict: r.verdict,
            findings_count: r.findings_count,
            critical_count: r.critical_count,
            high_count: r.high_count,
            medium_count: r.medium_count,
            low_count: r.low_count,
            max_severity: r.max_severity,
            scanner_version: r.scanner_version,
            scanned_at: r.scanned_at,
        }
    }
}

/// Response for the admin proxy-scan-verdict endpoints (#3244).
#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyScanVerdictListResponse {
    /// The normalized (bare-hex) digest the verdicts are keyed on.
    pub digest: String,
    pub verdicts: Vec<ProxyScanVerdictItem>,
}

/// Inspect the stored proxy scan verdict(s) for a content digest (#3244).
///
/// The verdict store is content-addressed and GLOBAL across repositories and
/// tenants (the same bytes are the same CVEs), which is why this surface is
/// instance-admin only: no repo-scoped principal should read — let alone
/// clear — a lever that spans every repo.
#[utoipa::path(
    get,
    path = "/proxy-scan-verdicts/{digest}",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(("digest" = String, Path, description = "Content digest: `sha256:<64 hex>` or bare 64-hex")),
    responses(
        (status = 200, description = "Stored verdict rows for the digest", body = ProxyScanVerdictListResponse),
        (status = 400, description = "Malformed digest"),
        (status = 403, description = "Admin privileges required"),
        (status = 404, description = "No stored verdict for this digest"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_proxy_scan_verdicts(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(digest): Path<String>,
) -> Result<Json<ProxyScanVerdictListResponse>> {
    // Defense-in-depth behind the /admin nest's admin_middleware, with the
    // RBAC-deny recorded (#2321 G-AUDIT convention).
    crate::services::audit_service::enforce_admin_audited(
        auth.is_admin,
        state.db.clone(),
        auth.user_id,
        crate::services::audit_service::ResourceType::ScanResult,
        "/api/v1/admin/proxy-scan-verdicts",
        "GET",
    )
    .await?;
    let normalized = normalize_verdict_digest(&digest).ok_or_else(|| {
        AppError::Validation("digest must be sha256:<64 hex> or bare 64-hex".to_string())
    })?;
    let rows = crate::services::proxy_scan_service::ProxyScanService::new(state.db.clone())
        .list_verdicts_for_digest(&normalized)
        .await?;
    if rows.is_empty() {
        return Err(AppError::NotFound(
            "no stored proxy scan verdict for this digest".to_string(),
        ));
    }
    Ok(Json(ProxyScanVerdictListResponse {
        digest: normalized,
        verdicts: rows.into_iter().map(Into::into).collect(),
    }))
}

/// Invalidate (delete) the stored proxy scan verdict(s) for a content digest
/// (#3244).
///
/// This forces RE-ASSESSMENT on the next pull — it is NOT a waiver. The next
/// pull of the digest re-scans (inline under `fail_closed`, asynchronously
/// under `fail_open`) and records a fresh verdict; a still-flagged image is
/// immediately re-blocked. Only a stale verdict (advisory withdrawn, CVE-DB
/// corrected) is durably cleared. Deleting by digest un-blocks that content
/// EVERYWHERE (the store is global by design), hence instance-admin only.
/// The deletion is audited with the removed rows' verdict summary.
#[utoipa::path(
    delete,
    path = "/proxy-scan-verdicts/{digest}",
    context_path = "/api/v1/admin",
    tag = "admin",
    params(("digest" = String, Path, description = "Content digest: `sha256:<64 hex>` or bare 64-hex")),
    responses(
        (status = 200, description = "Deleted verdict rows (re-assessment forced on next pull)", body = ProxyScanVerdictListResponse),
        (status = 400, description = "Malformed digest"),
        (status = 403, description = "Admin privileges required"),
        (status = 404, description = "No stored verdict for this digest"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_proxy_scan_verdicts(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(digest): Path<String>,
) -> Result<Json<ProxyScanVerdictListResponse>> {
    crate::services::audit_service::enforce_admin_audited(
        auth.is_admin,
        state.db.clone(),
        auth.user_id,
        crate::services::audit_service::ResourceType::ScanResult,
        "/api/v1/admin/proxy-scan-verdicts",
        "DELETE",
    )
    .await?;
    let normalized = normalize_verdict_digest(&digest).ok_or_else(|| {
        AppError::Validation("digest must be sha256:<64 hex> or bare 64-hex".to_string())
    })?;
    let rows = crate::services::proxy_scan_service::ProxyScanService::new(state.db.clone())
        .delete_verdicts_for_digest(&normalized)
        .await?;
    if rows.is_empty() {
        return Err(AppError::NotFound(
            "no stored proxy scan verdict for this digest".to_string(),
        ));
    }
    // Audit the clear: who removed which verdicts for which digest. Details
    // carry the verdict summary so the trail shows what protection state was
    // discarded, never any credential material.
    let audit = crate::services::audit_service::AuditService::new(state.db.clone());
    let entry = crate::services::audit_service::AuditEntry::new(
        crate::services::audit_service::AuditAction::ProxyScanVerdictDeleted,
        crate::services::audit_service::ResourceType::ScanResult,
    )
    .user(auth.user_id)
    .details(serde_json::json!({
        "digest": normalized,
        "deleted": rows
            .iter()
            .map(|r| serde_json::json!({
                "scan_type": r.scan_type,
                "verdict": r.verdict,
                "findings_count": r.findings_count,
                "max_severity": r.max_severity,
                "scanner_version": r.scanner_version,
                "scanned_at": r.scanned_at,
            }))
            .collect::<Vec<_>>(),
    }));
    if let Err(e) = audit.log(entry).await {
        // Fire-and-forget posture: an audit-table outage must not turn a
        // completed delete into a 500, but it must be loud.
        tracing::error!(digest = %normalized, error = %e, "failed to audit proxy scan verdict deletion");
    }
    tracing::warn!(
        actor_user_id = %auth.user_id,
        digest = %normalized,
        deleted = rows.len(),
        "admin cleared proxy scan verdict(s); next pull re-assesses"
    );
    Ok(Json(ProxyScanVerdictListResponse {
        digest: normalized,
        verdicts: rows.into_iter().map(Into::into).collect(),
    }))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_backups,
        get_backup,
        create_backup,
        execute_backup,
        restore_backup,
        cancel_backup,
        delete_backup,
        get_settings,
        update_settings,
        get_totp_policy,
        update_totp_policy,
        get_token_policy,
        update_token_policy,
        get_runtime_settings,
        update_runtime_settings,
        get_system_stats,
        list_downloads,
        list_downloads_by_ip,
        list_downloads_by_user,
        run_cleanup,
        trigger_reindex,
        backfill_packages,
        rescan_for_inventory,
        backfill_storage_ledger,
        list_storage_backends,
        list_audit_logs,
        get_proxy_scan_verdicts,
        delete_proxy_scan_verdicts,
        get_npm_upstream_feed_status,
    ),
    components(schemas(
        ListBackupsQuery,
        CreateBackupRequest,
        BackupResponse,
        BackupListResponse,
        RestoreRequest,
        RestoreResponse,
        SystemSettings,
        UpdateSystemSettingsRequest,
        TotpPolicyResponse,
        UpdateTotpPolicyRequest,
        TotpPolicy,
        TotpPolicySource,
        TokenPolicyResponse,
        UpdateTokenPolicyRequest,
        ApiTokenExpiryPolicy,
        TokenPolicySource,
        RuntimeSettingsResponse,
        UpdateRuntimeSettingsRequest,
        GuestAccessSource,
        UpstreamPauseSource,
        SystemStats,
        ListDownloadsQuery,
        DownloaderFilter,
        DownloadSource,
        DownloadRecord,
        DownloadListResponse,
        CleanupRequest,
        CleanupResponse,
        ReindexResponse,
        PackagesBackfillQuery,
        PackagesBackfillResponse,
        RescanForInventoryRequest,
        RescanForInventoryResponse,
        LedgerBackfillRepository,
        LedgerBackfillResponse,
        AuditLogItem,
        AuditLogListResponse,
        ProxyScanVerdictItem,
        ProxyScanVerdictListResponse,
        crate::services::upstream_feed::NpmUpstreamFeedStatus,
    ))
)]
pub struct AdminApiDoc;

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// #4550: the `/downloads*` gate refuses a non-admin and a
    /// repository-scoped admin, and admits an unrestricted admin.
    #[test]
    fn download_attribution_gate_refuses_repo_scoped_admin() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::access_scope::AccessScope;

        let admin = tdh::admin_auth(Uuid::new_v4(), "dl-admin");
        assert!(require_download_attribution_admin(&admin).is_ok());
        let user = tdh::make_auth(Uuid::new_v4(), "dl-user");
        assert!(matches!(
            require_download_attribution_admin(&user),
            Err(AppError::Authorization(_))
        ));
        let scoped = AuthExtension {
            allowed_repo_ids: AccessScope::Restricted(vec![Uuid::new_v4()]),
            ..admin
        };
        let err = require_download_attribution_admin(&scoped).expect_err("repo-scoped admin");
        assert!(matches!(err, AppError::Authorization(_)), "{err}");
        assert!(err.to_string().contains("Repository-scoped"), "{err}");
    }

    // -----------------------------------------------------------------------
    // audit_page_bounds (#2366) — pure pagination arithmetic, no DB required so
    // the coverage gate exercises it even without Postgres.
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // normalize_verdict_digest (#3244) — pure digest validation, no DB.
    // -----------------------------------------------------------------------

    #[test]
    fn test_normalize_verdict_digest_accepts_both_forms() {
        let hex = "a".repeat(64);
        assert_eq!(
            normalize_verdict_digest(&format!("sha256:{hex}")).as_deref(),
            Some(hex.as_str()),
            "prefixed digest normalizes to the stored bare-hex shape"
        );
        assert_eq!(
            normalize_verdict_digest(&hex).as_deref(),
            Some(hex.as_str())
        );
        // Uppercase hex lowercases (the store is lowercase hex).
        let upper = "A".repeat(64);
        assert_eq!(
            normalize_verdict_digest(&upper).as_deref(),
            Some(hex.as_str())
        );
        // Surrounding whitespace is tolerated.
        assert_eq!(
            normalize_verdict_digest(&format!("  sha256:{hex}  ")).as_deref(),
            Some(hex.as_str())
        );
    }

    #[test]
    fn test_normalize_verdict_digest_rejects_malformed() {
        assert_eq!(normalize_verdict_digest(""), None);
        assert_eq!(normalize_verdict_digest("sha256:"), None);
        assert_eq!(normalize_verdict_digest(&"a".repeat(63)), None, "too short");
        assert_eq!(normalize_verdict_digest(&"a".repeat(65)), None, "too long");
        assert_eq!(
            normalize_verdict_digest(&format!("{}g", "a".repeat(63))),
            None,
            "non-hex"
        );
        assert_eq!(
            normalize_verdict_digest(&format!("md5:{}", "a".repeat(64))),
            None,
            "unknown algorithm prefix must not silently pass through"
        );
        // SQL-shaped garbage can never reach the query.
        assert_eq!(
            normalize_verdict_digest("'; DROP TABLE proxy_scan_results;--"),
            None
        );
    }

    #[test]
    fn test_audit_page_bounds_defaults() {
        // No page/per_page -> page 1, default page size, offset 0.
        let (offset, limit, page, per_page) = audit_page_bounds(None, None);
        assert_eq!(offset, 0);
        assert_eq!(limit, AUDIT_DEFAULT_PER_PAGE as i64);
        assert_eq!(page, 1);
        assert_eq!(per_page, AUDIT_DEFAULT_PER_PAGE);
    }

    #[test]
    fn test_audit_page_bounds_computes_offset() {
        // Page 3 at 25/page -> offset 50.
        let (offset, limit, page, per_page) = audit_page_bounds(Some(3), Some(25));
        assert_eq!(offset, 50);
        assert_eq!(limit, 25);
        assert_eq!(page, 3);
        assert_eq!(per_page, 25);
    }

    #[test]
    fn test_audit_page_bounds_floors_page_at_one() {
        // Page 0 must not underflow (page-1) or produce a negative offset.
        let (offset, _limit, page, _pp) = audit_page_bounds(Some(0), Some(10));
        assert_eq!(offset, 0);
        assert_eq!(page, 1);
    }

    #[test]
    fn test_audit_page_bounds_clamps_per_page_to_max() {
        // An over-large per_page is clamped to the hard cap.
        let (_offset, limit, _page, per_page) = audit_page_bounds(Some(1), Some(10_000));
        assert_eq!(limit, AUDIT_MAX_PER_PAGE as i64);
        assert_eq!(per_page, AUDIT_MAX_PER_PAGE);
    }

    #[test]
    fn test_audit_page_bounds_clamps_zero_per_page_to_one() {
        // per_page = 0 would return an empty page forever; clamp up to 1.
        let (_offset, limit, _page, per_page) = audit_page_bounds(Some(1), Some(0));
        assert_eq!(limit, 1);
        assert_eq!(per_page, 1);
    }

    // -----------------------------------------------------------------------
    // parse_backup_type
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_backup_type_full() {
        assert_eq!(parse_backup_type("full"), Some(BackupType::Full));
    }

    #[test]
    fn test_parse_backup_type_incremental() {
        assert_eq!(
            parse_backup_type("incremental"),
            Some(BackupType::Incremental)
        );
    }

    #[test]
    fn test_parse_backup_type_metadata() {
        assert_eq!(parse_backup_type("metadata"), Some(BackupType::Metadata));
    }

    #[test]
    fn test_parse_backup_type_case_insensitive() {
        assert_eq!(parse_backup_type("FULL"), Some(BackupType::Full));
        assert_eq!(parse_backup_type("Full"), Some(BackupType::Full));
        assert_eq!(
            parse_backup_type("INCREMENTAL"),
            Some(BackupType::Incremental)
        );
        assert_eq!(parse_backup_type("Metadata"), Some(BackupType::Metadata));
    }

    #[test]
    fn test_parse_backup_type_invalid() {
        assert_eq!(parse_backup_type("unknown"), None);
        assert_eq!(parse_backup_type(""), None);
        assert_eq!(parse_backup_type("partial"), None);
    }

    // -----------------------------------------------------------------------
    // parse_backup_status
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_backup_status_pending() {
        assert_eq!(parse_backup_status("pending"), Some(BackupStatus::Pending));
    }

    #[test]
    fn test_parse_backup_status_in_progress() {
        assert_eq!(
            parse_backup_status("in_progress"),
            Some(BackupStatus::InProgress)
        );
    }

    #[test]
    fn test_parse_backup_status_completed() {
        assert_eq!(
            parse_backup_status("completed"),
            Some(BackupStatus::Completed)
        );
    }

    #[test]
    fn test_parse_backup_status_failed() {
        assert_eq!(parse_backup_status("failed"), Some(BackupStatus::Failed));
    }

    #[test]
    fn test_parse_backup_status_cancelled() {
        assert_eq!(
            parse_backup_status("cancelled"),
            Some(BackupStatus::Cancelled)
        );
    }

    #[test]
    fn test_parse_backup_status_case_insensitive() {
        assert_eq!(
            parse_backup_status("COMPLETED"),
            Some(BackupStatus::Completed)
        );
        assert_eq!(parse_backup_status("Failed"), Some(BackupStatus::Failed));
        assert_eq!(
            parse_backup_status("IN_PROGRESS"),
            Some(BackupStatus::InProgress)
        );
    }

    #[test]
    fn test_parse_backup_status_invalid() {
        assert_eq!(parse_backup_status("unknown"), None);
        assert_eq!(parse_backup_status(""), None);
        assert_eq!(parse_backup_status("running"), None);
    }

    // -----------------------------------------------------------------------
    // SystemSettings defaults
    // -----------------------------------------------------------------------

    #[test]
    fn test_manual_audit_cleanup_needs_request_and_positive_period() {
        assert!(audit_cleanup_applies(Some(true), 90));
        assert!(!audit_cleanup_applies(Some(true), 0));
        assert!(!audit_cleanup_applies(Some(true), -1));
        assert!(!audit_cleanup_applies(Some(false), 90));
        assert!(!audit_cleanup_applies(None, 90));
    }

    fn sample_settings() -> SystemSettings {
        SystemSettings {
            storage_backend: "filesystem".to_string(),
            storage_path: "/data/artifacts".to_string(),
            environment: "production".to_string(),
            max_upload_size_bytes: 10_737_418_240,
            retention_days: 365,
            audit_retention_days: 0,
            backup_retention_count: 10,
            edge_stale_threshold_minutes: 5,
            build_retention_days: 0,
            build_retention_keep_last: 0,
            exception_request_url: None,
        }
    }

    fn parse_update(body: &serde_json::Value) -> UpdateSystemSettingsRequest {
        serde_json::from_value(body.clone()).expect("update body")
    }

    fn validate(body: serde_json::Value, pinned: bool) -> Result<()> {
        validate_settings_update(&body, &parse_update(&body), &sample_settings(), pinned)
    }

    /// Regression: the settings DTO must serialize an `environment` field so
    /// the admin UI can render the true deployment environment instead of a
    /// hardcoded value. This fails if the field is dropped from the response.
    #[test]
    fn test_system_settings_serializes_environment() {
        let json = serde_json::to_string(&sample_settings()).unwrap();
        assert!(
            json.contains("\"environment\":\"production\""),
            "settings response must expose environment: {json}"
        );
    }

    #[test]
    fn exception_request_url_is_written_only_when_it_changes() {
        let set = SystemSettings {
            exception_request_url: Some("https://help.example/{package}".to_string()),
            ..sample_settings()
        };
        let update = |v: Option<&str>| UpdateSystemSettingsRequest {
            exception_request_url: v.map(str::to_string),
            ..Default::default()
        };
        assert_eq!(changed_exception_request_url(&update(None), &set), None);
        assert_eq!(
            changed_exception_request_url(&update(Some(" https://help.example/{package} ")), &set),
            None
        );
        assert_eq!(
            changed_exception_request_url(&update(Some("")), &set),
            Some(("https://help.example/{package}".to_string(), String::new()))
        );
        assert_eq!(
            changed_exception_request_url(&update(Some("https://y.example")), &sample_settings()),
            Some((String::new(), "https://y.example".to_string()))
        );
        let posted_back = serde_json::to_value(&set).unwrap();
        assert_eq!(
            parse_update(&posted_back).exception_request_url.as_deref(),
            Some("https://help.example/{package}")
        );
        assert!(validate(posted_back, false).is_ok());
        // Handed to every refused client to click, so only an absolute http(s) URL is stored
        for bad in [
            "javascript:alert(1)//{package}",
            "/exceptions/request",
            "https://help.example/{package}\r\nX-Evil: 1",
        ] {
            assert!(
                validate(serde_json::json!({ "exception_request_url": bad }), false).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert!(validate(serde_json::json!({ "exception_request_url": "" }), false).is_ok());
    }

    /// #5652: `allow_anonymous_download` (never enforced) is gone from the
    /// response schema.
    #[test]
    fn test_system_settings_response_has_no_allow_anonymous_download_5652() {
        let json = serde_json::to_value(sample_settings()).unwrap();
        assert!(json.get("allow_anonymous_download").is_none(), "{json}");
    }

    /// #5652: the `GET` body posts back unchanged, so a client that sends the
    /// whole object (the web UI does) keeps working.
    #[test]
    fn test_update_accepts_the_get_body_unchanged_5652() {
        let body = serde_json::to_value(sample_settings()).unwrap();
        assert!(validate(body.clone(), false).is_ok());
        assert!(validate(body, true).is_ok());
        assert!(validate(serde_json::json!({}), false).is_ok());
    }

    /// #5652: every writable field is range-checked; negatives were stored.
    #[test]
    fn test_update_rejects_out_of_range_values_per_field_5652() {
        for (key, min, max) in SETTING_RANGES {
            for bad in [min - 1, max + 1, -1] {
                if (*min..=*max).contains(&bad) {
                    continue;
                }
                let err = validate(serde_json::json!({ (*key): bad }), false)
                    .expect_err(&format!("{key}={bad} must be refused"));
                match err {
                    AppError::Validation(msg) => assert!(msg.contains(key), "{msg}"),
                    other => panic!("{key}: expected Validation, got {other:?}"),
                }
            }
            assert!(
                validate(serde_json::json!({ (*key): min }), false).is_ok(),
                "{key}"
            );
            assert!(
                validate(serde_json::json!({ (*key): max }), false).is_ok(),
                "{key}"
            );
        }
    }

    /// #5652: the upload limit is `MAX_UPLOAD_SIZE`; a different value is
    /// refused instead of being stored and ignored.
    #[test]
    fn test_update_refuses_changing_the_read_only_upload_limit_5652() {
        let err = validate(
            serde_json::json!({ "max_upload_size_bytes": 104_857_600 }),
            false,
        )
        .expect_err("a different upload limit must be refused");
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("MAX_UPLOAD_SIZE")),
            "{err:?}"
        );
    }

    /// #5652: `allow_anonymous_download` is refused with a pointer to the
    /// guest-access setting, whatever its value.
    #[test]
    fn test_update_refuses_the_removed_anonymous_download_field_5652() {
        for value in [true, false] {
            let err = validate(
                serde_json::json!({ "allow_anonymous_download": value }),
                false,
            )
            .expect_err("removed field must be refused");
            assert!(
                matches!(&err, AppError::Validation(m) if m.contains("guest_access_enabled")),
                "{err:?}"
            );
        }
    }

    /// #5652: an env-pinned stale threshold cannot be changed here.
    #[test]
    fn test_update_refuses_a_pinned_stale_threshold_5652() {
        assert!(validate(
            serde_json::json!({ "edge_stale_threshold_minutes": 9 }),
            false
        )
        .is_ok());
        let err = validate(
            serde_json::json!({ "edge_stale_threshold_minutes": 9 }),
            true,
        )
        .expect_err("pinned threshold must be refused");
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("PEER_STALE_THRESHOLD_MINUTES")),
            "{err:?}"
        );
    }

    /// #5652: only the fields whose value changes are written and audited.
    #[test]
    fn test_changed_settings_lists_only_changes_5652() {
        let body = serde_json::json!({
            "retention_days": 365,
            "audit_retention_days": 30,
            "backup_retention_count": 3,
        });
        let changed = changed_settings(&parse_update(&body), &sample_settings());
        assert_eq!(
            changed,
            vec![
                ("audit_retention_days", 0, 30),
                ("backup_retention_count", 10, 3)
            ]
        );
        let details = system_setting_audit_details("audit_retention_days", 0, 30);
        assert_eq!(details["key"], "audit_retention_days");
        assert_eq!(details["old_value"], "0");
        assert_eq!(details["new_value"], "30");
    }

    /// Regression (DB-backed, no-op without `DATABASE_URL`): `get_settings`
    /// must thread `config.environment` into the response. The test config
    /// defaults this to "development", matching the runtime default.
    #[tokio::test]
    async fn test_get_settings_exposes_config_environment() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state(pool, "/tmp/admin-settings-env");

        let Json(settings) = get_settings(State(state)).await.unwrap();

        assert_eq!(settings.environment, "development");
    }

    /// The `POST /api/v1/admin/settings` rows (#5652).
    const SETTINGS_KEYS: [&str; 6] = [
        "allow_anonymous_download",
        "max_upload_size_bytes",
        "retention_days",
        "audit_retention_days",
        "backup_retention_count",
        "edge_stale_threshold_minutes",
    ];

    /// #5652 (DB-backed, through the route): `GET` reports the upload limit
    /// in force and no `allow_anonymous_download`; the `GET` body posts back;
    /// a negative value and the removed field answer 400 and store nothing;
    /// each changed field writes one `SETTING_CHANGED` row with the actor.
    #[tokio::test]
    async fn test_post_settings_validates_and_audits_each_change_db_5652() {
        use crate::api::handlers::test_db_helpers as tdh;
        use axum::http::StatusCode;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::admin_settings_serial_lock().await;
        let saved: Vec<(String, serde_json::Value)> =
            sqlx::query_as("SELECT key, value FROM system_settings WHERE key = ANY($1)")
                .bind(&SETTINGS_KEYS[..])
                .fetch_all(&pool)
                .await
                .unwrap();
        sqlx::query("DELETE FROM system_settings WHERE key = ANY($1)")
            .bind(&SETTINGS_KEYS[..])
            .execute(&pool)
            .await
            .unwrap();
        let state = tdh::build_state(pool.clone(), "/tmp/admin-settings-5652");
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let app = || {
            tdh::router_with_auth_ext(
                router(),
                state.clone(),
                tdh::admin_auth(admin_id, &admin_name),
            )
        };
        let post = |body: serde_json::Value| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/settings")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let stored = |key: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, serde_json::Value>(
                    "SELECT value FROM system_settings WHERE key = $1",
                )
                .bind(key)
                .fetch_optional(&pool)
                .await
                .unwrap()
            }
        };

        let (status, body) = tdh::send(app(), tdh::get("/settings".to_string())).await;
        assert_eq!(status, StatusCode::OK);
        let got: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let in_force = state.config.max_upload_size_bytes;
        let in_force_reported = got["max_upload_size_bytes"].as_u64();
        let anon_reported = got.get("allow_anonymous_download").cloned();

        let mut negative = got.clone();
        negative["audit_retention_days"] = serde_json::json!(-5);
        let (neg_status, _) = tdh::send(app(), post(negative)).await;
        let neg_stored = stored("audit_retention_days").await;

        let mut anon = got.clone();
        anon["allow_anonymous_download"] = serde_json::json!(true);
        let (anon_status, _) = tdh::send(app(), post(anon)).await;

        let mut change = got.clone();
        change["retention_days"] = serde_json::json!(30);
        change["backup_retention_count"] = serde_json::json!(3);
        let (change_status, change_body) = tdh::send(app(), post(change)).await;
        let changed: serde_json::Value =
            serde_json::from_slice(&change_body).unwrap_or(serde_json::Value::Null);

        // The audit write is detached; give it a moment.
        let mut audited: Vec<String> = Vec::new();
        for _ in 0..50 {
            audited = sqlx::query_scalar(
                "SELECT details->>'key' FROM audit_log \
                  WHERE action = 'SETTING_CHANGED' AND user_id = $1 ORDER BY 1",
            )
            .bind(admin_id)
            .fetch_all(&pool)
            .await
            .unwrap();
            if audited.len() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        sqlx::query("DELETE FROM system_settings WHERE key = ANY($1)")
            .bind(&SETTINGS_KEYS[..])
            .execute(&pool)
            .await
            .unwrap();
        for (key, value) in &saved {
            sqlx::query("INSERT INTO system_settings (key, value) VALUES ($1, $2)")
                .bind(key)
                .bind(value)
                .execute(&pool)
                .await
                .unwrap();
        }
        let _ = sqlx::query("DELETE FROM audit_log WHERE user_id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await;
        tdh::cleanup_user(&pool, admin_id).await;

        assert_eq!(
            in_force_reported,
            Some(in_force),
            "GET must report the upload limit in force: {got}"
        );
        assert_eq!(anon_reported, None, "removed field still reported: {got}");
        assert_eq!(neg_status, StatusCode::BAD_REQUEST, "negative retention");
        assert_eq!(neg_stored, None, "a refused value must not be stored");
        assert_eq!(anon_status, StatusCode::BAD_REQUEST, "removed field");
        assert_eq!(change_status, StatusCode::OK, "{changed}");
        assert_eq!(changed["retention_days"], 30);
        assert_eq!(changed["backup_retention_count"], 3);
        assert_eq!(
            audited,
            vec!["backup_retention_count", "retention_days"],
            "one SETTING_CHANGED row per changed field"
        );
    }

    /// artifact-keeper-web#618: the build retention settings go through
    /// `POST /api/v1/admin/settings` like the others: reported as 0 (off)
    /// until stored, an update without them keeps them, a negative value is
    /// a 400 and stores nothing, each change writes a `SETTING_CHANGED` row,
    /// and the retention pass reads what was stored
    #[tokio::test]
    async fn build_retention_settings_round_trip_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::build_retention::{self, BuildRetentionPolicy};
        use axum::http::StatusCode;

        const KEYS: [&str; 2] = [
            build_retention::BUILD_RETENTION_DAYS_SETTING,
            build_retention::BUILD_RETENTION_KEEP_LAST_SETTING,
        ];
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::admin_settings_serial_lock().await;
        let saved: Vec<(String, serde_json::Value)> =
            sqlx::query_as("SELECT key, value FROM system_settings WHERE key = ANY($1)")
                .bind(&KEYS[..])
                .fetch_all(&pool)
                .await
                .unwrap();
        sqlx::query("DELETE FROM system_settings WHERE key = ANY($1)")
            .bind(&KEYS[..])
            .execute(&pool)
            .await
            .unwrap();
        let state = tdh::build_state(pool.clone(), "/tmp/admin-build-retention");
        let (admin_id, admin_name) = tdh::create_user(&pool).await;
        let app = || {
            tdh::router_with_auth_ext(
                router(),
                state.clone(),
                tdh::admin_auth(admin_id, &admin_name),
            )
        };
        let post = |body: serde_json::Value| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/settings")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let get = || async {
            let (status, body) = tdh::send(app(), tdh::get("/settings".to_string())).await;
            assert_eq!(status, StatusCode::OK);
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        };

        let before = get().await;
        let mut set = before.clone();
        set["build_retention_days"] = serde_json::json!(30);
        set["build_retention_keep_last"] = serde_json::json!(5);
        let (set_status, _) = tdh::send(app(), post(set)).await;
        let after_set = get().await;
        let policy = build_retention::configured_policy(&pool).await.unwrap();

        let mut without = after_set.clone();
        let fields = without.as_object_mut().unwrap();
        fields.remove("build_retention_days");
        fields.remove("build_retention_keep_last");
        let (without_status, _) = tdh::send(app(), post(without)).await;
        let after_without = get().await;

        let mut negative = after_without.clone();
        negative["build_retention_keep_last"] = serde_json::json!(-1);
        let (neg_status, _) = tdh::send(app(), post(negative)).await;
        let after_negative = get().await;

        let mut off = after_negative.clone();
        off["build_retention_days"] = serde_json::json!(0);
        off["build_retention_keep_last"] = serde_json::json!(0);
        let (off_status, _) = tdh::send(app(), post(off)).await;
        let off_policy = build_retention::configured_policy(&pool).await.unwrap();

        // The audit write is detached, give it a moment
        let mut audited: Vec<String> = Vec::new();
        for _ in 0..50 {
            audited = sqlx::query_scalar(
                "SELECT details->>'key' FROM audit_log \
                  WHERE action = 'SETTING_CHANGED' AND user_id = $1 ORDER BY 1",
            )
            .bind(admin_id)
            .fetch_all(&pool)
            .await
            .unwrap();
            if audited.len() >= 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        sqlx::query("DELETE FROM system_settings WHERE key = ANY($1)")
            .bind(&KEYS[..])
            .execute(&pool)
            .await
            .unwrap();
        for (key, value) in &saved {
            sqlx::query("INSERT INTO system_settings (key, value) VALUES ($1, $2)")
                .bind(key)
                .bind(value)
                .execute(&pool)
                .await
                .unwrap();
        }
        let _ = sqlx::query("DELETE FROM audit_log WHERE user_id = $1")
            .bind(admin_id)
            .execute(&pool)
            .await;
        tdh::cleanup_user(&pool, admin_id).await;

        assert_eq!(before["build_retention_days"], 0, "{before}");
        assert_eq!(before["build_retention_keep_last"], 0, "{before}");
        assert_eq!(set_status, StatusCode::OK);
        assert_eq!(after_set["build_retention_days"], 30, "{after_set}");
        assert_eq!(after_set["build_retention_keep_last"], 5, "{after_set}");
        assert_eq!(
            policy,
            BuildRetentionPolicy {
                days: Some(30),
                keep_last: Some(5),
            }
        );
        assert_eq!(without_status, StatusCode::OK);
        assert_eq!(after_without["build_retention_days"], 30);
        assert_eq!(after_without["build_retention_keep_last"], 5);
        assert_eq!(neg_status, StatusCode::BAD_REQUEST);
        assert_eq!(after_negative["build_retention_keep_last"], 5);
        assert_eq!(off_status, StatusCode::OK);
        assert!(off_policy.is_off(), "{off_policy:?}");
        assert_eq!(
            audited,
            vec![
                "build_retention_days",
                "build_retention_days",
                "build_retention_keep_last",
                "build_retention_keep_last",
            ],
            "one SETTING_CHANGED row per changed field"
        );
    }

    /// #5652 (DB-backed): the stored `edge_stale_threshold_minutes` is the
    /// threshold the background stale-peer detector applies (it used to read
    /// only `PEER_STALE_THRESHOLD_MINUTES`).
    #[tokio::test]
    async fn test_stored_stale_threshold_drives_the_detector_db_5652() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        if crate::services::sync_worker::stale_threshold_from_env().is_some() {
            return; // pinned by the environment of this run
        }
        let _guard = tdh::admin_settings_serial_lock().await;
        let key = crate::services::sync_worker::STALE_THRESHOLD_SETTING;
        let saved: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM system_settings WHERE key = $1")
                .bind(key)
                .fetch_optional(&pool)
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO system_settings (key, value) VALUES ($1, '17'::jsonb) \
             ON CONFLICT (key) DO UPDATE SET value = '17'::jsonb",
        )
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
        let effective =
            crate::services::sync_worker::effective_stale_threshold_minutes(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp/admin-settings-5652-stale");
        let reported = get_settings(State(state)).await.unwrap().0;
        match saved {
            Some(v) => sqlx::query("UPDATE system_settings SET value = $2 WHERE key = $1")
                .bind(key)
                .bind(v),
            None => sqlx::query("DELETE FROM system_settings WHERE key = $1").bind(key),
        }
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(effective, 17);
        assert_eq!(reported.edge_stale_threshold_minutes, 17);
    }

    /// #3069: the npm upstream-feed status endpoint is admin-only and reports
    /// the persisted cursor row of the configured feed.
    #[tokio::test]
    async fn test_npm_upstream_feed_status_admin_only_and_reads_state_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let host = format!("feed-{}.example.test", Uuid::new_v4().simple());
        let feed_url = format!("https://{host}/_changes");
        let state = tdh::build_state_with(pool.clone(), "/tmp/admin-npm-feed-status", |cfg| {
            cfg.npm_upstream_feed_enabled = true;
            cfg.npm_upstream_feed_url = feed_url.clone();
        });
        let feed_key = format!("npm-changes:{feed_url}");
        sqlx::query(
            "INSERT INTO upstream_feed_state (feed_key, last_seq, updated_at) \
             VALUES ($1, '777', now())",
        )
        .bind(&feed_key)
        .execute(&pool)
        .await
        .expect("seed feed state");

        let mut non_admin = admin_auth(Uuid::new_v4(), "feed-viewer");
        non_admin.is_admin = false;
        let denied = get_npm_upstream_feed_status(State(state.clone()), Extension(non_admin)).await;
        let admitted = get_npm_upstream_feed_status(
            State(state),
            Extension(admin_auth(Uuid::new_v4(), "feed-admin")),
        )
        .await;
        sqlx::query("DELETE FROM upstream_feed_state WHERE feed_key = $1")
            .bind(&feed_key)
            .execute(&pool)
            .await
            .expect("cleanup feed state");

        let err = denied.expect_err("non-admin must be refused");
        assert!(matches!(err, AppError::Authorization(_)), "{err:?}");
        let Json(status) = admitted.expect("admin status");
        assert!(status.enabled);
        assert_eq!(
            status.replica_id,
            crate::services::cluster_work::WorkerIdentity::for_process().as_str()
        );
        assert_eq!(status.feed_url, feed_url);
        assert_eq!(status.cursor.as_deref(), Some("777"));
        assert!(status.last_poll_at.is_some());
        assert!(!status.is_leader && !status.cluster_leader_active);
        assert_eq!(status.leader_term_secs, 300);
    }

    // -----------------------------------------------------------------------
    // #2805 — 2FA enforcement policy endpoints (DB-backed; no-op without
    // DATABASE_URL). Serialized on the shared policy-row advisory lock.
    // -----------------------------------------------------------------------

    /// Build an `AuthExtension` for `user_id` as an admin caller.
    fn admin_auth(user_id: Uuid, username: &str) -> AuthExtension {
        AuthExtension {
            user_id,
            username: username.to_string(),
            email: format!("{username}@test.local"),
            is_admin: true,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
            iat_ms: None,
        }
    }

    /// The lockout-safety guard, end to end: an admin who has not enrolled
    /// cannot tighten the policy; the same admin, once enrolled, can; and
    /// loosening never requires enrollment.
    #[tokio::test]
    async fn test_totp_policy_put_enforces_the_you_first_guard() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::totp_policy_serial_lock().await;
        let restore = totp_policy::stored_policy(&pool).await;

        // Deliberately NOT flagged `is_admin` in the database: the admin check
        // is route middleware, and `admin_security`'s accessible-users test
        // asserts a global count that every active admin enters. Creating one
        // here would make that pre-existing race fire. Nothing under test reads
        // the column -- `check_policy_activation` keys on the actor's TOTP
        // state, not their role.
        let (user_id, username) = tdh::create_user(&pool).await;
        totp_policy::store_policy(&pool, TotpPolicy::Disabled, user_id)
            .await
            .expect("seed disabled");

        let state = tdh::build_state(pool.clone(), "/tmp/admin-totp-policy");
        let auth = admin_auth(user_id, &username);

        // 1. Not enrolled -> tightening is refused with 409.
        let refused = update_totp_policy(
            State(state.clone()),
            Extension(auth.clone()),
            Json(UpdateTotpPolicyRequest {
                policy: TotpPolicy::RequiredForAdmins,
            }),
        )
        .await;
        let refused_err = refused.err();

        // 2. Enrol the caller, then the same change is accepted.
        sqlx::query("UPDATE users SET totp_enabled = true WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("enrol caller");
        let accepted = update_totp_policy(
            State(state.clone()),
            Extension(auth.clone()),
            Json(UpdateTotpPolicyRequest {
                policy: TotpPolicy::RequiredForAll,
            }),
        )
        .await;

        // 3. Loosening never requires enrollment.
        sqlx::query("UPDATE users SET totp_enabled = false WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("un-enrol caller");
        let loosened = update_totp_policy(
            State(state.clone()),
            Extension(auth.clone()),
            Json(UpdateTotpPolicyRequest {
                policy: TotpPolicy::Disabled,
            }),
        )
        .await;

        let read = get_totp_policy(State(state), Extension(auth)).await;

        totp_policy::store_policy(&pool, restore, user_id)
            .await
            .expect("restore policy");
        tdh::cleanup_user(&pool, user_id).await;

        assert!(
            matches!(refused_err, Some(AppError::Conflict(_))),
            "an unenrolled admin must not be able to tighten the policy: {refused_err:?}"
        );
        let accepted = accepted.expect("an enrolled admin may tighten").0;
        assert_eq!(accepted.policy, TotpPolicy::RequiredForAll);
        assert_eq!(accepted.source, TotpPolicySource::Database);
        assert!(accepted.editable);

        let loosened = loosened.expect("loosening must never be refused").0;
        assert_eq!(loosened.policy, TotpPolicy::Disabled);

        let read = read.expect("read policy").0;
        assert_eq!(read.policy, TotpPolicy::Disabled);
        // The blast-radius counts must see the local user we created, and the
        // admin subset can never exceed the whole.
        assert!(read.local_users >= 1);
        assert!(read.local_admins <= read.local_users);
    }

    // -----------------------------------------------------------------------
    // API token expiration policy endpoint (#3460)
    // -----------------------------------------------------------------------

    /// PUT stores a consistent policy and GET reflects it; an inconsistent
    /// policy is refused with 400 BEFORE it is stored (a bad range would make
    /// every defaulted mint fail); the non-expiring inventory counts live,
    /// unrevoked tokens split by holder class.
    #[tokio::test]
    async fn test_token_policy_put_round_trips_and_surfaces_non_expiring_tokens() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::token_expiry_policy as tep;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::token_policy_serial_lock().await;
        let before = tep::stored_policy(&pool).await;

        // `is_admin` deliberately left alone — the admin check is route
        // middleware (see the sibling TOTP-policy test's rationale).
        let (user_id, username) = tdh::create_user(&pool).await;
        let (sa_id, _sa_name) = tdh::create_user(&pool).await;
        sqlx::query("UPDATE users SET is_service_account = true WHERE id = $1")
            .bind(sa_id)
            .execute(&pool)
            .await
            .expect("flag service account");

        // Seed inert so the never-expiring mints below are accepted.
        tep::store_policy(&pool, &tep::ApiTokenExpiryPolicy::default(), user_id)
            .await
            .expect("seed inert");

        let state = tdh::build_state(pool.clone(), "/tmp/admin-token-policy");
        let auth_service = crate::services::auth_service::AuthService::new(
            pool.clone(),
            Arc::new(state.config.clone()),
        );
        let user_tok = auth_service
            .generate_api_token(user_id, "never-user", vec!["read:artifacts".into()], None)
            .await
            .expect("mint user token");
        let _sa_tok = auth_service
            .generate_api_token(sa_id, "never-sa", vec!["read:artifacts".into()], None)
            .await
            .expect("mint SA token");

        let auth = admin_auth(user_id, &username);

        // GET: database-sourced, editable, and the inventory sees both tokens.
        let read = get_token_policy(State(state.clone()))
            .await
            .expect("read policy")
            .0;
        assert_eq!(read.source, TokenPolicySource::Database);
        assert!(read.editable);
        assert!(
            read.non_expiring_user_tokens >= 1,
            "user-held never-expiring token must be surfaced: {}",
            read.non_expiring_user_tokens
        );
        assert!(
            read.non_expiring_service_account_tokens >= 1,
            "SA-held never-expiring token must be surfaced: {}",
            read.non_expiring_service_account_tokens
        );

        // PUT an inconsistent policy -> 400, nothing stored.
        let bad = update_token_policy(
            State(state.clone()),
            Extension(auth.clone()),
            Json(UpdateTokenPolicyRequest {
                policy: ApiTokenExpiryPolicy {
                    require_expiration: true,
                    min_days: 30,
                    max_days: 7,
                    default_days: None,
                    apply_to_service_accounts: false,
                },
            }),
        )
        .await;
        assert!(
            matches!(bad, Err(AppError::Validation(_))),
            "min > max must be refused: {bad:?}"
        );
        assert_eq!(
            tep::stored_policy(&pool).await,
            tep::ApiTokenExpiryPolicy::default(),
            "a refused PUT must not have stored anything"
        );

        // PUT a valid enforcing policy -> stored, and GET reflects it.
        let good = ApiTokenExpiryPolicy {
            require_expiration: true,
            min_days: 1,
            max_days: 60,
            default_days: Some(30),
            apply_to_service_accounts: false,
        };
        let updated = update_token_policy(
            State(state.clone()),
            Extension(auth.clone()),
            Json(UpdateTokenPolicyRequest { policy: good }),
        )
        .await
        .expect("valid policy accepted")
        .0;
        assert_eq!(updated.policy, good);
        assert_eq!(tep::stored_policy(&pool).await, good);

        // The pre-existing never-expiring token STILL authenticates — the
        // endpoint's contract says enabling enforcement is mint-time only.
        auth_service
            .validate_api_token(&user_tok.0)
            .await
            .expect("existing token must survive the policy change");

        tep::store_policy(&pool, &before, user_id)
            .await
            .expect("restore");
        tdh::cleanup_user(&pool, user_id).await;
        tdh::cleanup_user(&pool, sa_id).await;
    }

    /// While `API_TOKEN_EXPIRATION_*` pins the policy, GET reports the pin as
    /// environment-sourced/read-only and PUT is refused with 409.
    #[tokio::test]
    async fn test_token_policy_put_is_refused_while_pinned_by_env() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::token_policy_serial_lock().await;

        let (user_id, username) = tdh::create_user(&pool).await;
        let pinned = ApiTokenExpiryPolicy {
            require_expiration: true,
            min_days: 1,
            max_days: 90,
            default_days: Some(90),
            apply_to_service_accounts: false,
        };
        let state = tdh::build_state_with(pool.clone(), "/tmp/admin-token-pinned", |cfg| {
            cfg.api_token_expiry_policy = Some(pinned);
        });
        let auth = admin_auth(user_id, &username);

        let read = get_token_policy(State(state.clone())).await;
        let write = update_token_policy(
            State(state),
            Extension(auth),
            Json(UpdateTokenPolicyRequest {
                policy: ApiTokenExpiryPolicy::default(),
            }),
        )
        .await;
        let write_err = write.err();

        tdh::cleanup_user(&pool, user_id).await;

        let read = read.expect("read policy").0;
        assert_eq!(read.policy, pinned);
        assert_eq!(read.source, TokenPolicySource::Environment);
        assert!(!read.editable);
        assert!(
            matches!(write_err, Some(AppError::Conflict(_))),
            "a pinned policy must refuse writes: {write_err:?}"
        );
    }

    /// While `TOTP_POLICY` pins the policy, the API reports it as
    /// non-editable and refuses every change — including a loosening one,
    /// because the write would silently do nothing.
    #[tokio::test]
    async fn test_totp_policy_put_is_refused_while_pinned_by_env() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::totp_policy_serial_lock().await;

        let (user_id, username) = tdh::create_user(&pool).await;
        // `is_admin` is deliberately left alone -- see the sibling test.
        sqlx::query("UPDATE users SET totp_enabled = true WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("enrol caller");

        let state = tdh::build_state_with(pool.clone(), "/tmp/admin-totp-pinned", |cfg| {
            cfg.totp_policy = Some(TotpPolicy::RequiredForAll);
        });
        let auth = admin_auth(user_id, &username);

        let read = get_totp_policy(State(state.clone()), Extension(auth.clone())).await;
        let write = update_totp_policy(
            State(state),
            Extension(auth),
            Json(UpdateTotpPolicyRequest {
                policy: TotpPolicy::Disabled,
            }),
        )
        .await;
        let write_err = write.err();

        tdh::cleanup_user(&pool, user_id).await;

        let read = read.expect("read policy").0;
        assert_eq!(read.policy, TotpPolicy::RequiredForAll);
        assert_eq!(read.source, TotpPolicySource::Environment);
        assert!(!read.editable);
        assert!(read.caller_totp_enabled);
        assert!(
            matches!(write_err, Some(AppError::Conflict(_))),
            "a pinned policy must refuse writes: {write_err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // BackupResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_backup_response_serialization() {
        let resp = BackupResponse {
            id: Uuid::nil(),
            backup_type: "full".to_string(),
            status: "completed".to_string(),
            storage_path: Some("backups/2024/01/01/test.tar.gz".to_string()),
            size_bytes: 1024,
            artifact_count: 42,
            started_at: None,
            completed_at: None,
            error_message: None,
            created_by: None,
            created_at: chrono::Utc::now(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["type"], "full");
        assert_eq!(json["status"], "completed");
        assert_eq!(json["size_bytes"], 1024);
        assert_eq!(json["artifact_count"], 42);
    }

    // -----------------------------------------------------------------------
    // SystemStats serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_system_stats_serialization() {
        let stats = SystemStats {
            total_repositories: 10,
            total_artifacts: 500,
            total_storage_bytes: 1_000_000_000,
            total_downloads: 5000,
            proxy_download_count: 1200,
            total_users: 25,
            active_peers: 3,
            pending_sync_tasks: 0,
            proxy_artifact_count: 12,
            proxy_storage_bytes: 2_000_000,
            storage_quota: crate::services::quota::StorageQuotaStatus::unset(1_000_000_000),
            transfer_quota: crate::services::quota::TransferQuotaStatus::unset(),
            max_upload_bytes: 1024,
            quota_help_url: None,
        };
        let json = serde_json::to_value(&stats).unwrap();
        assert_eq!(json["storage_quota"]["enabled"], false);
        assert_eq!(json["storage_quota"]["state"], "ok");
        assert_eq!(json["storage_quota"]["used_bytes"], 1_000_000_000i64);
        assert!(json["storage_quota"]["quota_bytes"].is_null());
        assert_eq!(json["transfer_quota"]["state"], "ok");
        assert_eq!(json["max_upload_bytes"], 1024);
        assert!(json["quota_help_url"].is_null());
        assert_eq!(json["total_repositories"], 10);
        assert_eq!(json["total_artifacts"], 500);
        assert_eq!(json["total_storage_bytes"], 1_000_000_000i64);
        assert_eq!(json["total_downloads"], 5000);
        assert_eq!(json["proxy_download_count"], 1200);
        assert_eq!(json["total_users"], 25);
        assert_eq!(json["proxy_artifact_count"], 12);
        assert_eq!(json["proxy_storage_bytes"], 2_000_000i64);
    }

    /// The four counts `/admin/stats` reads, by the live `COUNT(*)` queries it
    /// ran before #3094: (live artifacts, proxy cache rows, hosted downloads,
    /// proxy downloads).
    async fn live_stat_counts(pool: &sqlx::PgPool) -> [i64; 4] {
        let mut out = [0i64; 4];
        for (i, t) in crate::services::row_counts::COUNTED_TABLES
            .iter()
            .enumerate()
        {
            out[i] = sqlx::query_scalar(t.live_count_sql)
                .fetch_one(pool)
                .await
                .expect("live count");
        }
        out
    }

    /// The same four figures as `get_system_stats` reports them.
    async fn reported_stat_counts(pool: &sqlx::PgPool) -> [i64; 4] {
        let mut conn = pool.acquire().await.expect("acquire");
        let s = collect_system_stats(&mut conn)
            .await
            .expect("collect stats");
        [
            s.total_artifacts,
            s.proxy_artifact_count,
            s.total_downloads - s.proxy_download_count,
            s.proxy_download_count,
        ]
    }

    async fn assert_stats_match_live(pool: &sqlx::PgPool, step: &str) -> [i64; 4] {
        let live = live_stat_counts(pool).await;
        assert_eq!(
            reported_stat_counts(pool).await,
            live,
            "after {step}: /admin/stats counts [artifacts, proxy cache, downloads, \
             proxy downloads] must equal the live COUNT(*) figures"
        );
        live
    }

    /// #3094: `/admin/stats` reads its four large-table counts from the
    /// trigger-kept `row_count_deltas` (migration 414) instead of COUNT(*),
    /// and every figure must stay identical to the live count through every
    /// kind of write: rows that predate the triggers (seeded once), multi-row
    /// inserts, soft delete and restore, hard deletes, an upsert that updates
    /// instead of inserting, a rolled-back transaction, a cascaded repository
    /// delete, TRUNCATE, compaction, and drift from a write made with triggers
    /// off (repaired by the true-up). Runs in its own database, since the
    /// counts are global and the shared test database has concurrent writers.
    #[tokio::test]
    async fn test_system_stats_counts_stay_identical_to_live_counts_3094_db() {
        use crate::services::row_counts;

        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = &iso.pool;

        let repo = |key: &'static str| async move {
            sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO repositories (key, name, format, repo_type, storage_path, \
                 visibility) VALUES ($1, $1, 'generic', 'local', '/tmp/x', 'private') \
                 RETURNING id",
            )
            .bind(key)
            .fetch_one(pool)
            .await
            .expect("repository")
        };
        let hosted = repo("stats-hosted").await;
        let other = repo("stats-other").await;

        // Rows written before the migration-414 triggers existed: inserted with
        // triggers off, as on a database that is being upgraded.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, is_deleted, origin) \
             SELECT $1, 'old/' || g, 'old' || g, 10, repeat('a', 64), 'x', 'k/old/' || g, g % 3 = 0, \
                    jsonb_build_object('kind', 'hosted', 'repository_key', 'stats-hosted') \
             FROM generate_series(1, 7) g",
        )
        .bind(hosted)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, metadata_key, \
             size_bytes) SELECT $1, 'old/' || g, 'pk/' || g, 'pm/' || g, 5 \
             FROM generate_series(1, 4) g",
        )
        .bind(other)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO download_statistics (artifact_id) \
             SELECT id FROM artifacts WHERE repository_id = $1",
        )
        .bind(hosted)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_download_statistics (proxy_cache_id, repository_id, path) \
             SELECT id, repository_id, path FROM proxy_cache_artifacts",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // Not seeded yet: the live fallback.
        let live = assert_stats_match_live(pool, "pre-trigger rows, unseeded").await;
        assert_eq!(live, [5, 4, 7, 4], "seeded fixture");

        assert_eq!(row_counts::seed_missing(pool).await.unwrap(), 4);
        assert_eq!(row_counts::seed_missing(pool).await.unwrap(), 0);
        assert_stats_match_live(pool, "seeding").await;
        let seeded: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM row_count_seeds")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(seeded, 4, "every counted table is seeded");

        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, is_deleted) \
             SELECT $1, 'new/' || g, 'new' || g, 10, repeat('b', 64), 'x', 'k/new/' || g, g = 1 \
             FROM generate_series(1, 6) g",
        )
        .bind(hosted)
        .execute(pool)
        .await
        .unwrap();
        assert_stats_match_live(pool, "multi-row insert, one row born deleted").await;

        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE path IN ('new/2', 'new/3')")
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "soft delete").await;
        sqlx::query("UPDATE artifacts SET is_deleted = false WHERE path = 'new/2'")
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "restore").await;
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE path = 'old/3'")
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "soft delete of a deleted row (no change)").await;
        sqlx::query("UPDATE artifacts SET size_bytes = size_bytes + 1")
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "update of other columns").await;
        sqlx::query("DELETE FROM artifacts WHERE path IN ('new/4', 'new/1', 'old/6')")
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "hard delete of live and deleted rows").await;

        sqlx::query(
            "INSERT INTO download_statistics (artifact_id) \
             SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(hosted)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM download_statistics WHERE ctid IN (SELECT ctid FROM download_statistics LIMIT 2)")
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "downloads recorded and pruned").await;

        // A fill: a placeholder insert, then the commit's upsert updates it.
        for size in [0i64, 42] {
            crate::services::proxy_catalog::upsert(
                pool, other, "new/fill", "pk/fill", "pm/fill", size, None, None, None, None,
            )
            .await
            .unwrap();
        }
        crate::services::proxy_catalog::record_proxy_download(
            pool, other, "new/fill", "pk/fill", "pm/fill", None, None, None,
        )
        .await
        .unwrap();
        assert_stats_match_live(pool, "proxy fill and serve (insert, then conflict update)").await;

        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, metadata_key, \
             size_bytes) VALUES ($1, 'rolled/back', 'k', 'm', 1)",
        )
        .bind(other)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        assert_stats_match_live(pool, "rolled-back insert").await;

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(other)
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "repository delete cascading to its cache rows").await;

        let before_compact: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM row_count_deltas")
            .fetch_one(pool)
            .await
            .unwrap();
        assert!(row_counts::compact(pool).await.unwrap() as i64 == before_compact);
        let after_compact: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM row_count_deltas")
            .fetch_one(pool)
            .await
            .unwrap();
        assert!(after_compact <= 4, "one row per table after compaction");
        assert_stats_match_live(pool, "compaction").await;

        sqlx::query("TRUNCATE proxy_download_statistics")
            .execute(pool)
            .await
            .unwrap();
        assert_stats_match_live(pool, "TRUNCATE").await;

        for t in row_counts::COUNTED_TABLES {
            assert_eq!(
                row_counts::true_up(pool, t).await.unwrap(),
                Some(0),
                "{}: no drift through trigger-kept writes",
                t.name
            );
        }

        // Drift: a write with triggers off is invisible to the deltas until
        // the true-up repairs it.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("DELETE FROM download_statistics")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let drift = row_counts::true_up(pool, row_counts::DOWNLOAD_STATISTICS)
            .await
            .unwrap()
            .expect("not contended");
        assert!(drift < 0, "the true-up repairs the drift ({drift})");
        assert_stats_match_live(pool, "true-up after a trigger-less delete").await;

        // The daily true-up: nothing to do while every table is fresh; once
        // stale, only the holder of the scheduler lease runs it.
        assert!(row_counts::true_up_if_due(pool).await.unwrap().is_empty());
        sqlx::query("UPDATE row_count_seeds SET trued_up_at = now() - interval '24 hours'")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO scheduler_leases (job_name, owner_id, claim_token, lease_expires_at) \
             VALUES ($1, 'another-replica', gen_random_uuid(), now() + interval '1 hour')",
        )
        .bind(row_counts::TRUE_UP_LEASE)
        .execute(pool)
        .await
        .unwrap();
        assert!(
            row_counts::true_up_if_due(pool).await.unwrap().is_empty(),
            "another replica holds the lease"
        );
        sqlx::query("DELETE FROM scheduler_leases WHERE job_name = $1")
            .bind(row_counts::TRUE_UP_LEASE)
            .execute(pool)
            .await
            .unwrap();
        let done = row_counts::true_up_if_due(pool).await.unwrap();
        assert_eq!(done.len(), 4, "every stale table is trued up: {done:?}");
        assert!(done.iter().all(|(_, d)| *d == Some(0)), "{done:?}");
        assert!(
            row_counts::true_up_if_due(pool).await.unwrap().is_empty(),
            "fresh again"
        );
        assert_stats_match_live(pool, "daily true-up").await;
    }

    /// DB-backed (skips without `DATABASE_URL`): `get_system_stats` must
    /// surface `proxy_cache_artifacts` rows through `proxy_artifact_count` /
    /// `proxy_storage_bytes`.
    ///
    /// The endpoint aggregates the WHOLE table, and the suite runs
    /// process-per-test against a SHARED database, so a before/after delta
    /// read through the pool races every concurrent proxy-cache writer. The
    /// old bounded retry lowered that rate but did not remove it (#4250).
    ///
    /// Instead the handler's own queries ([`collect_system_stats`]) run
    /// inside one REPEATABLE READ transaction. Every statement in it reads
    /// the same snapshot, so rows other tests commit meanwhile are invisible,
    /// while this transaction's own inserts are visible. The migration-182
    /// trigger charges are queued and applied at COMMIT since #5084, so the
    /// helper flushes them explicitly with `SET CONSTRAINTS ALL IMMEDIATE`
    /// before reading the ledger. The deltas are therefore exact, and nothing
    /// is committed: the rollback is the cleanup.
    ///
    /// Two things are checked in that snapshot:
    ///  - the per-repository accounting the global figures are built from
    ///    (#2785, #3094): this repository's ledger `proxy_bytes` and
    ///    `proxy_cache_artifacts` count go from 0 to exactly the seeded rows;
    ///  - the handler's wiring: its totals move by exactly the same amount,
    ///    and `total_storage_bytes` moves with `proxy_storage_bytes` (the
    ///    proxy figure is a breakdown of the total, #3650).
    ///
    /// The only retry is on SQLSTATE 40001: a REPEATABLE READ write can hit a
    /// serialization failure if a concurrent ledger reconcile touches this
    /// repository's ledger row. That aborts the attempt before any assertion,
    /// so it cannot hide a wrong total.
    #[tokio::test]
    async fn test_get_system_stats_reports_proxy_cache_totals_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "remote", "pypi").await;
        let sizes: [i64; 2] = [1_234, 8_766];

        let mut observed = None;
        for _attempt in 0..5 {
            match proxy_stats_in_one_snapshot(&pool, repo_id, &sizes).await {
                Ok(o) => {
                    observed = Some(o);
                    break;
                }
                Err(e)
                    if e.as_database_error().and_then(|d| d.code()).as_deref() == Some("40001") =>
                {
                    continue
                }
                Err(e) => panic!("proxy stats snapshot failed: {e}"),
            }
        }
        let (before, after, repo_before, repo_after) =
            observed.expect("every attempt hit a serialization failure");

        let rows = sizes.len() as i64;
        let bytes: i64 = sizes.iter().sum();
        assert_eq!(repo_before, (0, 0), "fresh repository has no proxy usage");
        assert_eq!(
            repo_after,
            (rows, bytes),
            "per-repository proxy count / ledger proxy_bytes"
        );
        assert_eq!(
            after.proxy_artifact_count - before.proxy_artifact_count,
            rows,
            "get_system_stats.proxy_artifact_count must include proxy_cache_artifacts rows"
        );
        assert_eq!(
            after.proxy_storage_bytes - before.proxy_storage_bytes,
            bytes,
            "get_system_stats.proxy_storage_bytes must include proxy_cache_artifacts bytes"
        );
        assert_eq!(
            after.total_storage_bytes - before.total_storage_bytes,
            bytes,
            "proxy bytes are a breakdown of total_storage_bytes"
        );
        assert_eq!(
            after.proxy_download_count - before.proxy_download_count,
            rows,
            "get_system_stats.proxy_download_count must count proxy serves (#4539)"
        );
        assert_eq!(
            after.total_downloads - before.total_downloads,
            rows,
            "proxy serves are a breakdown of total_downloads (#4539)"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// One attempt of the test above: `(stats before, stats after,
    /// (count, ledger proxy_bytes) for the repository before, ... after)`,
    /// all read in a single REPEATABLE READ snapshot that is rolled back.
    async fn proxy_stats_in_one_snapshot(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        sizes: &[i64],
    ) -> std::result::Result<(SystemStats, SystemStats, (i64, i64), (i64, i64)), sqlx::Error> {
        async fn repo_proxy_usage(
            conn: &mut sqlx::PgConnection,
            repo_id: Uuid,
        ) -> std::result::Result<(i64, i64), sqlx::Error> {
            sqlx::query_as(
                "SELECT \
                   (SELECT COUNT(*) FROM proxy_cache_artifacts WHERE repository_id = $1), \
                   COALESCE((SELECT proxy_bytes FROM repository_usage_ledger \
                             WHERE repository_id = $1), 0)::BIGINT",
            )
            .bind(repo_id)
            .fetch_one(conn)
            .await
        }

        let mut tx = pool.begin().await?;
        // Must precede the first query: the snapshot is taken there.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;

        let before = collect_system_stats(&mut tx)
            .await
            .expect("collect stats before seeding");
        let repo_before = repo_proxy_usage(&mut tx, repo_id).await?;

        for (i, size) in sizes.iter().enumerate() {
            sqlx::query(
                "INSERT INTO proxy_cache_artifacts \
                 (repository_id, path, storage_key, metadata_key, size_bytes) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(repo_id)
            .bind(format!("stats/pkg-{i}.whl"))
            .bind(format!(
                "proxy-cache/{repo_id}/stats/pkg-{i}.whl/__content__"
            ))
            .bind(format!(
                "proxy-cache/{repo_id}/stats/pkg-{i}.whl/__cache_meta__.json"
            ))
            .bind(size)
            .execute(&mut *tx)
            .await?;
        }
        // One proxy serve per seeded entry (#4539).
        sqlx::query(
            "INSERT INTO proxy_download_statistics (proxy_cache_id, repository_id, path) \
             SELECT id, repository_id, path FROM proxy_cache_artifacts WHERE repository_id = $1",
        )
        .bind(repo_id)
        .execute(&mut *tx)
        .await?;

        // #5084: row-trigger deltas are queued and applied at COMMIT. Flush
        // them now so the two same-snapshot reads below observe the ledger
        // charge without leaving the REPEATABLE READ transaction.
        sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
            .execute(&mut *tx)
            .await?;

        let after = collect_system_stats(&mut tx)
            .await
            .expect("collect stats after seeding");
        let repo_after = repo_proxy_usage(&mut tx, repo_id).await?;

        tx.rollback().await?;
        Ok((before, after, repo_before, repo_after))
    }

    /// DB-backed (skips without `DATABASE_URL`): the proxy-cache aggregate
    /// must COALESCE `SUM(size_bytes)` to 0 — not NULL — over an empty set,
    /// since the handler decodes the column as a non-nullable BIGINT
    /// (`"size!"`). Without the COALESCE, `SUM` yields SQL NULL and the
    /// `(i64, i64)` decode below is a hard error, so this test fails.
    ///
    /// #3277: the empty set is a SCOPED subset, not the whole table. The
    /// suite runs process-per-test against a SHARED database, and the
    /// previous shape (DELETE everything + cluster-wide aggregate inside a
    /// rolled-back transaction) raced concurrent tests: READ COMMITTED lets
    /// the SELECT see rows other tests commit after the DELETE. Filtering on
    /// a freshly generated `repository_id` gives a subset the FK to
    /// `repositories` guarantees is empty — `SUM` over zero rows is NULL
    /// either way, so the COALESCE contract is exercised identically with no
    /// global assumption. Same approach as #3242 for the storage-GC
    /// footprint test.
    #[tokio::test]
    async fn test_proxy_cache_stats_query_empty_table_coalesces_to_zero_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Never inserted into `repositories`, so the FK guarantees no
        // `proxy_cache_artifacts` row can carry it: a deterministically
        // empty subset regardless of concurrent suite activity.
        let unused_repo_id = Uuid::new_v4();

        let (count, size): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0)::BIGINT \
             FROM proxy_cache_artifacts WHERE repository_id = $1",
        )
        .bind(unused_repo_id)
        .fetch_one(&pool)
        .await
        .expect("aggregate over empty proxy cache subset");

        assert_eq!(count, 0);
        assert_eq!(size, 0, "COALESCE must map SUM's NULL to 0 on an empty set");
    }

    // -----------------------------------------------------------------------
    // #3650 — usage-ledger backfill
    // -----------------------------------------------------------------------

    fn backfill_row(
        key: &str,
        before: Option<i64>,
        hosted: i64,
        proxy: i64,
        oci: i64,
    ) -> crate::services::repository_service::UsageLedgerBackfillRow {
        crate::services::repository_service::UsageLedgerBackfillRow {
            repository_id: Uuid::new_v4(),
            repository_key: key.to_string(),
            before_total_bytes: before,
            hosted_bytes: hosted,
            proxy_bytes: proxy,
            oci_bytes: oci,
        }
    }

    /// The headline is a sum over ledger ROWS, so a repository with no row
    /// contributed nothing before the backfill. Folding `None` in as 0 is what
    /// makes `before_total_storage_bytes` equal what `/admin/stats` actually
    /// reported, and what makes a restored instance's drift its whole
    /// catalogue rather than zero.
    #[test]
    fn ledger_backfill_response_counts_a_missing_row_as_zero_before() {
        let report = crate::services::repository_service::UsageLedgerBackfillReport {
            rows: vec![
                backfill_row("restored", None, 1_000, 20, 300),
                backfill_row("consistent", Some(500), 500, 0, 0),
                backfill_row("drifted", Some(900), 400, 0, 0),
            ],
            repositories_skipped: 2,
        };

        let out = build_ledger_backfill_response(&report);

        assert_eq!(out.repositories_checked, 3);
        assert_eq!(
            out.repositories_repaired, 2,
            "only the repositories whose total actually moved count as repaired"
        );
        assert_eq!(out.repositories_skipped, 2);
        assert_eq!(out.before_total_storage_bytes, 1_400);
        assert_eq!(out.after_total_storage_bytes, 1_320 + 500 + 400);
        assert_eq!(
            out.total_drift_bytes,
            1_320 + 500,
            "drift is summed in absolute value, so an over-count and an under-count \
             cannot cancel each other out and report a healthy instance"
        );
        let restored = &out.repositories[0];
        assert_eq!(restored.before_total_bytes, None);
        assert_eq!(restored.after_total_bytes, 1_320);
        assert_eq!(restored.after_hosted_bytes, 1_000);
        assert_eq!(restored.after_proxy_bytes, 20);
        assert_eq!(restored.after_oci_bytes, 300);
        assert_eq!(restored.drift_bytes, 1_320);
    }

    /// A consistent instance must report zero work: the endpoint is an
    /// absolute recompute, so running it when nothing is wrong is a no-op an
    /// operator can safely reach for.
    #[test]
    fn ledger_backfill_response_is_a_no_op_on_a_consistent_instance() {
        let report = crate::services::repository_service::UsageLedgerBackfillReport {
            rows: vec![backfill_row("a", Some(42), 42, 0, 0)],
            repositories_skipped: 0,
        };
        let out = build_ledger_backfill_response(&report);
        assert_eq!(out.repositories_repaired, 0);
        assert_eq!(out.total_drift_bytes, 0);
        assert_eq!(
            out.before_total_storage_bytes,
            out.after_total_storage_bytes
        );
    }

    /// #3650 DB-backed: a database restored from backup inserts `artifacts` /
    /// `oci_blobs` / `proxy_cache_artifacts` rows WITHOUT firing migration
    /// 182's row-level triggers, so no `repository_usage_ledger` row is ever
    /// written for them and `/admin/stats.total_storage_bytes` — which sums
    /// that ledger (#3134) — undercounts the catalogue.
    ///
    /// Two repositories are seeded with byte-for-byte identical content. One
    /// keeps its trigger-maintained ledger row (the control: what the value
    /// SHOULD be); the other has its row removed, which is exactly the state a
    /// restore leaves behind. The backfill must bring the second to the first,
    /// and a second run must then be a no-op.
    ///
    /// FAILS ON MAIN: there is no endpoint, and no supported path back to a
    /// correct headline short of manual SQL.
    #[tokio::test]
    async fn ledger_backfill_recovers_a_restore_shaped_repository_3650() {
        use crate::api::handlers::test_db_helpers as tdh;

        // The backfill reads and rewrites EVERY repository's ledger row, so it
        // joins the usage-ledger test cluster rather than racing the
        // exact-value trigger tests.
        let _ledger_guard = tdh::usage_ledger_serial_lock().await;
        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let (restored_repo, restored_key, restored_dir) =
            tdh::create_repo(&fx.pool, "local", "docker").await;

        const HOSTED: i64 = 4_096;
        const OCI: i64 = 1_048_576;
        const CACHED: i64 = 2_048;

        for repo in [fx.repo_id, restored_repo] {
            let uid = Uuid::new_v4().simple().to_string();
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                     checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, 'app', 'v1', $3, 'cafe', 'application/octet-stream', $2)",
            )
            .bind(repo)
            // A hosted (non-manifest) key: `oci-manifests/%` rows are not
            // charged to `hosted_bytes` (#4483).
            .bind(format!("cas/ledger-3650/{uid}"))
            .bind(HOSTED)
            .execute(&fx.pool)
            .await
            .expect("seed artifacts row");
            sqlx::query(
                "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(repo)
            .bind(format!("sha256:{uid}{uid}"))
            .bind(OCI)
            .bind(format!("oci-blobs/sha256:{uid}{uid}"))
            .execute(&fx.pool)
            .await
            .expect("seed oci_blobs row");
            sqlx::query(
                "INSERT INTO proxy_cache_artifacts \
                 (repository_id, path, storage_key, metadata_key, size_bytes) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(repo)
            .bind(format!("ledger-3650/{uid}.whl"))
            .bind(format!(
                "proxy-cache/{repo}/ledger-3650/{uid}.whl/__content__"
            ))
            .bind(format!(
                "proxy-cache/{repo}/ledger-3650/{uid}.whl/__cache_meta__.json"
            ))
            .bind(CACHED)
            .execute(&fx.pool)
            .await
            .expect("seed proxy cache row");
        }

        // The control's ledger row is whatever the migration-182 triggers made
        // of those inserts — the authoritative answer this test binds to,
        // rather than to a figure recomputed by the code under test.
        let control: (i64, i64, i64) = sqlx::query_as(
            "SELECT hosted_bytes, proxy_bytes, oci_bytes \
               FROM repository_usage_ledger WHERE repository_id = $1",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("read trigger-maintained ledger row");

        // Restore shape: identical rows, no ledger row. (A restore never
        // writes one because the triggers only fire on live INSERTs.)
        sqlx::query("DELETE FROM repository_usage_ledger WHERE repository_id = $1")
            .bind(restored_repo)
            .execute(&fx.pool)
            .await
            .expect("drop the ledger row a restore would never have written");

        let admin = AuthExtension {
            is_admin: true,
            ..tdh::make_auth(fx.user_id, &fx.username)
        };
        let Json(first) =
            backfill_storage_ledger(State(fx.state.clone()), Extension(admin.clone()))
                .await
                .expect("first backfill");
        let Json(second) =
            backfill_storage_ledger(State(fx.state.clone()), Extension(admin.clone()))
                .await
                .expect("second backfill");

        let after: (i64, i64, i64) = sqlx::query_as(
            "SELECT hosted_bytes, proxy_bytes, oci_bytes \
               FROM repository_usage_ledger WHERE repository_id = $1",
        )
        .bind(restored_repo)
        .fetch_one(&fx.pool)
        .await
        .expect("read backfilled ledger row");

        let find = |resp: &LedgerBackfillResponse, id: Uuid| {
            resp.repositories
                .iter()
                .find(|r| r.repository_id == id)
                .map(|r| (r.before_total_bytes, r.after_total_bytes, r.drift_bytes))
                .expect("repository present in the backfill report")
        };
        let restored_first = find(&first, restored_repo);
        let control_first = find(&first, fx.repo_id);
        let restored_second = find(&second, restored_repo);
        let reported_key = first
            .repositories
            .iter()
            .find(|r| r.repository_id == restored_repo)
            .map(|r| r.repository_key.clone())
            .unwrap_or_default();

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(restored_repo)
            .execute(&fx.pool)
            .await
            .expect("delete the restore-shaped repo");
        let _ = std::fs::remove_dir_all(&restored_dir);
        fx.teardown().await;

        assert_eq!(
            after, control,
            "#3650: the backfilled row must equal the trigger-maintained row for \
             byte-for-byte identical content — the migration-182 rules, not an \
             approximation of them"
        );
        assert_eq!(control, (HOSTED, CACHED, OCI));
        assert_eq!(
            reported_key, restored_key,
            "the report must name the repository"
        );
        assert_eq!(
            restored_first.0, None,
            "a restore leaves NO ledger row; the report must say so rather than print 0"
        );
        assert_eq!(restored_first.1, HOSTED + CACHED + OCI);
        assert_eq!(
            restored_first.2,
            HOSTED + CACHED + OCI,
            "the whole restored catalogue is drift, which is the magnitude of the \
             headline's undercount"
        );
        assert_eq!(
            control_first.2, 0,
            "a repository whose triggers ran must be untouched; the backfill is a \
             recompute, not a rewrite of healthy rows"
        );
        assert_eq!(
            restored_second.2, 0,
            "idempotent: the second run must find nothing left to repair"
        );
        assert_eq!(restored_second.0, Some(HOSTED + CACHED + OCI));
    }

    /// The backfill rewrites every repository's accounting, so it is admin
    /// only — an ordinary authenticated caller must be refused.
    #[tokio::test]
    async fn ledger_backfill_requires_admin_3650() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let non_admin = tdh::make_auth(fx.user_id, &fx.username);
        let result = backfill_storage_ledger(State(fx.state.clone()), Extension(non_admin)).await;
        fx.teardown().await;

        assert!(
            matches!(result, Err(AppError::Unauthorized(_))),
            "a non-admin caller must not be able to rewrite instance-wide accounting"
        );
    }

    /// DB-backed regression for #3134: the dashboard `total_storage_bytes`
    /// must include OCI layer/config blob bytes. Blobs live in `oci_blobs`,
    /// not `artifacts` (only manifests land there), so the old raw
    /// `SUM(artifacts.size_bytes)` reported a docker repository at a few KiB
    /// of manifests while it held GiBs of layers.
    ///
    /// The fixture also pins the surrounding accounting semantics:
    ///  - LOGICAL counting: a blob digest cross-repo-mounted into two
    ///    repositories counts once per repository (like the per-repo storage
    ///    column and quota), while extra manifest references to the same blob
    ///    within one repository do NOT multiply the figure (two
    ///    `manifest_blob_refs` rows are seeded for the shared digest).
    ///  - Positive control: a non-OCI repository's hosted bytes are still
    ///    counted, and a proxy-cache catalog row is still counted.
    ///  - No double count: a legacy backfilled `artifacts` row with a
    ///    `proxy-cache/%` storage key is excluded from the total (its bytes
    ///    are represented by the catalog row instead).
    ///
    /// The handler aggregates the whole ledger and the suite shares one
    /// database, so a delta read there absorbs other tests' rows (#4256). This
    /// test owns a private database ([`crate::testing::try_isolated_pool`]):
    /// nothing else can move the totals, so the deltas are exact and there is
    /// no retry. It is not the REPEATABLE READ snapshot used by
    /// `test_get_system_stats_reports_proxy_cache_totals_db` because it also
    /// reconciles the ledger, which reads committed rows.
    #[tokio::test]
    async fn test_system_stats_total_storage_includes_oci_blob_bytes() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::repository_service::RepositoryService;

        let Some(iso) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let pool = iso.pool.clone();
        let state = tdh::build_state(pool.clone(), "/tmp/admin-oci-stats");
        let repo_service = RepositoryService::new(pool.clone());

        // Distinctive prime multiples of 1 TB so the expected delta cannot be
        // assembled by accident from a different combination of components.
        const TB: i64 = 1_000_000_000_000;
        const MANIFEST: i64 = 11 * TB; // artifacts row in the docker repo
        const BLOB_SHARED: i64 = 23 * TB; // digest mounted in BOTH docker repos
        const BLOB_SOLO: i64 = 37 * TB; // blob only in the first docker repo
        const HOSTED_PLAIN: i64 = 41 * TB; // artifacts row in the generic repo
        const LEGACY: i64 = 53 * TB; // legacy `proxy-cache/%` artifacts row
        const CACHED: i64 = 61 * TB; // proxy_cache_artifacts catalog row

        // Once per repo: BLOB_SHARED twice (two repos), refs don't multiply.
        const EXPECTED_TOTAL_DELTA: i64 =
            MANIFEST + 2 * BLOB_SHARED + BLOB_SOLO + HOSTED_PLAIN + CACHED;

        let (oci_a, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        let (oci_b, _, _) = tdh::create_repo(&pool, "local", "docker").await;
        let (plain, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (remote, _, _) = tdh::create_repo(&pool, "remote", "pypi").await;
        let repo_ids = [oci_a, oci_b, plain, remote];

        let Json(before) = get_system_stats(
            State(state.clone()),
            Extension(tdh::admin_auth(Uuid::new_v4(), "stats-admin")),
        )
        .await
        .unwrap();

        let digest_shared = format!("sha256:{:0>64}", Uuid::new_v4().simple());
        let digest_solo = format!("sha256:{:0>64}", Uuid::new_v4().simple());

        for (repo, name, size, storage_key) in [
            (
                oci_a,
                "manifest",
                MANIFEST,
                format!("oci/{oci_a}/manifests/m"),
            ),
            (
                plain,
                "plain",
                HOSTED_PLAIN,
                format!("generic/{plain}/plain.bin"),
            ),
            (
                remote,
                "legacy",
                LEGACY,
                format!("proxy-cache/{remote}/legacy.whl"),
            ),
        ] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $3, '1.0.0', $4, $5, 'application/octet-stream', $6)",
            )
            .bind(repo)
            .bind(format!("stats-3134/{name}/{}", Uuid::new_v4()))
            .bind(name)
            .bind(size)
            .bind(format!("{:0>64}", "3134"))
            .bind(storage_key)
            .execute(&pool)
            .await
            .expect("seed artifacts row");
        }

        for (repo, digest, size) in [
            (oci_a, &digest_shared, BLOB_SHARED),
            (oci_b, &digest_shared, BLOB_SHARED),
            (oci_a, &digest_solo, BLOB_SOLO),
        ] {
            sqlx::query(
                "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(repo)
            .bind(digest)
            .bind(size)
            .bind(format!("oci-blobs/{digest}"))
            .execute(&pool)
            .await
            .expect("seed oci_blobs row");
        }

        // Two manifests referencing the shared blob in the same repo:
        // per-REFERENCE counting would inflate the figure; per-repo-row
        // counting (the ledger's) must not.
        for i in 0..2 {
            sqlx::query(
                "INSERT INTO manifest_blob_refs \
                 (manifest_digest, blob_digest, repository_id, kind) \
                 VALUES ($1, $2, $3, 'layer')",
            )
            .bind(format!("sha256:{:0>63}{i}", Uuid::new_v4().simple()))
            .bind(&digest_shared)
            .bind(oci_a)
            .execute(&pool)
            .await
            .expect("seed manifest_blob_refs row");
        }

        sqlx::query(
            "INSERT INTO proxy_cache_artifacts \
             (repository_id, path, storage_key, metadata_key, size_bytes) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(remote)
        .bind("stats-3134/legacy.whl")
        .bind(format!(
            "proxy-cache/{remote}/stats-3134/legacy.whl/__content__"
        ))
        .bind(format!(
            "proxy-cache/{remote}/stats-3134/legacy.whl/__cache_meta__.json"
        ))
        .bind(CACHED)
        .execute(&pool)
        .await
        .expect("seed proxy cache row");

        // The migration-182 triggers charge the ledger inline; reconcile
        // anyway so the assertion binds to the documented authoritative
        // per-repo sums rather than to trigger bookkeeping.
        for repo in repo_ids {
            repo_service
                .reconcile_usage_ledger(repo)
                .await
                .expect("reconcile usage ledger");
        }

        let Json(after) = get_system_stats(
            State(state.clone()),
            Extension(tdh::admin_auth(Uuid::new_v4(), "stats-admin")),
        )
        .await
        .unwrap();

        assert_eq!(
            after.total_storage_bytes - before.total_storage_bytes,
            EXPECTED_TOTAL_DELTA,
            "total_storage_bytes must move by manifest {MANIFEST} + shared blob {BLOB_SHARED} \
             once per mounted repo + solo blob {BLOB_SOLO} + hosted {HOSTED_PLAIN} + cached \
             {CACHED}, with the legacy proxy-cache/% row {LEGACY} excluded"
        );
        assert_eq!(
            after.proxy_storage_bytes - before.proxy_storage_bytes,
            CACHED,
            "proxy_storage_bytes must move by exactly the cached bytes"
        );
    }

    /// DB-backed (skips without `DATABASE_URL`): the #3134 ledger aggregate
    /// must COALESCE `SUM(...)` to 0 — not NULL — over an empty
    /// `repository_usage_ledger` set (a fresh install's dashboard), since
    /// the handler decodes both columns as non-nullable BIGINT (`"total!"`,
    /// `"proxy!"`). Without the COALESCE, `SUM` yields SQL NULL and the
    /// `(i64, i64)` decode is a hard error, so this test fails.
    ///
    /// #3277: same scoped-empty-subset shape as the proxy-cache test above —
    /// the previous DELETE-then-aggregate-in-a-rolled-back-transaction raced
    /// concurrent tests under READ COMMITTED (this table is written by the
    /// migration-182 triggers on every artifact insert suite-wide).
    #[tokio::test]
    async fn test_ledger_totals_query_empty_table_coalesces_to_zero_db() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };

        // Never inserted into `repositories`; the ledger PK/FK guarantees an
        // empty subset for it.
        let unused_repo_id = Uuid::new_v4();

        let (total, proxy): (i64, i64) = sqlx::query_as(
            "SELECT COALESCE(SUM(hosted_bytes + proxy_bytes + oci_bytes), 0)::BIGINT, \
                    COALESCE(SUM(proxy_bytes), 0)::BIGINT \
             FROM repository_usage_ledger WHERE repository_id = $1",
        )
        .bind(unused_repo_id)
        .fetch_one(&pool)
        .await
        .expect("aggregate over empty ledger subset");

        assert_eq!(total, 0, "COALESCE must map SUM's NULL to 0");
        assert_eq!(proxy, 0, "COALESCE must map SUM's NULL to 0");
    }

    // -----------------------------------------------------------------------
    // CleanupResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_cleanup_response_serialization() {
        let resp = CleanupResponse {
            audit_logs_deleted: 100,
            backups_deleted: 2,
            peers_marked_offline: 1,
            stale_uploads_deleted: 3,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["audit_logs_deleted"], 100);
        assert_eq!(json["backups_deleted"], 2);
        assert_eq!(json["peers_marked_offline"], 1);
        assert_eq!(json["stale_uploads_deleted"], 3);
    }

    // -----------------------------------------------------------------------
    // ReindexResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_reindex_response_serialization() {
        let resp = ReindexResponse {
            message: "Full reindex completed successfully".to_string(),
            artifacts_indexed: 500,
            repositories_indexed: 10,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["artifacts_indexed"], 500);
        assert_eq!(json["repositories_indexed"], 10);
        assert!(json["message"].as_str().unwrap().contains("reindex"));
    }

    // -----------------------------------------------------------------------
    // RestoreResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_restore_response_serialization() {
        let resp = RestoreResponse {
            tables_restored: vec!["users".to_string(), "artifacts".to_string()],
            artifacts_restored: 42,
            errors: vec![],
            integrity_anchor: "recorded".to_string(),
            status: "completed".to_string(),
            excluded: vec!["oci_images".to_string()],
        };
        let json = serde_json::to_value(&resp).unwrap();
        // #5654: the restore states whether anything is missing and what the
        // archive never carried.
        assert_eq!(json["status"], "completed");
        assert_eq!(json["excluded"][0], "oci_images");
        assert_eq!(json["tables_restored"].as_array().unwrap().len(), 2);
        assert_eq!(json["artifacts_restored"], 42);
        assert!(json["errors"].as_array().unwrap().is_empty());
        // The caller must be able to see WHAT the archive was checked against
        // (#3373), not just that the restore returned 200.
        assert_eq!(json["integrity_anchor"], "recorded");
    }

    // -----------------------------------------------------------------------
    // Request deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_backup_request_deserialization() {
        let json = r#"{"type": "full"}"#;
        let req: CreateBackupRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.backup_type, Some("full".to_string()));
        assert!(req.repository_ids.is_none());
    }

    #[test]
    fn test_create_backup_request_with_repository_ids() {
        let id = Uuid::new_v4();
        let json = serde_json::json!({"type": "incremental", "repository_ids": [id]});
        let req: CreateBackupRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.backup_type, Some("incremental".to_string()));
        assert_eq!(req.repository_ids.unwrap().len(), 1);
    }

    #[test]
    fn test_create_backup_request_custom_name() {
        let json = r#"{"type": "full", "name": "nightly-prod"}"#;
        let req: CreateBackupRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.name, Some("nightly-prod".to_string()));
    }

    #[test]
    fn test_create_backup_request_name_defaults_none() {
        let json = r#"{"type": "full"}"#;
        let req: CreateBackupRequest = serde_json::from_str(json).unwrap();
        assert!(req.name.is_none());
    }

    #[test]
    fn test_create_backup_request_since_defaults_none() {
        // #2789: without `since` the backup keeps its default (all artifacts).
        let json = r#"{"type": "incremental"}"#;
        let req: CreateBackupRequest = serde_json::from_str(json).unwrap();
        assert!(req.since.is_none());
    }

    #[test]
    fn test_create_backup_request_parses_rfc3339_since() {
        // #2789: an RFC3339 timestamp is accepted and parsed to a UTC instant.
        let json = r#"{"type": "incremental", "since": "2026-01-15T12:30:00Z"}"#;
        let req: CreateBackupRequest = serde_json::from_str(json).unwrap();
        let expected = chrono::DateTime::parse_from_rfc3339("2026-01-15T12:30:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(req.since, Some(expected));
    }

    #[test]
    fn test_cleanup_request_deserialization() {
        let json = r#"{"cleanup_audit_logs": true, "cleanup_old_backups": false}"#;
        let req: CleanupRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.cleanup_audit_logs, Some(true));
        assert_eq!(req.cleanup_old_backups, Some(false));
        assert!(req.cleanup_stale_peers.is_none());
    }

    #[test]
    fn test_restore_request_deserialization() {
        let json = r#"{"restore_database": true}"#;
        let req: RestoreRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.restore_database, Some(true));
        assert!(req.restore_artifacts.is_none());
        assert!(req.target_repository_id.is_none());
    }

    // -----------------------------------------------------------------------
    // settings row parsing logic
    // -----------------------------------------------------------------------

    #[test]
    fn test_settings_row_parsing_bool_value() {
        let val = serde_json::json!(true);
        assert!(val.as_bool().unwrap_or(false));
    }

    #[test]
    fn test_settings_row_parsing_int_value() {
        let val = serde_json::json!(42);
        assert_eq!(val.as_i64().unwrap_or(0), 42);
    }

    #[test]
    fn test_settings_row_parsing_fallback_on_wrong_type() {
        let val = serde_json::json!("not a number");
        assert_eq!(val.as_i64().unwrap_or(100), 100);
    }

    // -----------------------------------------------------------------------
    // #2366: GET /admin/audit — admin can read recorded events; a non-admin is
    // refused by the handler's defense-in-depth check. Skips without
    // `DATABASE_URL`.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_list_audit_logs_admin_reads_and_non_admin_forbidden_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::audit_service::{AuditAction, AuditEntry, AuditService, ResourceType};
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode};
        use axum::Extension as AxumExtension;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;

        // Seed one audit event keyed by a unique resource id.
        let resource_id = Uuid::new_v4();
        AuditService::new(pool.clone())
            .log(
                AuditEntry::new(AuditAction::UserCreated, ResourceType::User)
                    .user(user_id)
                    .resource(resource_id),
            )
            .await
            .expect("seed audit event");

        let state = tdh::build_state(pool.clone(), "/tmp");

        // Admin caller -> 200, and our event is returned when filtered.
        let mut admin_auth = tdh::make_auth(user_id, &username);
        admin_auth.is_admin = true;
        let app = router()
            .with_state(state.clone())
            .layer(AxumExtension::<AuthExtension>(admin_auth));
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("/audit?resource_id={}", resource_id))
            .body(Body::empty())
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "admin can read audit; body: {}",
            String::from_utf8_lossy(&body)
        );
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["action"], "USER_CREATED");
        assert_eq!(v["items"][0]["resource_id"], resource_id.to_string());
        // #2392: the actor's username is embedded server-side so the UI does
        // not have to client-side-join against /admin/users.
        assert_eq!(v["items"][0]["actor_username"], username);

        // Non-admin caller -> 403 (handler defense-in-depth, independent of the
        // `/admin` admin_middleware which is not mounted in this unit router).
        let non_admin = tdh::make_auth(user_id, &username);
        let app2 = router()
            .with_state(state)
            .layer(AxumExtension::<AuthExtension>(non_admin));
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/audit")
            .body(Body::empty())
            .unwrap();
        let (status2, _) = tdh::send(app2, req2).await;
        assert_eq!(status2, StatusCode::FORBIDDEN);

        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&pool)
            .await;
        tdh::cleanup_user(&pool, user_id).await;
    }

    // -----------------------------------------------------------------------
    // download telemetry (#2365)
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_rfc3339_bound_accepts_valid_and_none() {
        assert_eq!(parse_rfc3339_bound(None, "from").unwrap(), None);
        let parsed = parse_rfc3339_bound(Some("2026-07-01T00:00:00Z"), "from")
            .unwrap()
            .unwrap();
        assert_eq!(parsed.to_rfc3339(), "2026-07-01T00:00:00+00:00");
    }

    #[test]
    fn test_parse_rfc3339_bound_rejects_malformed() {
        let err = parse_rfc3339_bound(Some("yesterday"), "to").unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[tokio::test]
    async fn test_query_downloads_filters_by_ip_user_and_artifact() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let artifact_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, 'dl-telemetry', '1.0.0', 10, $3, 'application/octet-stream', $2) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(format!("dl-telemetry/{}.bin", Uuid::new_v4()))
        .bind(format!("{:0>64}", "1"))
        .fetch_one(&pool)
        .await
        .expect("insert artifact");

        // One authenticated download from 203.0.113.10, one anonymous from
        // 203.0.113.11.
        let ctx_authed = crate::api::middleware::download_telemetry::DownloadContext {
            client_ip: Some("203.0.113.10".parse().unwrap()),
            user_id: Some(user_id),
            user_agent: Some("admin-dl-test/1.0".to_string()),
            is_head: false,
        };
        let ctx_anon = crate::api::middleware::download_telemetry::DownloadContext {
            client_ip: Some("203.0.113.11".parse().unwrap()),
            user_id: None,
            user_agent: None,
            is_head: false,
        };
        crate::services::artifact_service::record_download(&pool, artifact_id, &ctx_authed).await;
        crate::services::artifact_service::record_download(&pool, artifact_id, &ctx_anon).await;
        // #2522: the two INSERTs are now spawned off the hot path — wait for
        // both rows to land before asserting on them.
        assert_eq!(
            tdh::download_count_eventually(&pool, artifact_id, 2).await,
            2
        );

        // Filter by artifact: both rows.
        let by_artifact = query_downloads(
            &pool,
            &ListDownloadsQuery {
                artifact_id: Some(artifact_id),
                ..Default::default()
            },
        )
        .await
        .expect("query by artifact");
        assert_eq!(by_artifact.total, 2);
        assert_eq!(by_artifact.downloads.len(), 2);
        // #4539: a hosted row names its source and the artifact's repository.
        assert!(by_artifact.downloads.iter().all(|d| {
            d.source == DownloadSource::Hosted
                && d.repository_id == Some(repo_id)
                && d.path
                    .as_deref()
                    .is_some_and(|p| p.starts_with("dl-telemetry/"))
        }));

        // #4539: the repository filter reaches hosted rows through their
        // artifact, and the source filter excludes them.
        let in_repo = |source| ListDownloadsQuery {
            repository_id: Some(repo_id),
            source,
            ..Default::default()
        };
        let repo_all = query_downloads(&pool, &in_repo(None))
            .await
            .expect("query by repository");
        assert_eq!(
            repo_all.total, 2,
            "hosted rows match their artifact's repository"
        );
        let repo_proxy = query_downloads(&pool, &in_repo(Some(DownloadSource::Proxy)))
            .await
            .expect("query proxy in repository");
        assert_eq!(repo_proxy.total, 0);

        // Filter by IP: only the authenticated row, with the username joined.
        let by_ip = query_downloads(
            &pool,
            &ListDownloadsQuery {
                artifact_id: Some(artifact_id),
                ip: Some("203.0.113.10".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("query by ip");
        assert_eq!(by_ip.total, 1);
        let row = &by_ip.downloads[0];
        assert_eq!(row.user_id, Some(user_id));
        assert_eq!(row.username.as_deref(), Some(username.as_str()));
        assert_eq!(row.ip_address.as_deref(), Some("203.0.113.10"));
        assert_eq!(row.user_agent.as_deref(), Some("admin-dl-test/1.0"));

        // Filter by user: only the authenticated row.
        let by_user = query_downloads(
            &pool,
            &ListDownloadsQuery {
                artifact_id: Some(artifact_id),
                user_id: Some(user_id),
                ..Default::default()
            },
        )
        .await
        .expect("query by user");
        assert_eq!(by_user.total, 1);

        // The anonymous row keeps a NULL user but a real IP.
        let anon = query_downloads(
            &pool,
            &ListDownloadsQuery {
                artifact_id: Some(artifact_id),
                ip: Some("203.0.113.11".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("query anon row");
        assert_eq!(anon.total, 1);
        assert_eq!(anon.downloads[0].user_id, None);

        // Pagination clamps per_page and honors page.
        let paged = query_downloads(
            &pool,
            &ListDownloadsQuery {
                artifact_id: Some(artifact_id),
                page: Some(2),
                per_page: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("paged query");
        assert_eq!(paged.total, 2);
        assert_eq!(paged.downloads.len(), 1);
        assert_eq!(paged.page, 2);

        tdh::cleanup(&pool, repo_id, user_id).await;
    }

    /// #4839: `downloader=anonymous|authenticated` selects rows by whether a
    /// user is attached, on hosted and proxy rows alike, combines with the
    /// other filters, and refuses `anonymous` together with a user.
    #[tokio::test]
    async fn test_query_downloads_downloader_filter() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let artifact_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, 'dl-downloader', '1.0.0', 10, $3, 'application/octet-stream', $2) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(format!("dl-downloader/{}.bin", Uuid::new_v4()))
        .bind(format!("{:0>64}", "2"))
        .fetch_one(&pool)
        .await
        .expect("insert artifact");
        // Two hosted rows (one per kind of downloader) and two proxy rows
        // recorded under the same repository.
        for user in [Some(user_id), None] {
            sqlx::query(
                "INSERT INTO download_statistics (artifact_id, user_id, ip_address) \
                 VALUES ($1, $2, '203.0.113.20')",
            )
            .bind(artifact_id)
            .bind(user)
            .execute(&pool)
            .await
            .expect("insert hosted download");
            sqlx::query(
                "INSERT INTO proxy_download_statistics (repository_id, path, user_id, ip_address) \
                 VALUES ($1, 'proxied/pkg.bin', $2, '203.0.113.21')",
            )
            .bind(repo_id)
            .bind(user)
            .execute(&pool)
            .await
            .expect("insert proxy download");
        }

        let list = |downloader, source| {
            let pool = pool.clone();
            async move {
                query_downloads(
                    &pool,
                    &ListDownloadsQuery {
                        repository_id: Some(repo_id),
                        downloader,
                        source,
                        ..Default::default()
                    },
                )
                .await
                .expect("query downloads")
            }
        };

        assert_eq!(list(None, None).await.total, 4);
        assert_eq!(list(Some(DownloaderFilter::All), None).await.total, 4);

        let anon = list(Some(DownloaderFilter::Anonymous), None).await;
        assert_eq!(anon.total, 2, "one hosted and one proxy anonymous row");
        assert!(anon.downloads.iter().all(|d| d.user_id.is_none()));

        let authed = list(Some(DownloaderFilter::Authenticated), None).await;
        assert_eq!(authed.total, 2);
        assert!(authed.downloads.iter().all(|d| d.user_id == Some(user_id)));

        // Combines with the source filter.
        let anon_proxy = list(
            Some(DownloaderFilter::Anonymous),
            Some(DownloadSource::Proxy),
        )
        .await;
        assert_eq!(anon_proxy.total, 1);
        assert_eq!(anon_proxy.downloads[0].source, DownloadSource::Proxy);
        assert_eq!(anon_proxy.downloads[0].user_id, None);

        // `authenticated` with a user is redundant but valid.
        let authed_user = query_downloads(
            &pool,
            &ListDownloadsQuery {
                repository_id: Some(repo_id),
                user_id: Some(user_id),
                downloader: Some(DownloaderFilter::Authenticated),
                ..Default::default()
            },
        )
        .await
        .expect("authenticated + user_id");
        assert_eq!(authed_user.total, 2);

        // `anonymous` with a user can only match nothing: refused.
        let err = query_downloads(
            &pool,
            &ListDownloadsQuery {
                user_id: Some(user_id),
                downloader: Some(DownloaderFilter::Anonymous),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    /// #4839: the query string spelling of the filter.
    #[test]
    fn test_downloader_filter_query_parsing() {
        use axum::extract::Query;
        let parse = |qs: &str| {
            let uri: axum::http::Uri = format!("/downloads?{qs}").parse().unwrap();
            Query::<ListDownloadsQuery>::try_from_uri(&uri).map(|q| q.0.downloader)
        };
        assert_eq!(parse("").unwrap(), None);
        assert_eq!(
            parse("downloader=all").unwrap(),
            Some(DownloaderFilter::All)
        );
        assert_eq!(
            parse("downloader=anonymous").unwrap(),
            Some(DownloaderFilter::Anonymous)
        );
        assert_eq!(
            parse("downloader=authenticated").unwrap(),
            Some(DownloaderFilter::Authenticated)
        );
        assert!(parse("downloader=bots").is_err());
    }

    /// #4539: the download listing returns proxy pull-through serves alongside
    /// hosted downloads, keyed on the Remote repository and path, and the
    /// `source` / `repository_id` filters select between them.
    #[tokio::test]
    async fn test_query_downloads_includes_proxy_serves_4539() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "remote", "pypi").await;
        let path = format!("simple/p/p-{}.whl", Uuid::new_v4().simple());
        crate::services::proxy_catalog::record_proxy_download(
            &pool,
            repo_id,
            &path,
            "k",
            "m",
            Some(user_id),
            Some("198.51.100.7"),
            Some("pip/24"),
        )
        .await
        .expect("record proxy serve");

        let in_repo = |source| ListDownloadsQuery {
            repository_id: Some(repo_id),
            source,
            ..Default::default()
        };
        let all = query_downloads(&pool, &in_repo(None))
            .await
            .expect("query repo");
        let proxy_only = query_downloads(&pool, &in_repo(Some(DownloadSource::Proxy)))
            .await
            .expect("query proxy");
        let hosted_only = query_downloads(&pool, &in_repo(Some(DownloadSource::Hosted)))
            .await
            .expect("query hosted");
        let by_ip = query_downloads(
            &pool,
            &ListDownloadsQuery {
                ip: Some("198.51.100.7".to_string()),
                user_id: Some(user_id),
                ..Default::default()
            },
        )
        .await
        .expect("query by ip");
        tdh::cleanup(&pool, repo_id, user_id).await;

        assert_eq!(all.total, 1, "the proxy serve is listed");
        let row = &all.downloads[0];
        assert_eq!(row.source, DownloadSource::Proxy);
        assert_eq!(row.artifact_id, None, "proxied content has no artifact row");
        assert_eq!(row.repository_id, Some(repo_id));
        assert_eq!(row.path.as_deref(), Some(path.as_str()));
        assert_eq!(row.username.as_deref(), Some(username.as_str()));
        assert_eq!(row.user_agent.as_deref(), Some("pip/24"));
        assert_eq!(proxy_only.total, 1);
        assert_eq!(hosted_only.total, 0);
        assert_eq!(by_ip.total, 1, "the IP / user filters see proxy serves");
    }

    /// #4539: one page mixing hosted and proxy events is ordered newest
    /// first across both tables, and pagination walks the union.
    #[tokio::test]
    async fn test_query_downloads_orders_and_pages_across_sources_4539() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (local_id, _, _) = tdh::create_repo(&pool, "local", "generic").await;
        let (remote_id, _, _) = tdh::create_repo(&pool, "remote", "generic").await;
        let artifact_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, 'mix/a.bin', 'mix', '1.0.0', 1, $2, 'application/octet-stream', \
             'mix/a.bin') RETURNING id",
        )
        .bind(local_id)
        .bind(format!("{:0>64}", "4539"))
        .fetch_one(&pool)
        .await
        .expect("insert artifact");
        // hosted 1 min ago, proxy 2 min ago, hosted 3 min ago.
        for minutes in [1, 3] {
            sqlx::query(
                "INSERT INTO download_statistics (artifact_id, user_id, downloaded_at) \
                 VALUES ($1, $2, NOW() - make_interval(mins => $3))",
            )
            .bind(artifact_id)
            .bind(user_id)
            .bind(minutes)
            .execute(&pool)
            .await
            .expect("hosted row");
        }
        sqlx::query(
            "INSERT INTO proxy_download_statistics (repository_id, path, user_id, downloaded_at) \
             VALUES ($1, 'mix/b.bin', $2, NOW() - make_interval(mins => 2))",
        )
        .bind(remote_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("proxy row");

        let page = |page| ListDownloadsQuery {
            user_id: Some(user_id),
            page: Some(page),
            per_page: Some(2),
            ..Default::default()
        };
        let first = query_downloads(&pool, &page(1)).await.expect("page 1");
        let second = query_downloads(&pool, &page(2)).await.expect("page 2");
        tdh::cleanup(&pool, remote_id, Uuid::nil()).await;
        tdh::cleanup(&pool, local_id, user_id).await;

        let sources = |r: &DownloadListResponse| -> Vec<(DownloadSource, Option<Uuid>)> {
            r.downloads
                .iter()
                .map(|d| (d.source, d.repository_id))
                .collect()
        };
        assert_eq!((first.total, second.total), (3, 3));
        assert_eq!(
            sources(&first),
            vec![
                (DownloadSource::Hosted, Some(local_id)),
                (DownloadSource::Proxy, Some(remote_id)),
            ],
            "newest first across both tables"
        );
        assert_eq!(
            sources(&second),
            vec![(DownloadSource::Hosted, Some(local_id))]
        );
    }

    #[test]
    fn test_download_source_round_trips() {
        for source in [DownloadSource::Hosted, DownloadSource::Proxy] {
            assert_eq!(
                DownloadSource::try_from(source.as_str().to_string()),
                Ok(source)
            );
            assert_eq!(
                serde_json::to_value(source).unwrap(),
                serde_json::Value::String(source.as_str().to_string())
            );
        }
        assert!(DownloadSource::try_from("mirror".to_string()).is_err());
    }

    #[tokio::test]
    async fn test_record_download_unresolvable_ip_is_null_not_sentinel() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            eprintln!("skipping: DATABASE_URL not set");
            return;
        };
        let (user_id, _username) = tdh::create_user(&pool).await;
        let (repo_id, _repo_key, _dir) = tdh::create_repo(&pool, "local", "generic").await;
        let artifact_id: Uuid = sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, 'dl-null-ip', '1.0.0', 10, $3, 'application/octet-stream', $2) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(format!("dl-null-ip/{}.bin", Uuid::new_v4()))
        .bind(format!("{:0>64}", "2"))
        .fetch_one(&pool)
        .await
        .expect("insert artifact");

        crate::services::artifact_service::record_download(&pool, artifact_id, &Default::default())
            .await;
        // #2522: the INSERT is now spawned — wait for the row before reading it.
        assert_eq!(
            tdh::download_count_eventually(&pool, artifact_id, 1).await,
            1
        );

        let (ip, uid): (Option<String>, Option<Uuid>) = sqlx::query_as(
            "SELECT ip_address, user_id FROM download_statistics WHERE artifact_id = $1",
        )
        .bind(artifact_id)
        .fetch_one(&pool)
        .await
        .expect("stats row");
        assert_eq!(
            ip, None,
            "unresolvable client must record NULL, not 0.0.0.0"
        );
        assert_eq!(uid, None);

        tdh::cleanup(&pool, repo_id, user_id).await;
    }

    // -----------------------------------------------------------------------
    // #3327: a backup run that ends FAILED is reported as the backup resource
    // (HTTP 200, `status = "failed"`, `error_message` naming the cause), not as
    // a transport-level 500.
    //
    // The regression this pins: `execute_backup` used to call
    // `BackupService::execute`, whose `Err` for a failed run propagated through
    // `Result<Json<_>>` into `500 {"code":"INTERNAL_ERROR","message":"Internal
    // server error"}`. The message #3170 composes — the one naming every
    // artifact object whose bytes could not be read, which is the entire point
    // of failing the job — was written to `backups.error_message` and to the
    // server log, and then discarded at the HTTP boundary. An operator
    // triggering a backup got a bare 500 and no way to learn why.
    //
    // The assertion is deliberately on BOTH halves: the status code must not be
    // 5xx, AND the body must carry the failed status plus the causal message.
    // Asserting only on the code would pass for a handler that reports success.
    // -----------------------------------------------------------------------

    /// Insert an artifact row whose bytes are absent from the repository's
    /// resolved storage root, so the backup enumerates a key it cannot read.
    #[cfg(test)]
    async fn insert_unreadable_artifact(pool: &sqlx::PgPool, repo_id: Uuid) -> String {
        let key = format!("bk-3327/{}", Uuid::new_v4());
        sqlx::query(
            r#"
            INSERT INTO artifacts
                (repository_id, path, name, size_bytes, checksum_sha256,
                 content_type, storage_key)
            VALUES ($1, $2, 'unreadable', 10, $3, 'application/octet-stream', $4)
            "#,
        )
        .bind(repo_id)
        .bind(format!("path/{}", key))
        .bind("0".repeat(64))
        .bind(&key)
        .execute(pool)
        .await
        .expect("insert artifact row with no bytes behind it");
        key
    }

    #[tokio::test]
    async fn execute_reports_a_failed_run_as_the_backup_resource_not_a_500() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };

        let missing_key = insert_unreadable_artifact(&f.pool, f.repo_id).await;

        // Scope the backup to the fixture repository so the assertion cannot be
        // satisfied (or broken) by unrelated rows in a shared test database.
        let storage = Arc::new(
            StorageService::from_config(&f.state.config)
                .await
                .expect("storage from test config"),
        );
        let service = BackupService::new(f.pool.clone(), storage);
        let backup = service
            .create(ServiceCreateBackup {
                backup_type: BackupType::Full,
                repository_ids: Some(vec![f.repo_id]),
                exclude_repository_ids: None,
                since: None,
                created_by: None,
                name: None,
            })
            .await
            .expect("create backup job");

        // `execute_backup` extracts the non-Option `Extension<AuthExtension>`,
        // exactly as the production auth middleware inserts it.
        let app = tdh::router_with_auth_ext(
            super::router(),
            f.state.clone(),
            tdh::make_auth(f.user_id, &f.username),
        );
        let (status, body) = tdh::send(
            app,
            tdh::post(
                format!("/backups/{}/execute", backup.id),
                "application/json",
                bytes::Bytes::new(),
            ),
        )
        .await;

        assert!(
            !status.is_server_error(),
            "a recorded run outcome must not surface as a transport error; got {status} body={}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "the trigger answers with the backup resource"
        );

        let json: serde_json::Value =
            serde_json::from_slice(&body).expect("execute must answer with a BackupResponse");
        assert_eq!(
            json["status"], "failed",
            "the run failed, so the resource must say so rather than report success: {json}"
        );
        let message = json["error_message"].as_str().unwrap_or_default();
        assert!(
            message.contains(&missing_key),
            "the response must carry the message naming the unreadable object; got {message:?}"
        );

        // The persisted row agrees with what the caller was told.
        let row = service.get_by_id(backup.id).await.expect("reload backup");
        assert_eq!(row.status, BackupStatus::Failed);

        let _ = sqlx::query("DELETE FROM backups WHERE id = $1")
            .bind(backup.id)
            .execute(&f.pool)
            .await;
        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Runtime guest-access toggle (#867)
    // -----------------------------------------------------------------------

    fn resolved(
        enabled: bool,
        source: GuestAccessSource,
        stored: Option<bool>,
    ) -> ResolvedGuestAccess {
        ResolvedGuestAccess {
            enabled,
            source,
            stored,
        }
    }

    #[test]
    fn test_runtime_settings_response_reports_source_and_editability() {
        let r = runtime_settings_response(
            resolved(false, GuestAccessSource::Environment, Some(true)),
            true,
            vec!["/peers".to_string()],
            upstream_pause::resolve(true, Ok(None)),
        );
        assert!(!r.guest_access_enabled);
        assert_eq!(r.guest_access_source, GuestAccessSource::Environment);
        assert_eq!(r.guest_access_stored, Some(true));
        assert!(!r.guest_access_editable);
        let json = serde_json::to_value(runtime_settings_response(
            resolved(true, GuestAccessSource::Default, None),
            false,
            Vec::new(),
            upstream_pause::resolve(false, Ok(None)),
        ))
        .unwrap();
        assert_eq!(json["guest_access_source"], "default");
        assert_eq!(json["guest_access_editable"], true);
        assert!(json["guest_access_stored"].is_null());
        assert_eq!(json["hidden_nav_items"], serde_json::json!([]));
        assert_eq!(r.hidden_nav_items, vec!["/peers".to_string()]);
        assert!(r.upstream_jobs_paused);
        assert_eq!(
            r.upstream_jobs_paused_source,
            UpstreamPauseSource::Environment
        );
        assert_eq!(json["upstream_jobs_paused"], false);
        assert_eq!(json["upstream_jobs_paused_source"], "default");
        assert!(json["upstream_jobs_paused_stored"].is_null());
    }

    #[test]
    fn test_upstream_pause_audit_details_record_the_change() {
        let d = upstream_pause_audit_details(
            upstream_pause::resolve(false, Ok(None)),
            upstream_pause::resolve(false, Ok(Some(&serde_json::json!(true)))),
        );
        assert_eq!(d["setting"], "upstream_jobs_paused");
        assert_eq!(d["from"], false);
        assert_eq!(d["to"], true);
        assert!(d["stored_from"].is_null());
        assert_eq!(d["stored_to"], true);
        assert_eq!(d["source"], "database");
    }

    #[test]
    fn test_update_runtime_settings_accepts_hidden_nav_items() {
        let r: UpdateRuntimeSettingsRequest =
            serde_json::from_value(serde_json::json!({"hidden_nav_items": ["/peers"]})).unwrap();
        assert_eq!(r.guest_access_enabled, None);
        assert_eq!(r.hidden_nav_items, Some(vec!["/peers".to_string()]));
    }

    #[test]
    fn test_hidden_nav_items_audit_details_record_the_change() {
        let d = hidden_nav_items_audit_details(&[], &["/peers".to_string()]);
        assert_eq!(d["setting"], hidden_nav_items::HIDDEN_NAV_ITEMS_SETTING_KEY);
        assert_eq!(d["from"], serde_json::json!([]));
        assert_eq!(d["to"], serde_json::json!(["/peers"]));
    }

    /// #4574: an admin PATCH stores the hidden navigation entries (normalized),
    /// GET reports them, an invalid list writes nothing, and the guest-access
    /// setting is left alone when only the navigation list is sent.
    #[tokio::test]
    async fn test_runtime_hidden_nav_items_round_trip() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _guard = tdh::hidden_nav_items_serial_lock().await;
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp/admin-hidden-nav");
        let auth = admin_auth(user_id, &username);
        let before = hidden_nav_items::try_load(&pool).await.expect("read");
        let patch = |items: Vec<&str>| {
            update_runtime_settings(
                State(state.clone()),
                Extension(auth.clone()),
                Json(UpdateRuntimeSettingsRequest {
                    guest_access_enabled: None,
                    hidden_nav_items: Some(items.into_iter().map(String::from).collect()),
                    upstream_jobs_paused: None,
                }),
            )
        };

        let Json(initial) = get_runtime_settings(State(state.clone())).await.unwrap();
        let Json(set) = patch(vec!["/webhooks", "/peers", "/peers"])
            .await
            .expect("hide entries");
        let Json(read) = get_runtime_settings(State(state.clone())).await.unwrap();
        let invalid = patch(vec!["/peers", "not allowed"]).await.err();
        let Json(after_invalid) = get_runtime_settings(State(state.clone())).await.unwrap();
        let Json(cleared) = patch(vec![]).await.expect("show everything");
        let audited = tdh::audit_count_eventually(&pool, user_id, "SETTING_CHANGED", 2).await;

        if before.is_empty() {
            sqlx::query("DELETE FROM system_settings WHERE key = $1")
                .bind(hidden_nav_items::HIDDEN_NAV_ITEMS_SETTING_KEY)
                .execute(&pool)
                .await
                .expect("cleanup setting");
        } else {
            hidden_nav_items::store(&pool, &before, user_id)
                .await
                .expect("restore setting");
        }
        tdh::cleanup_user(&pool, user_id).await;

        let expected = vec!["/peers".to_string(), "/webhooks".to_string()];
        assert_eq!(set.hidden_nav_items, expected);
        assert_eq!(read.hidden_nav_items, expected);
        assert!(
            matches!(invalid, Some(AppError::Validation(_))),
            "{invalid:?}"
        );
        assert_eq!(after_invalid.hidden_nav_items, expected);
        assert!(cleared.hidden_nav_items.is_empty());
        assert_eq!(set.guest_access_enabled, initial.guest_access_enabled);
        assert_eq!(set.guest_access_source, initial.guest_access_source);
        assert_eq!(audited, 2, "each navigation write must be audited");
    }

    /// #5288: an admin PATCH pauses and resumes the scheduled upstream jobs
    /// with no restart, GET reports it, each write is audited, and the other
    /// runtime settings are left alone.
    #[tokio::test]
    async fn test_runtime_upstream_jobs_paused_round_trip() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The test compares `hidden_nav_items` across two reads, so a
        // concurrent hidden-nav test writing that shared row between them
        // made it flaky (#5431). Hold the same lock those tests take.
        let _guard = tdh::hidden_nav_items_serial_lock().await;
        let (user_id, username) = tdh::create_user(&pool).await;
        let state = tdh::build_state(pool.clone(), "/tmp/admin-upstream-pause");
        let auth = admin_auth(user_id, &username);
        let before = upstream_pause::try_state(&pool).await.expect("read");
        let patch = |paused: bool| {
            update_runtime_settings(
                State(state.clone()),
                Extension(auth.clone()),
                Json(UpdateRuntimeSettingsRequest {
                    guest_access_enabled: None,
                    hidden_nav_items: None,
                    upstream_jobs_paused: Some(paused),
                }),
            )
        };

        let Json(on) = patch(true).await.expect("pause");
        let paused_now = upstream_pause::upstream_jobs_paused(&pool).await;
        let Json(read) = get_runtime_settings(State(state.clone())).await.unwrap();
        let Json(off) = patch(false).await.expect("resume");
        let resumed_now = upstream_pause::upstream_jobs_paused(&pool).await;
        let audited = tdh::audit_count_eventually(&pool, user_id, "SETTING_CHANGED", 2).await;

        match before.stored {
            Some(v) => upstream_pause::store(&pool, v, user_id)
                .await
                .expect("restore setting"),
            None => {
                sqlx::query("DELETE FROM system_settings WHERE key = $1")
                    .bind(upstream_pause::UPSTREAM_JOBS_PAUSED_SETTING)
                    .execute(&pool)
                    .await
                    .expect("cleanup setting");
            }
        }
        tdh::cleanup_user(&pool, user_id).await;

        assert!(on.upstream_jobs_paused && read.upstream_jobs_paused && paused_now);
        assert_eq!(
            on.upstream_jobs_paused_source,
            UpstreamPauseSource::Database
        );
        assert_eq!(read.upstream_jobs_paused_stored, Some(true));
        assert!(!off.upstream_jobs_paused && !resumed_now);
        assert_eq!(off.upstream_jobs_paused_stored, Some(false));
        assert_eq!(on.hidden_nav_items, read.hidden_nav_items);
        assert_eq!(
            audited, 2,
            "each upstream_jobs_paused write must be audited"
        );
    }

    #[test]
    fn test_guest_access_audit_details_record_the_flip() {
        let d = guest_access_audit_details(
            resolved(true, GuestAccessSource::Default, None),
            resolved(false, GuestAccessSource::Database, Some(false)),
        );
        assert_eq!(d["setting"], GUEST_ACCESS_SETTING_KEY);
        assert_eq!(d["from"], true);
        assert_eq!(d["to"], false);
        assert!(d["stored_from"].is_null());
        assert_eq!(d["stored_to"], false);
        assert_eq!(d["source"], "database");
        assert_eq!(d["effective_changed"], true);
    }

    #[test]
    fn test_update_runtime_settings_rejects_unknown_fields() {
        let r: std::result::Result<UpdateRuntimeSettingsRequest, _> =
            serde_json::from_value(serde_json::json!({"guest_access": false}));
        assert!(r.is_err());
    }

    /// The #867 acceptance test: after the admin PATCH, the guest-access guard
    /// refuses an anonymous read on the very next request -- no restart, no
    /// TTL wait -- and lets it through again after flipping back. Also pins
    /// the env-var precedence and the audit trail.
    #[tokio::test]
    async fn test_runtime_guest_access_toggle_applies_without_restart() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::middleware::guest_access::{guest_access_guard, GuestAccessState};
        use crate::services::guest_access_policy::GuestAccessPolicy;
        use axum::{body::Body, http::Request, http::StatusCode, middleware::from_fn_with_state};
        use tower::ServiceExt;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (user_id, username) = tdh::create_user(&pool).await;
        // A private setting row so this test never races the real key.
        let key = format!("test.guest_access.{}", Uuid::new_v4());
        let mut inner = (*tdh::build_state(pool.clone(), "/tmp/admin-guest-access")).clone();
        inner.guest_access_policy = Arc::new(GuestAccessPolicy::new(
            Some(pool.clone()),
            key.clone(),
            None,
            true,
        ));
        let state = Arc::new(inner);
        let auth = admin_auth(user_id, &username);

        let guard = GuestAccessState {
            policy: state.guest_access_policy.clone(),
            auth_service: Arc::new(crate::services::auth_service::AuthService::new(
                pool.clone(),
                Arc::new(state.config.clone()),
            )),
        };
        let app = Router::new()
            .route("/api/v1/repositories", get(|| async { "repos" }))
            .layer(from_fn_with_state(guard, guest_access_guard));
        let anon = |app: Router| async move {
            app.oneshot(
                Request::builder()
                    .uri("/api/v1/repositories")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        };

        let Json(initial) = get_runtime_settings(State(state.clone())).await.unwrap();
        assert!(initial.guest_access_enabled);
        assert_eq!(initial.guest_access_source, GuestAccessSource::Default);
        assert!(initial.guest_access_editable);
        assert_eq!(anon(app.clone()).await, StatusCode::OK);

        let patch = |v: Option<bool>| {
            update_runtime_settings(
                State(state.clone()),
                Extension(auth.clone()),
                Json(UpdateRuntimeSettingsRequest {
                    guest_access_enabled: v,
                    hidden_nav_items: None,
                    upstream_jobs_paused: None,
                }),
            )
        };

        let Json(off) = patch(Some(false)).await.expect("disable guests");
        assert!(!off.guest_access_enabled);
        assert_eq!(off.guest_access_source, GuestAccessSource::Database);
        assert_eq!(anon(app.clone()).await, StatusCode::UNAUTHORIZED);

        assert!(matches!(patch(None).await, Err(AppError::Validation(_))));

        let Json(on) = patch(Some(true)).await.expect("re-enable guests");
        assert!(on.guest_access_enabled);
        assert_eq!(anon(app.clone()).await, StatusCode::OK);

        // Env pin wins: a write is stored but changes nothing yet.
        let mut pinned = (*state).clone();
        pinned.guest_access_policy = Arc::new(GuestAccessPolicy::new(
            Some(pool.clone()),
            key.clone(),
            Some(true),
            true,
        ));
        let Json(p) = update_runtime_settings(
            State(Arc::new(pinned)),
            Extension(auth.clone()),
            Json(UpdateRuntimeSettingsRequest {
                guest_access_enabled: Some(false),
                hidden_nav_items: None,
                upstream_jobs_paused: None,
            }),
        )
        .await
        .expect("stored while pinned");
        assert!(p.guest_access_enabled);
        assert_eq!(p.guest_access_source, GuestAccessSource::Environment);
        assert_eq!(p.guest_access_stored, Some(false));
        assert!(!p.guest_access_editable);

        // Every write was audited (resource = the acting admin).
        let audited = tdh::audit_count_eventually(&pool, user_id, "SETTING_CHANGED", 3).await;

        // A database that cannot be read is a 503 on both admin endpoints,
        // never a cached or guessed value.
        let mut dead = (*state).clone();
        dead.guest_access_policy = Arc::new(GuestAccessPolicy::new(
            Some(
                sqlx::postgres::PgPoolOptions::new()
                    .max_connections(1)
                    .acquire_timeout(std::time::Duration::from_millis(200))
                    .connect_lazy("postgresql://localhost:1/__admin_guest_access__")
                    .expect("lazy pool"),
            ),
            key.clone(),
            None,
            true,
        ));
        let dead = Arc::new(dead);
        let get_err = get_runtime_settings(State(dead.clone())).await.err();
        let patch_err = update_runtime_settings(
            State(dead),
            Extension(auth.clone()),
            Json(UpdateRuntimeSettingsRequest {
                guest_access_enabled: Some(false),
                hidden_nav_items: None,
                upstream_jobs_paused: None,
            }),
        )
        .await
        .err();

        sqlx::query("DELETE FROM system_settings WHERE key = $1")
            .bind(&key)
            .execute(&pool)
            .await
            .expect("cleanup setting");
        tdh::cleanup_user(&pool, user_id).await;
        assert_eq!(audited, 3, "each PATCH that wrote must be audited");
        assert!(
            matches!(get_err, Some(AppError::ServiceUnavailable(_))),
            "{get_err:?}"
        );
        assert!(
            matches!(patch_err, Some(AppError::ServiceUnavailable(_))),
            "{patch_err:?}"
        );
    }
}

/// Through the real router: the `/admin` nest's `admin_middleware` plus the
/// handler gate on the instance-wide listings (#4550).
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod router_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    #[tokio::test]
    async fn downloads_and_stats_refuse_repo_scoped_admin_tokens() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let by_user = format!("/api/v1/admin/downloads/by-user/{}", fx.user_id);
        let routes = [
            "/api/v1/admin/downloads",
            "/api/v1/admin/downloads/by-ip/127.0.0.1",
            by_user.as_str(),
            "/api/v1/admin/stats",
        ];
        tdh::assert_admin_routes_refuse_repo_scoped_tokens(&fx, &routes).await;
        fx.teardown().await;
    }
}
