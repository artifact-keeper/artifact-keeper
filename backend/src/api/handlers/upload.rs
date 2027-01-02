//! Chunked/resumable upload API handlers.
//!
//! Provides a universal chunked upload flow for large artifacts:
//!   POST   /api/v1/uploads              - Create upload session
//!   PATCH  /api/v1/uploads/{session_id} - Upload a chunk (Content-Range)
//!   GET    /api/v1/uploads/{session_id} - Get session status
//!   PUT    /api/v1/uploads/{session_id}/complete - Finalize upload
//!   DELETE /api/v1/uploads/{session_id} - Cancel upload
//!
//! All I/O is streamed directly to disk; chunks are never buffered in memory.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{patch, post};
use axum::{Extension, Json, Router};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::handlers::proxy_helpers;
use crate::api::handlers::repositories::{require_repo_action, require_repo_write_access};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::services::artifact_service::{ArtifactService, PriorHeadRow};
use crate::services::package_service::PackageService;
use crate::services::repository_service::RepositoryService;
use crate::services::upload_service::{self, UploadError, UploadService};

pub(crate) mod format_finalize;
use format_finalize::{FinalizeInput, FinalizeSource};

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/", post(create_session))
        .route(
            "/:session_id",
            patch(upload_chunk).get(get_session_status).delete(cancel),
        )
        .route("/:session_id/complete", axum::routing::put(complete))
        // Allow up to 256 MB per chunk on the PATCH route. The router-level
        // limit set here applies to all routes; the global API limit is
        // overridden by this layer.
        .layer(DefaultBodyLimit::max(256 * 1024 * 1024))
}

// ---------------------------------------------------------------------------
// Request / Response DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateSessionRequest {
    /// Repository key (e.g. "my-repo")
    pub repository_key: String,
    /// Path within the repository (e.g. "images/vm.ova")
    pub artifact_path: String,
    /// Artifact name to persist when the upload completes.
    ///
    /// In a generic repository this defaults to the name in
    /// `<name>/<version>/<file...>`, or the filename for shorter paths.
    pub artifact_name: Option<String>,
    /// Artifact version to persist when the upload completes.
    ///
    /// In a generic repository this defaults to the version in
    /// `<name>/<version>/<file...>`. Trusted replication preserves source coordinates.
    pub artifact_version: Option<String>,
    /// Source artifact metadata format for peer replication.
    pub artifact_metadata_format: Option<String>,
    /// Source artifact metadata for peer replication.
    pub artifact_metadata: Option<serde_json::Value>,
    /// Source artifact metadata properties for peer replication.
    pub artifact_metadata_properties: Option<serde_json::Value>,
    /// Source package description for peer replication.
    pub package_description: Option<String>,
    /// Source package catalog metadata for peer replication.
    pub package_metadata: Option<serde_json::Value>,
    /// Total file size in bytes
    pub total_size: i64,
    /// Expected SHA256 checksum of the complete file
    pub checksum_sha256: String,
    /// Chunk size in bytes (default 8 MB, range 1 MB - 256 MB)
    pub chunk_size: Option<i32>,
    /// MIME content type (default "application/octet-stream")
    pub content_type: Option<String>,
    /// When true and a live artifact already exists at `artifact_path` with
    /// this `checksum_sha256` and `total_size` (and its stored object is
    /// present), respond 200 with `AlreadyPresentResponse` instead of opening
    /// a session. Requires read access to the repository; otherwise a session
    /// is opened as usual (#3427).
    #[serde(default)]
    pub skip_if_present: bool,
    /// Peer replication only (#6527): when the source artifact entered its
    /// index (CEP 47 `indexed_timestamp`), RFC 3339. A trusted peer's value
    /// is kept on the replicated row so both peers serve the same time;
    /// anyone else's is ignored.
    #[serde(default)]
    pub indexed_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreateSessionResponse {
    pub session_id: Uuid,
    pub chunk_count: i32,
    pub chunk_size: i32,
    pub expires_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChunkResponse {
    pub chunk_index: i32,
    pub bytes_received: i64,
    pub chunks_completed: i32,
    pub chunks_remaining: i32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionStatusResponse {
    pub session_id: Uuid,
    pub status: String,
    pub total_size: i64,
    pub bytes_received: i64,
    pub chunks_completed: i32,
    pub chunks_total: i32,
    pub repository_key: String,
    pub artifact_path: String,
    pub created_at: String,
    pub expires_at: String,
    /// The committed artifact, once `status` is `completed` (#1846).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<Uuid>,
    /// Why the completion failed, once `status` is `failed` (#1846).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CompleteResponse {
    pub artifact_id: Uuid,
    pub path: String,
    pub size: i64,
    pub checksum_sha256: String,
}

// ---------------------------------------------------------------------------
// POST / -- Create upload session
// ---------------------------------------------------------------------------

#[utoipa::path(
    post,
    path = "/api/v1/uploads",
    tag = "uploads",
    request_body = CreateSessionRequest,
    responses(
        (status = 200, description = "`skip_if_present` was set and the artifact is already stored; no session was opened", body = super::artifact_presence::AlreadyPresentResponse),
        (status = 201, description = "Upload session created", body = CreateSessionResponse),
        (status = 400, description = "Invalid request, or the repository is virtual (direct uploads are not accepted)", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Repository not found", body = crate::api::openapi::ErrorResponse),
        (status = 405, description = "Repository is remote (proxy); direct uploads are not accepted", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn create_session(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionRequest>,
) -> Result<Response, Response> {
    // Token action-scope ceiling (GHSA-5f2q). Opening a chunked-upload session is
    // an artifact write, so it must require `write:artifacts` BEFORE the repo-RBAC
    // gate below — matching the direct-write path (`repositories::upload_artifact`).
    // Bare `write` still satisfies via the parent rule (#2989).
    // Defense-in-depth: this is IN ADDITION to `require_repo_write_access`; a
    // read-scoped token whose owner holds repo write must still be rejected here.
    auth.require_scope("write:artifacts")
        .map_err(IntoResponse::into_response)?;

    let user_id = auth.user_id;

    // Validate artifact path before doing anything else
    upload_service::validate_artifact_path(&req.artifact_path).map_err(map_upload_err)?;

    // Resolve repository. The `repositories` table has no `is_deleted` column
    // (the soft-delete pattern lives on `artifacts`); the previous
    // `AND is_deleted = false` predicate was a copy-paste from artifact
    // queries that crashed every session create (issue #1168).
    let repo = sqlx::query_as::<_, (Uuid, bool)>(
        "SELECT id, promotion_only FROM repositories WHERE key = $1 AND key NOT LIKE '~deleting~%'",
    )
    .bind(&req.repository_key)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| map_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    // The same answer `require_repo_write_access` below gives for a repository
    // the caller may not see, so the two cannot be told apart.
    .ok_or_else(|| {
        crate::error::AppError::NotFound(super::repositories::REPOSITORY_NOT_FOUND.to_string())
            .into_response()
    })?;
    let repo_id = repo.0;
    let repo_promotion_only = repo.1;

    // Tenant write gate (xtenant-write-authz-systemic).
    //
    // The /uploads router runs under auth_middleware only (no
    // repo_visibility_middleware), and the target repo is named in the JSON body,
    // so the tenant-membership gate that protects the URL-addressed artifact PUT
    // never sees this request. The fine-grained RBAC checks below fall OPEN when
    // a repo has no permission rules (`has_rules == false`), so derive the tenant
    // boundary from `is_public` + role_assignments membership
    // (`require_repo_write_access`): a non-member, non-admin can never open a
    // session against another tenant's private repo regardless of whether any
    // permission rule exists. Admins, public-repo writers, same-org members and
    // write/admin-holding peer-replication identities all pass unchanged. Mirrors
    // `repositories::upload_artifact`.
    let repo_service = RepositoryService::new(state.db.clone());
    let repo_record = repo_service
        .get_by_key(&req.repository_key)
        .await
        .map_err(IntoResponse::into_response)?;
    require_repo_write_access(&auth, &repo_record, &repo_service)
        .await
        .map_err(IntoResponse::into_response)?;
    crate::services::rpm_layout::validate_upload(&state.db, repo_id, &req.artifact_path)
        .await
        .map_err(IntoResponse::into_response)?;

    // Promotion-only gate (#817 parity with the direct upload path).
    //
    // A `promotion_only` repository accepts artifacts ONLY via the promotion
    // path (staging -> promotion -> approval). The direct artifact-write handler
    // (`repositories::upload_artifact`) already rejects non-admin direct uploads
    // to such repos; the chunked upload-session API is another direct-write entry
    // point and must enforce the SAME gate, otherwise a non-admin can sidestep
    // promotion/approval by opening a session against a release repo.
    //
    // This is enforced INDEPENDENTLY of the RBAC permission-rule check below: a
    // promotion_only repo with no explicit permission rules must still be blocked
    // for direct uploads. The promotion service writes through its own RAW SQL
    // INSERT path (handlers/promotion.rs), which does not pass through these HTTP
    // handlers, so promotions remain unaffected. All direct uploads (including
    // admins) are blocked, matching the direct path.
    if let Some(rejection) = reject_session_if_promotion_only(repo_promotion_only, auth.is_admin) {
        return Err(rejection);
    }

    // Repository write authorization (#2603 G1).
    //
    // The `/uploads` routes are nested under `auth_middleware` only, not
    // `repo_visibility_middleware`, and the target repo is named in the JSON
    // body rather than the URL path -- so the repo-scope (#504) and per-action
    // permission gates that protect every other write path never see this
    // request. Route the `write` decision through the single canonical
    // choke-point (`check_repository_action`), DENY-BY-DEFAULT: opening a
    // session is a write, so `is_public` never satisfies it and a rules-less
    // repository does not fall open — the caller must hold the `write` action
    // (via role assignment, an allowing rule, or `admin`). Admins bypass inside
    // the choke-point; the token repo-scope (#504) is enforced first. A DB
    // error fails closed (503), matching `repo_visibility_middleware`.
    require_repo_action(&auth, repo_id, "write", &state.permission_service)
        .await
        .map_err(IntoResponse::into_response)?;

    // Hosted-only gate (#4420), the same rule and response every native
    // publish route applies: a remote repository is a cache of its upstream
    // and a virtual one only aggregates its members, so a direct write to
    // either would plant an artifact that shadows the upstream (or a member)
    // without ever having been fetched from it. Checked after the
    // authorization gates and before any session row exists.
    proxy_helpers::reject_write_if_not_hosted(repo_record.repo_type.as_str())?;
    // #5253: an MCP registry publishes through its own route only.
    super::repositories::reject_generic_write_to_mcp(&repo_record.format, &auth, &headers)?;

    // #5455: the session is a replication session only for an authenticated
    // peer. The header alone is client-set: a forged one opens an ordinary
    // session (quota applies, no caller-supplied metadata, no cleanup of
    // other sessions) and records `is_replication = false`, so the commit
    // cannot inherit an exemption from it either.
    let is_replication = super::trusted_peer_replication(&auth, &headers);
    if req.skip_if_present && !is_replication {
        let declared = super::artifact_presence::DeclaredUpload {
            path: &req.artifact_path,
            checksum_sha256: &req.checksum_sha256,
            total_size: req.total_size,
            version: req.artifact_version.as_deref(),
        };
        if let Some(present) = super::artifact_presence::already_present_for_session(
            &state,
            &auth,
            &repo_record,
            &repo_service,
            declared,
        )
        .await
        {
            return Ok((StatusCode::OK, Json(present)).into_response());
        }
    }
    let replication_metadata = replication_session_metadata_from_request(is_replication, &req);

    if is_replication {
        cleanup_stale_replication_upload_sessions(&state, repo.0, &req.artifact_path).await;
    }

    // Repository storage-quota gate (parity with the direct artifact-write
    // path, `ArtifactService::store` -> `RepositoryService::check_quota`). The
    // chunked upload-session API is another direct-write entry point: without
    // this check an attacker-chosen `total_size` would both bypass the quota
    // and drive one DB row per chunk. Skipped for peer replication so artifacts
    // that legitimately predate a quota change can still replicate; the
    // `max_upload_size` cap inside `create_session` still applies in that case.
    // Only a TRUSTED replication session (an authenticated peer,
    // `trusted_peer_replication`) is exempt: the header alone is client-set.
    //
    // The instance-wide storage quota has no replication exemption: a peer
    // pushing into an instance at its quota is refused like any upload.
    let denied_by = if is_replication {
        crate::services::quota::storage::instance_denial(&state.db, req.total_size).await
    } else {
        state
            .create_repository_service()
            .quota_preflight(repo_id, req.total_size)
            .await
    }
    .map_err(|e| map_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if let Some(denial) = denied_by {
        return Err(denial.into_error().into_response());
    }

    let session = UploadService::create_session(upload_service::CreateSessionParams {
        db: &state.db,
        user_id,
        repo_id,
        repo_key: &req.repository_key,
        artifact_path: &req.artifact_path,
        artifact_name: req.artifact_name.as_deref(),
        artifact_version: req.artifact_version.as_deref(),
        artifact_metadata_format: replication_metadata.artifact_metadata_format,
        artifact_metadata: replication_metadata.artifact_metadata,
        artifact_metadata_properties: replication_metadata.artifact_metadata_properties,
        package_description: replication_metadata.package_description,
        package_metadata: replication_metadata.package_metadata,
        is_replication,
        indexed_at: replication_metadata.indexed_at,
        total_size: req.total_size,
        max_upload_size: state.config.max_upload_size_bytes,
        chunk_size: req.chunk_size,
        checksum_sha256: &req.checksum_sha256,
        content_type: req.content_type.as_deref(),
    })
    .await
    .map_err(map_upload_err)?;

    let resp = CreateSessionResponse {
        session_id: session.id,
        chunk_count: session.total_chunks,
        chunk_size: session.chunk_size,
        expires_at: session.expires_at.to_rfc3339(),
    };

    Ok((StatusCode::CREATED, Json(resp)).into_response())
}

// ---------------------------------------------------------------------------
// PATCH /{session_id} -- Upload chunk
// ---------------------------------------------------------------------------

#[utoipa::path(
    patch,
    path = "/api/v1/uploads/{session_id}",
    tag = "uploads",
    params(
        ("session_id" = Uuid, Path, description = "Upload session ID"),
    ),
    responses(
        (status = 200, description = "Chunk uploaded", body = ChunkResponse),
        (status = 400, description = "Invalid chunk or Content-Range", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Session not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Another request is uploading this chunk right now; retry shortly", body = crate::api::openapi::ErrorResponse),
        (status = 410, description = "Session expired, or created by an earlier server version and not resumable; start a new session", body = crate::api::openapi::ErrorResponse),
        (status = 503, description = "Staging storage or database temporarily unavailable; retry (honour Retry-After)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn upload_chunk(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(session_id): Path<Uuid>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    // Token action-scope ceiling (GHSA-5f2q). Appending a chunk is an artifact
    // write and must require `write:artifacts`, matching the direct-write path.
    auth.require_scope("write:artifacts")
        .map_err(IntoResponse::into_response)?;
    require_session_in_token_scope(&state.db, &auth, session_id).await?;

    let user_id = auth.user_id;

    // Parse Content-Range header
    let range_header = headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| map_err(StatusCode::BAD_REQUEST, "Missing Content-Range header"))?;

    let (start, end, _total) = upload_service::parse_content_range(range_header).map_err(|e| {
        map_err(
            StatusCode::BAD_REQUEST,
            format!("Invalid Content-Range: {}", e),
        )
    })?;

    // C3: get_session now verifies user ownership
    let session = UploadService::get_session(&state.db, session_id, Some(user_id))
        .await
        .map_err(map_upload_err)?;

    // #2603 G1: re-check repository write authorization on every chunk. Session
    // creation authorized the caller, but a role revocation (or a repo turning
    // private) between `create_session` and the last chunk must stop further
    // writes — the session owner cannot keep appending data it may no longer
    // publish. Routed through the same canonical choke-point.
    require_repo_action(
        &auth,
        session.repository_id,
        "write",
        &state.permission_service,
    )
    .await
    .map_err(IntoResponse::into_response)?;
    require_session_accepts_direct_upload(&state.db, session.repository_id, auth.is_admin).await?;

    let chunk_index = (start / session.chunk_size as i64) as i32;

    // C2: Stream body directly to a temp buffer with a size cap matching the
    // declared Content-Range length. This prevents unbounded memory growth.
    let expected_len = (end - start + 1) as usize;
    let mut data = Vec::with_capacity(expected_len.min(256 * 1024 * 1024));
    let mut stream = body.into_data_stream();
    while let Some(chunk_result) = stream.next().await {
        let chunk = chunk_result.map_err(|e| {
            map_err(
                StatusCode::BAD_REQUEST,
                format!("Error reading body: {}", e),
            )
        })?;
        data.extend_from_slice(&chunk);
        // Bail early if client sends more data than declared
        if data.len() > expected_len {
            return Err(map_err(
                StatusCode::BAD_REQUEST,
                format!(
                    "Body exceeds declared Content-Range length of {} bytes",
                    expected_len
                ),
            ));
        }
    }

    if data.len() != expected_len {
        return Err(map_err(
            StatusCode::BAD_REQUEST,
            format!(
                "Content-Range declares {} bytes but body contains {} bytes",
                expected_len,
                data.len()
            ),
        ));
    }

    // #3918: stage the chunk in the repository's storage backend, not on this
    // replica's local disk, so any replica can accept the next chunk or the
    // completion.
    let storage = staging_storage(&state, session.repository_id).await?;
    let result = UploadService::upload_chunk(
        &state.db,
        storage.as_ref(),
        session_id,
        chunk_index,
        start,
        bytes::Bytes::from(data),
        user_id,
    )
    .await
    .map_err(map_upload_err)?;

    Ok(Json(ChunkResponse {
        chunk_index: result.chunk_index,
        bytes_received: result.bytes_received,
        chunks_completed: result.chunks_completed,
        chunks_remaining: result.chunks_remaining,
    })
    .into_response())
}

// ---------------------------------------------------------------------------
// GET /{session_id} -- Get session status
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/uploads/{session_id}",
    tag = "uploads",
    params(
        ("session_id" = Uuid, Path, description = "Upload session ID"),
    ),
    responses(
        (status = 200, description = "Session status", body = SessionStatusResponse),
        (status = 404, description = "Session not found", body = crate::api::openapi::ErrorResponse),
        (status = 410, description = "Session expired, or created by an earlier server version and not resumable; start a new session", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn get_session_status(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(session_id): Path<Uuid>,
) -> Result<Response, Response> {
    let user_id = auth.user_id;
    require_session_in_token_scope(&state.db, &auth, session_id).await?;

    // C3: Verify user owns this session
    let session = UploadService::get_session(&state.db, session_id, Some(user_id))
        .await
        .map_err(map_upload_err)?;
    // A pre-upgrade session cannot be continued; answer 410 so a client that
    // checks status before resuming discards it and starts a new one.
    if !session.staged_in_storage {
        return Err(map_upload_err(UploadError::LegacySession));
    }

    let status = session.status.clone();
    Ok(Json(session_status_response(&state.db, &session, &status).await).into_response())
}

/// Refuse a session whose repository is outside the presenting credential's
/// repository restriction (GHSA-vp6w-f6jv-g8pc).
///
/// A session belongs to a user, and the user's restricted token must not reach
/// one opened in a repository the token was not minted for: not its status
/// document (repository key, path, artifact id), not a chunk, not a cancel, and
/// not the completion lease. The answer is the unknown-session 404, whatever
/// state the session is in, so the token does not learn that it exists.
///
/// Runs before any other read or write of the session. A credential without a
/// repository restriction costs no query.
async fn require_session_in_token_scope(
    db: &sqlx::PgPool,
    auth: &AuthExtension,
    session_id: Uuid,
) -> Result<(), Response> {
    if matches!(
        auth.allowed_repo_ids,
        crate::models::access_scope::AccessScope::Admin
    ) {
        return Ok(());
    }
    let repository_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT repository_id FROM upload_sessions WHERE id = $1 AND user_id = $2",
    )
    .bind(session_id)
    .bind(auth.user_id)
    .fetch_optional(db)
    .await
    .map_err(|e| map_upload_err(UploadError::from(e)))?;
    match repository_id {
        Some(repository_id) if auth.can_access_repo(repository_id) => Ok(()),
        _ => Err(map_upload_err(UploadError::NotFound)),
    }
}

/// The status document of `session`, reporting `status`. A completed
/// session names the artifact it committed (the live row at its path) and a
/// failed one its error, so a client that completed with
/// `Prefer: respond-async` learns the outcome by polling (#1846).
async fn session_status_response(
    db: &sqlx::PgPool,
    session: &upload_service::UploadSession,
    status: &str,
) -> SessionStatusResponse {
    let artifact_id = if status == "completed" {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(session.repository_id)
        .bind(&session.artifact_path)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    SessionStatusResponse {
        session_id: session.id,
        status: status.to_string(),
        total_size: session.total_size,
        bytes_received: session.bytes_received,
        chunks_completed: session.completed_chunks,
        chunks_total: session.total_chunks,
        repository_key: session.repository_key.clone(),
        artifact_path: session.artifact_path.clone(),
        created_at: session.created_at.to_rfc3339(),
        expires_at: session.expires_at.to_rfc3339(),
        artifact_id,
        error: (status == "failed")
            .then(|| session.error_message.clone())
            .flatten(),
    }
}

// ---------------------------------------------------------------------------
// PUT /{session_id}/complete -- Finalize upload
// ---------------------------------------------------------------------------

#[utoipa::path(
    put,
    path = "/api/v1/uploads/{session_id}/complete",
    tag = "uploads",
    params(
        ("session_id" = Uuid, Path, description = "Upload session ID"),
        ("If-Match" = Option<String>, Header, description = "Commit only if the live artifact at the session's path has one of these entity tags (its quoted SHA-256, the `ETag` a download or upload answers with), or `*` for any live artifact. A match lets the completion replace that artifact (#4989)"),
        ("If-None-Match" = Option<String>, Header, description = "`*`: commit only if no live artifact holds the session's path (#4989)"),
        ("Prefer" = Option<String>, Header, description = "`respond-async` (RFC 7240): answer 202 once the completion lease is held and commit in the background; poll `GET /api/v1/uploads/{session_id}` until `status` is `completed` (with `artifact_id`), `failed` (with `error`), or back to `in_progress` (a retryable failure: repeat this request)"),
    ),
    responses(
        (status = 200, description = "Upload finalized, artifact created. In a format repository (Maven, Gradle, npm, PyPI, RPM, Incus, Debian, Alpine) the artifact is named, versioned and indexed as the format's own upload route indexes it (#1846)", body = CompleteResponse),
        (status = 202, description = "`Prefer: respond-async` was sent: the completion lease is held and the commit runs in the background. `Location` is the session status to poll", body = SessionStatusResponse),
        (status = 400, description = "Incomplete chunks or invalid state, or the session's repository is virtual (the session is failed), or the format's own upload route would refuse the package: a `package.json`, wheel `METADATA` or Debian control file that names another package or version than the path (the session is failed, nothing is stored)", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Session not found", body = crate::api::openapi::ErrorResponse),
        (status = 405, description = "The session's repository is remote (proxy); direct uploads are not accepted and the session is failed", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Conflict, for one of two reasons that the status code alone does not distinguish; read the response body to tell them apart. \
            (1) Checksum mismatch: the assembled file's SHA-256 differs from the checksum declared when the session was created. \
            The body is `{\"error\": \"checksum mismatch: expected <sha256>, got <sha256>\"}`; the session is failed, so re-upload in a new session. \
            (2) Immutable path occupied (#3924): an artifact already exists at this path and may not be overwritten, \
            including one committed by a concurrent upload to the same path (#4832). \
            The body is `{\"code\": \"CONFLICT\", \"message\": \"Artifact version already exists and is immutable\"}`; no bytes are written and the session stays open, \
            so this request can be repeated once the occupying artifact is deleted.", body = crate::api::openapi::ErrorResponse),
        (status = 410, description = "Session expired, or created by an earlier server version and not resumable; start a new session", body = crate::api::openapi::ErrorResponse),
        (status = 412, description = "An `If-Match` or `If-None-Match` sent on this request does not hold against the live artifact at the session's path (`code: PRECONDITION_FAILED`, #4989), the same rule as the whole-body `PUT` (#4186). \
            Evaluated before the chunks are assembled and again, with the artifact row locked, when the artifact commits. Nothing is written and the session stays open, so the completion can be retried. A malformed header is a 400.", body = crate::api::openapi::ErrorResponse),
        (status = 503, description = "Staging storage or database temporarily unavailable, or storage garbage collection is removing identical content at this moment (#4980); the session is left completable, retry (honour Retry-After)", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn complete(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    headers: HeaderMap,
    Path(session_id): Path<Uuid>,
) -> Result<Response, Response> {
    // Token action-scope ceiling (GHSA-5f2q). Finalizing a session commits the
    // artifact (an artifact write) and must require `write:artifacts`, matching
    // the direct-write path.
    auth.require_scope("write:artifacts")
        .map_err(IntoResponse::into_response)?;
    // Before the lease and before the `respond-async` status document: the
    // repository gate in `complete_session_commit` runs after both.
    require_session_in_token_scope(&state.db, &auth, session_id).await?;

    // C3: Verify user owns this session.
    //
    // `complete_session_with_lease` takes the completion lease
    // (pending/in_progress -> 'committing' with a state token) before verifying
    // chunks/size/checksum, so a duplicate complete request, even one routed to
    // another replica, gets a conflict here instead of a second storage copy +
    // artifact upsert. Everything after runs under that lease and the terminal
    // transition is token-guarded.
    //
    // #1846: a client that sends `Prefer: respond-async` (RFC 7240) gets 202
    // as soon as the lease is held, and polls the session (`GET
    // /api/v1/uploads/{id}`) for the outcome. A format finalize can read a
    // multi-GiB package (an Incus image, a wheel's content analysis), longer
    // than a proxy in front of the server waits for a response. The commit
    // runs exactly as it would in the request; the session's `status` is the
    // poll state.
    //
    // The detached commit is not guarded by a live request any more, so it
    // takes the shorter async lease (#5002): a replica restart costs the
    // client minutes, not six hours. The renewal loop extends it with the same
    // TTL while the task runs.
    let respond_async = prefers_respond_async(&headers);
    let lease_ttl = if respond_async {
        upload_service::ASYNC_COMMIT_LEASE_TTL_SECS
    } else {
        upload_service::COMMIT_LEASE_TTL_SECS
    };
    let session =
        UploadService::complete_session_with_lease(&state.db, session_id, auth.user_id, lease_ttl)
            .await
            .map_err(map_upload_err)?;

    if respond_async {
        let status = session_status_response(&state.db, &session, "committing").await;
        let location = format!("/api/v1/uploads/{session_id}");
        tokio::spawn(async move {
            let outcome =
                complete_session_commit(&state, &auth, &headers, session, lease_ttl).await;
            if let Err(response) = &outcome {
                tracing::warn!(
                    session = %session_id,
                    status = %response.status(),
                    "asynchronous chunked completion failed"
                );
                reclaim_failed_session_staging(&state, session_id).await;
            }
        });
        let mut response = (StatusCode::ACCEPTED, Json(status)).into_response();
        if let Ok(value) = axum::http::HeaderValue::from_str(&location) {
            response
                .headers_mut()
                .insert(axum::http::header::LOCATION, value);
        }
        response.headers_mut().insert(
            "preference-applied",
            axum::http::HeaderValue::from_static("respond-async"),
        );
        return Ok(response);
    }

    let outcome = complete_session_commit(&state, &auth, &headers, session, lease_ttl).await;
    if outcome.is_err() {
        // #3922: a completion that failed terminally (checksum mismatch,
        // quota, a post-copy database failure) can never be retried, so its
        // staged chunks are garbage now. Reclaim them immediately rather than
        // leaving them to the hourly reaper. A retryable failure released the
        // lease back to `in_progress`, which this leaves alone.
        reclaim_failed_session_staging(&state, session_id).await;
    }
    outcome
}

/// Whether the request asks for an asynchronous answer
/// (`Prefer: respond-async`, RFC 7240 section 4.1).
fn prefers_respond_async(headers: &HeaderMap) -> bool {
    headers
        .get_all("prefer")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|preference| {
            preference
                .split(';')
                .next()
                .is_some_and(|token| token.trim().eq_ignore_ascii_case("respond-async"))
        })
}

/// Commit a session whose completion lease `complete` took: reassemble and
/// verify the chunks, run the format finalize, write the artifact row and
/// settle the session.
async fn complete_session_commit(
    state: &SharedState,
    auth: &AuthExtension,
    headers: &HeaderMap,
    session: upload_service::UploadSession,
    lease_ttl: f64,
) -> Result<Response, Response> {
    // The `write:artifacts` scope ceiling is enforced by `complete` before
    // this runs.
    let user_id = auth.user_id;
    let session_id = session.id;
    let is_replication_request = super::is_replication_request(headers);
    let commit_renewal =
        UploadService::spawn_commit_lease_renewal_for(state.db.clone(), &session, lease_ttl);

    // #2603 G1: re-check repository write authorization before committing the
    // artifact. Finalizing a session is the actual write, so access revoked
    // after the chunks were staged must still block the commit. Routed through
    // the same canonical choke-point.
    //
    // A denial (or a transient permission-service error) here is a failure
    // *after* the lease was taken, so it must release the lease like every
    // other failure path below. Returning while the session is still
    // `committing` would wedge it for the full lease TTL: retries get "already
    // in progress" and cancel refuses to touch a live committer.
    if let Err(e) = require_repo_action(
        auth,
        session.repository_id,
        "write",
        &state.permission_service,
    )
    .await
    {
        UploadService::release_commit_lease(&state.db, &session).await;
        return Err(e.into_response());
    }
    // The promotion-only gate `create_session` applies, re-read here: the
    // flag may have been set after the session was opened. The lease is
    // released, as for a revoked grant above.
    if let Err(rejection) =
        require_session_accepts_direct_upload(&state.db, session.repository_id, auth.is_admin).await
    {
        UploadService::release_commit_lease(&state.db, &session).await;
        return Err(rejection);
    }

    // #4989: the `If-Match` / `If-None-Match` preconditions of the completing
    // request, honoured as the whole-body PUT honours them (#4186). Completion
    // is the write, so the headers go on `PUT .../complete`. A malformed
    // header is a 400 and a precondition that does not hold a 412; both
    // release the lease and leave the session completable, so the client can
    // re-read the artifact and retry with the right tag without re-uploading
    // its chunks.
    let precondition = match super::repositories::parse_write_precondition(headers) {
        Ok(precondition) => precondition,
        Err(e) => {
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(e.into_response());
        }
    };
    if let Some(precondition) = &precondition {
        match crate::services::artifact_service::current_live_checksum(
            &state.db,
            session.repository_id,
            &session.artifact_path,
        )
        .await
        {
            Ok(current) if precondition.holds(current.as_deref()) => {}
            Ok(_) => {
                UploadService::release_commit_lease(&state.db, &session).await;
                return Err(precondition_failed(&session.artifact_path));
            }
            Err(e) => {
                UploadService::release_commit_lease(&state.db, &session).await;
                return Err(e.into_response());
            }
        }
    }

    // Resolve the *repo-scoped* storage backend and use a content-addressable
    // key, matching how non-chunked uploads work (issue #1168 part 3).
    //
    // Before this fix, the handler wrote via `state.storage` (the global
    // default backend, no repo path prefix) to `uploads/<repo_id>/<path>`,
    // while download_artifact resolves via `state.storage_for_repo(...)`
    // which prepends `<repo.storage_path>/`. The two paths never lined up,
    // so a 200 OK chunked upload produced a 404 on first download. Using
    // the content-addressable scheme (`<hash[:2]>/<hash[2:4]>/<full-hash>`)
    // also matches `ArtifactService::storage_key_from_checksum` so future
    // dedup, GC, and replication paths see the upload like any other write.
    let storage_key = crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
        &session.checksum_sha256,
    );

    let repo_service = RepositoryService::new(state.db.clone());
    let repo = match repo_service.get_by_id(session.repository_id).await {
        Ok(repo) => repo,
        Err(e) => {
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
        }
    };
    // #4420: a session opened before the hosted-only gate existed (or against
    // a repository whose type has changed since) must not commit into a remote
    // or virtual repository either. Terminal: the session can never become
    // completable, so it is failed rather than released and its staged chunks
    // are reclaimed by `complete`.
    if let Err(rejection) = proxy_helpers::reject_write_if_not_hosted(repo.repo_type.as_str()) {
        if matches!(
            UploadService::fail_committing(&state.db, &session, NOT_HOSTED_SESSION_ERROR).await,
            Ok(true)
        ) {
            reclaim_failed_session_staging(state, session.id).await;
        }
        return Err(rejection);
    }
    let storage = match state.storage_for_repo(&repo.storage_location()) {
        Ok(storage) => storage,
        Err(e) => {
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
        }
    };
    // #3924: this path commits the artifact with a bare
    // `INSERT ... ON CONFLICT (repository_id, path) DO UPDATE`, so without
    // this gate a chunked completion silently replaced the content at an
    // occupied immutable coordinate while the single-PUT path returned 409
    // for the very same write. `ArtifactService::preflight_upload` documents
    // itself as the chokepoint every upload flows through; this handler was
    // never on it, so it inherited neither the live-overwrite check nor the
    // tombstone-aware release-immutability backstop.
    //
    // Same oracle, applied on the same terms as the direct-write paths:
    // unconditionally. Those paths do not exempt replication from
    // immutability (only quota admission carries a documented replication
    // exemption, further down), and a replica pushing *identical* bytes
    // passes on the checksum comparison anyway -- what gets rejected is a
    // replication that would change the bytes under a released coordinate,
    // which is a genuine divergence rather than a sync.
    //
    // Ordered before the storage copy so a rejected completion writes no
    // bytes, and the commit lease is *released* rather than failed: a 409
    // here becomes a legal write the moment the occupying artifact is
    // deleted, so the client can retry this session instead of re-uploading
    // every chunk.
    // Only a TRUSTED replication session (an authenticated peer, #5455) may
    // bring its own metadata instead of the server deriving it from the
    // bytes: the replication header is client-set. Re-decided here for the
    // committing principal, not inherited from the session alone.
    let replication_trusted = super::trusted_peer_replication_marked(
        auth,
        is_replication_request || session.is_replication,
    );
    // #5455: the create-time MCP refusal, re-applied to the committing
    // principal with the same decision, so no session (whoever opened it)
    // commits a server.json into an MCP registry outside the publish route
    // unless an authenticated peer replicates it. Terminal, like the
    // hosted-only gate above.
    if let Err(rejection) =
        super::repositories::reject_generic_write_to_mcp_marked(&repo.format, replication_trusted)
    {
        if let Some(lost) = fail_completion_lease(&state.db, &session, MCP_SESSION_ERROR).await {
            return Err(lost);
        }
        return Err(rejection);
    }
    // #5455: the source row's metadata a session carries is honoured only
    // for the commit decision above, not the create-time one. A session an
    // administrator opened and a narrower token completes, or one opened
    // with the header by a non-administrator before the upgrade, commits
    // with server-derived metadata only.
    let mut session = without_untrusted_replication_metadata(session, replication_trusted);
    // Resolve once for the immutability gate, artifact row and catalog. A peer
    // can intentionally replicate an unversioned source row at a nested path.
    if !replication_trusted
        && repo.format == crate::models::repository::RepositoryFormat::Generic
        && (session.artifact_name.is_none() || session.artifact_version.is_none())
    {
        if let Some((name, version)) =
            crate::formats::generic::path_coordinates(&session.artifact_path)
        {
            let key = match repo_service.get_format_key(repo.id).await {
                Ok(key) => key,
                Err(e) => return Err(release_after_precommit_failure(&state.db, &session, e).await),
            };
            if super::repositories::custom_format_key("generic", key).is_none() {
                session.artifact_name.get_or_insert_with(|| name.to_owned());
                session
                    .artifact_version
                    .get_or_insert_with(|| version.to_owned());
            }
        }
    }
    let replicated_metadata = replication_trusted && session.artifact_metadata_format.is_some();
    // #1846: a format with a native upload route (Maven, npm, PyPI, RPM,
    // Incus, Debian, Alpine) gets the coordinates that route writes, derived from the
    // path before the bytes are read so the immutability gate below checks
    // the very `version` the row is written with. A trusted replication
    // session brings the source row's own metadata instead.
    let native_target = if replicated_metadata {
        None
    } else {
        format_finalize::native_target(&repo.format, &session.artifact_path)
    };
    let derived_version = match &native_target {
        Some(target) => Some(target.version.clone()),
        None => completed_format_artifact_version(&session, &repo.format),
    };
    // #4792: a trusted peer pushing the very bytes already live at this path
    // is a replay, not an overwrite: the source re-sends an artifact whose
    // metadata changed after its first push (a pacman signature attached to
    // the package later). It refreshes the row's metadata below instead of
    // being refused as an immutable republish.
    let identical_replay = replication_trusted
        && is_identical_live_artifact(
            &state.db,
            session.repository_id,
            &session.artifact_path,
            &session.checksum_sha256,
        )
        .await;
    // #4889: a trusted peer may legitimately rewrite one of its format's
    // explicitly mutable index files (protobuf's `_labels` maps a label to a
    // new commit). Those paths are not release coordinates, so the live-row
    // gate and the atomic upsert must both allow the in-place refresh; every
    // other replicated path keeps the full immutability guard.
    let mutable_replication = replication_trusted
        && crate::services::cache_classifier::is_explicitly_mutable_index(
            &repo.format,
            &session.artifact_path,
        );
    // #4916: a protobuf label index carries a monotonic revision. A delayed
    // or simultaneous peer move must not overwrite the newer index already
    // held here; settle the session as a successful no-op instead of
    // rewriting the row. Equal revisions are ordered by checksum so two peers
    // that each moved a label from the same base converge on one document
    // (the deterministic loser's move is dropped, never interleaved).
    if mutable_replication
        && repo.format == crate::models::repository::RepositoryFormat::Protobuf
        && is_protobuf_label_index_path(&session.artifact_path)
    {
        let incoming_metadata = session.artifact_metadata.as_ref();
        match stale_label_index_replication(
            &state.db,
            session.repository_id,
            &session.artifact_path,
            &session.checksum_sha256,
            incoming_metadata,
        )
        .await
        {
            Ok(Some((artifact_id, size, checksum_sha256))) => {
                return finish_stale_label_index_replication(
                    state,
                    &session,
                    storage.as_ref(),
                    artifact_id,
                    size,
                    checksum_sha256,
                    is_replication_request,
                )
                .await;
            }
            Ok(None) => {}
            Err(e) => {
                UploadService::release_commit_lease(&state.db, &session).await;
                return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
            }
        }
    }
    if !identical_replay && !mutable_replication {
        // #4989: a matched `If-Match` is a compare-and-swap on the live
        // artifact, so it lifts the live-overwrite 409 exactly as on the
        // whole-body PUT; the release-immutability backstop still applies.
        if let Err(e) = crate::services::artifact_service::enforce_path_immutability_with(
            &state.db,
            session.repository_id,
            Some(&repo),
            &session.artifact_path,
            derived_version.as_deref(),
            &session.checksum_sha256,
            precondition.as_ref().is_some_and(
                crate::services::artifact_service::WritePrecondition::replaces_current,
            ),
        )
        .await
        {
            UploadService::release_commit_lease(&state.db, &session).await;
            // A writer that committed since the check above is what refused
            // this one: answer 412, not the gate's 409 (as `preflight_upload`).
            if let (crate::error::AppError::Conflict(_), Some(precondition)) = (&e, &precondition) {
                let current = crate::services::artifact_service::current_live_checksum(
                    &state.db,
                    session.repository_id,
                    &session.artifact_path,
                )
                .await;
                if matches!(current, Ok(current) if !precondition.holds(current.as_deref())) {
                    return Err(precondition_failed(&session.artifact_path));
                }
            }
            return Err(e.into_response());
        }
    }

    // #3916: a completion into a backend whose `put_stream` is native (S3
    // multipart / GCS resumable / Azure block blob) can reassemble the staged
    // chunks *on the backend* instead of writing one full-size local file.
    // Formats whose finalize reads the body as a file (the RPM header parse,
    // a PyPI wheel, the Incus/Debian package parse) still need local assembly,
    // as does a filesystem repository and any backend that has no native
    // streaming. A finalize that reads a forward-only stream (a Maven POM, an
    // npm tarball's `package.json`) is fed the staged chunks instead (#1846).
    let needs_local_file = native_target
        .as_ref()
        .is_some_and(|target| target.input == FinalizeInput::LocalFile)
        || (!replicated_metadata
            && rpm_header_metadata_eligible(&repo.format, &session.artifact_path))
        || format_finalize::is_go_module_file(&repo.format, &session.artifact_path);
    let stream_assembly = !needs_local_file
        && repo.storage_backend != "filesystem"
        && storage.supports_streamed_assembly();

    // The key is content-addressed and every backend writes it atomically, so
    // an object already present under it is the object we would write and can
    // be reused instead of rewritten -- the same dedup the two direct upload
    // paths perform (`artifact_service::upload_with_sync_options`,
    // `::upload_stream_with_sync_options`).
    //
    // `content_already_stored` rather than `exists` is what makes that safe on
    // a migration-mode cloud backend, where an `exists` hit can be the legacy
    // fallback key rather than the canonical one (#3530/#3837). Every upload
    // path takes its dedup decision from that one helper.
    //
    // The probe is a retryable failure: the staged chunks remain in the
    // backend, so release the commit lease before returning and let the client
    // re-issue the complete request.
    let content_exists = match storage.content_already_stored(&storage_key).await {
        Ok(exists) => exists,
        Err(e) => {
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
        }
    };

    // #3918: reassemble the staged chunks from the repository's backend and
    // verify size + SHA256. The chunks may have been PATCHed to any replica.
    // A local scratch file is removed when `assembled` drops, on every path
    // below (#3922); the assembly helpers settle the lease themselves when
    // they fail. On a native-streaming backend with no consumer that needs a
    // file, nothing is written locally: the chunks stream into one staging
    // object on the backend and are promoted from there.
    //
    // #7684: each of the three ways hashes the bytes once, for all the digests
    // the artifact row stores.
    let (assembled, mut digests) = if stream_assembly {
        (None, None)
    } else {
        let scratch_dir = std::path::PathBuf::from(&state.config.storage_path).join(".uploads");
        let (assembled, digests) =
            UploadService::assemble_for_commit(&state.db, storage.as_ref(), &session, &scratch_dir)
                .await
                .map_err(map_upload_err)?;
        (Some(assembled), Some(digests))
    };
    let temp_path = assembled.as_ref().map(|assembled| assembled.path());

    // #2588: packages pushed through the generic chunked flow must still
    // surface format metadata (the native format routes parse it at upload
    // time). Parse a bounded prefix of the uploaded file *before* the bytes
    // are stored, so a header the server refuses to index (over rpm's limits
    // or carrying XML-forbidden control characters, #3801) is rejected with
    // 400 instead of leaving an object behind. The parse runs on the
    // blocking pool: it is linear but proportional to an untrusted header.
    // Trusted replication sessions carry the source row's metadata instead,
    // so nothing is read for them.
    let rpm_upload_metadata = if !replicated_metadata
        && rpm_header_metadata_eligible(&repo.format, &session.artifact_path)
    {
        let temp_path = temp_path.expect("an RPM header parse assembles locally");
        match read_rpm_header_prefix(temp_path).await {
            Ok(prefix) => {
                let filename = artifact_name_from_path(&session.artifact_path).to_string();
                match tokio::task::spawn_blocking(move || {
                    super::rpm::build_rpm_artifact_metadata(&filename, &prefix)
                })
                .await
                {
                    Ok(Ok(metadata)) => metadata,
                    Ok(Err(rejected)) => {
                        if let Some(lost) =
                            fail_completion_lease(&state.db, &session, &rejected.0).await
                        {
                            return Err(lost);
                        }
                        return Err(map_err(StatusCode::BAD_REQUEST, rejected.0));
                    }
                    Err(_) => None,
                }
            }
            Err(_) => None,
        }
    } else {
        None
    };

    // #7409: a Go repository serves a row named after a module, with a
    // version, at a path ending `.zip` or `.mod` as that module's zip or
    // go.mod, so its bytes are held to what the goproxy PUT accepts. This
    // also covers a peer replicating an older bad file.
    if format_finalize::is_go_module_file(&repo.format, &session.artifact_path) {
        let temp_path = temp_path.expect("a Go module file assembles locally");
        if let Some(reason) = super::goproxy::go_stored_file_refusal(
            &session.artifact_path,
            completed_artifact_name(&session),
            derived_version.as_deref(),
            temp_path,
        )
        .await
        {
            if let Some(lost) = fail_completion_lease(&state.db, &session, &reason).await {
                return Err(lost);
            }
            return Err(map_err(StatusCode::BAD_REQUEST, reason));
        }
    }

    // #1846: the format-native finalize, run over the verified bytes before
    // any byte is stored under the content-addressed key, so a package its
    // native route would refuse (a control file, `package.json` or wheel
    // `METADATA` that disagrees with the file name) is refused here too, with
    // nothing left behind. A local assembly is read from its file here; a
    // backend assembly is read from the staged chunks once they are verified,
    // below.
    let mut staged_native = None;
    if let (Some(target), Some(temp_path)) = (&native_target, temp_path) {
        let source = match target.input {
            FinalizeInput::PathOnly => FinalizeSource::None,
            FinalizeInput::Stream | FinalizeInput::LocalFile => FinalizeSource::File(temp_path),
        };
        match format_finalize::stage(&repo.format, &session.artifact_path, target, source).await {
            Ok(staged) => staged_native = Some(staged),
            Err(reason) => {
                if let Some(lost) = fail_completion_lease(&state.db, &session, &reason).await {
                    return Err(lost);
                }
                return Err(map_err(StatusCode::BAD_REQUEST, reason));
            }
        }
        if let Err(rejection) = format_finalize::ensure_unique_nuget(
            &state.db,
            repo.id,
            &session.artifact_path,
            staged_native.as_ref(),
        )
        .await
        {
            if let Some(lost) =
                fail_completion_lease(&state.db, &session, &rejection.to_string()).await
            {
                return Err(lost);
            }
            return Err(rejection.into_response());
        }
    }

    if stream_assembly {
        // Deduplicated completion: still verify the staged bytes, exactly as
        // the local assembly path does, but do not write anything. Otherwise
        // stream the chunks into the session's staging object and verify the
        // result, to be promoted server-side to the content-addressed key.
        let staged_key = if content_exists {
            let verified = UploadService::verify_for_commit(&state.db, &storage, &session)
                .await
                .map_err(map_upload_err)?;
            digests = Some(verified);
            None
        } else {
            let (staged_key, streamed) =
                UploadService::assemble_for_commit_on_backend(&state.db, &storage, &session)
                    .await
                    .map_err(map_upload_err)?;
            digests = Some(streamed);
            Some(staged_key)
        };
        if let Some(target) = &native_target {
            let source = match target.input {
                FinalizeInput::Stream => {
                    FinalizeSource::Stream(upload_service::staged_chunk_stream(
                        storage.clone(),
                        session.id,
                        session.total_chunks,
                    ))
                }
                // `needs_local_file` keeps a file-reading finalize off this
                // path.
                FinalizeInput::PathOnly | FinalizeInput::LocalFile => FinalizeSource::None,
            };
            match format_finalize::stage(&repo.format, &session.artifact_path, target, source).await
            {
                Ok(staged) => staged_native = Some(staged),
                Err(reason) => {
                    if let Some(staged_key) = &staged_key {
                        let _ = storage.delete(staged_key).await;
                    }
                    if let Some(lost) = fail_completion_lease(&state.db, &session, &reason).await {
                        return Err(lost);
                    }
                    return Err(map_err(StatusCode::BAD_REQUEST, reason));
                }
            }
            if let Err(rejection) = format_finalize::ensure_unique_nuget(
                &state.db,
                repo.id,
                &session.artifact_path,
                staged_native.as_ref(),
            )
            .await
            {
                if let Some(staged_key) = &staged_key {
                    let _ = storage.delete(staged_key).await;
                }
                if let Some(lost) =
                    fail_completion_lease(&state.db, &session, &rejection.to_string()).await
                {
                    return Err(lost);
                }
                return Err(rejection.into_response());
            }
        }
        if let Some(staged_key) = staged_key {
            // `copy` is the same promotion the generic upload path uses
            // (#3916) and needs no local file on S3, GCS or Azure.
            if let Err(e) = storage.copy(&staged_key, &storage_key).await {
                // A retry re-creates the staging object from the chunks; the
                // reaper reclaims this one if it is not deleted now.
                let _ = storage.delete(&staged_key).await;
                UploadService::release_commit_lease(&state.db, &session).await;
                return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
            }
            let _ = storage.delete(&staged_key).await;
        }
    } else if !content_exists {
        // C1: Use put_file to stream from disk instead of reading the entire
        // file into memory. Local assembly is the fallback for a filesystem
        // backend, a backend without native streaming, and formats that need
        // the body as a file.
        let temp_path = temp_path.expect("a local write assembles on disk");
        if let Err(e) = storage.put_file(&storage_key, temp_path).await {
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
        }
    }

    // Clean up the local scratch copy now that the bytes are in final storage.
    drop(assembled);

    // #5254: a format whose native route stores a package under the identity
    // its bytes declare (an Alpine `.PKGINFO`) is stored under that identity
    // here too: row, catalog entry and response.
    let native_target = match (native_target, staged_native.as_ref()) {
        (Some(target), Some(staged)) => Some(format_finalize::resolved_target(target, staged)),
        (target, _) => target,
    };

    // Create artifact record. A natively finalized format is named the way
    // its native route names it (Maven artifactId, npm package, normalized
    // PyPI project, RPM name, incus product, debian package), which is what
    // its index generator keys on, and carries the content type that route
    // stores unless the client named one.
    let artifact_name = match &native_target {
        Some(target) => target.name.as_str(),
        None => completed_artifact_name(&session),
    };
    let content_type = match &native_target {
        Some(_) if session.content_type == upload_service::DEFAULT_CONTENT_TYPE => {
            format_finalize::native_content_type(&repo.format, &session.artifact_path)
                .unwrap_or(&session.content_type)
        }
        _ => &session.content_type,
    };
    // #1975 (stopgap for #1846): chunked uploads to FORMAT repositories must
    // carry a non-empty `version`, otherwise format index generators that key on
    // `version` silently drop the artifact (e.g. incus `streams_images` skips any
    // row with `version IS NULL`, so a chunked-uploaded image never appears in
    // `images.json`). Single-shot/format-native uploads always set a version; the
    // generic chunked path only set it from the optional create-session field.
    // For a format repo with no explicit version, derive one from the artifact
    // path so the artifact remains retrievable with correct coordinates.
    // `derived_version` was computed above, before the immutability gate, so
    // the value checked there is the value written here, except for a package
    // whose own declared version differs from its file name's (#5254): the
    // atomic upsert below still refuses a live row at that version, and the
    // gate's release backstop already refused any change of bytes at the path.
    let artifact_version = match &native_target {
        Some(target) => Some(target.version.as_str()),
        None => derived_version.as_deref(),
    };

    // #2516 S2: atomic quota admission for the chunked path, in the same
    // transaction as the artifact INSERT. The session-create quota check is
    // an unlocked best-effort preflight, so two concurrent near-limit
    // sessions could both pass it and both land here (#2523's over-admission
    // race, which the direct-write path closed in `finalize_upload` but this
    // handler never did). `check_quota_locked` serializes same-repo
    // admissions on the usage-ledger row and decides off its O(1) counters;
    // the artifact INSERT below runs in the same transaction while that lock
    // is held, so migration 182's trigger charges the admitted bytes before
    // commit. Replication sessions keep their documented exemption (artifacts
    // that legitimately predate a quota change must still replicate; the
    // background reconciler folds their bytes into the ledger).
    //
    // The staged chunks outlive this request (#3918), so a failure BEFORE the
    // artifact transaction commits (opening it, a quota-ledger error, the
    // upsert) is retryable: release the lease and let the client re-issue the
    // completion instead of re-uploading every chunk. A quota denial is a
    // decision, not a fault, and stays terminal, as does anything after the
    // commit (or an ambiguous commit error): a retry would then hit the
    // immutability gate on the path this session already wrote.
    //
    // #6525: a hosted conda package's upload hold, applied in the row's own
    // transaction below. Only read for a conda repository.
    let conda_hold_until = if matches!(
        repo.format,
        crate::models::repository::RepositoryFormat::Conda
            | crate::models::repository::RepositoryFormat::CondaNative
    ) {
        Some(
            crate::services::quarantine_service::upload_hold_until(
                &state.db,
                session.repository_id,
            )
            .await,
        )
    } else {
        None
    };
    // #4980: the transaction opens behind the storage GC commit guard, so the
    // object written or deduplicated above cannot be collected before this
    // row commits. Both refusals are retryable and release the lease: while a
    // GC delete of the key may still land (the guard waits for it first), and
    // when one already removed the object, which a retried completion writes
    // again from the staged chunks.
    let guarded = crate::services::artifact_service::begin_guarded_cas_commit(
        &state.db,
        storage.as_ref(),
        &repo.storage_location(),
        &storage_key,
    )
    .await;
    let mut tx = match guarded {
        Ok(crate::services::artifact_service::GuardedCasCommit::Ready(tx)) => tx,
        Ok(crate::services::artifact_service::GuardedCasCommit::Missing) => {
            tracing::warn!(
                session = %session.id,
                storage_key = %storage_key,
                "chunked completion's object was removed by storage GC before commit; lease released for retry"
            );
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(crate::services::artifact_service::cas_key_busy_error().into_response());
        }
        Err(e @ crate::error::AppError::ServiceUnavailable(_)) => {
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(e.into_response());
        }
        Err(e) => return Err(release_after_precommit_failure(&state.db, &session, e).await),
    };
    // Only a TRUSTED replication session keeps the exemption from the
    // repository quota (the replication header alone is client-set); the
    // instance storage quota applies to it too.
    {
        let admission = if replication_trusted {
            crate::services::quota::storage::instance_denial(&state.db, session.total_size)
                .await
                .map(
                    |denied_by| crate::services::repository_service::QuotaAdmission {
                        allowed: denied_by.is_none(),
                        denied_by,
                        base_usage: None,
                    },
                )
        } else {
            crate::services::repository_service::RepositoryService::new(state.db.clone())
                .check_quota_locked(
                    &mut tx,
                    session.repository_id,
                    &session.artifact_path,
                    session.total_size,
                )
                .await
        };
        let admission = match admission {
            Ok(admission) => admission,
            Err(e) => {
                drop(tx);
                return Err(release_after_precommit_failure(&state.db, &session, e).await);
            }
        };
        if let Some(denial) = admission.denied_by {
            // Drop `tx` (rolls back). The stored blob is content-addressed;
            // when this completion wrote it, hand it to storage GC's
            // candidate sweep (#4990), which deletes it unless a row
            // references it by the end of its grace window.
            drop(tx);
            if !content_exists {
                state
                    .create_artifact_service(storage.clone())
                    .journal_unreferenced_upload_object(session.repository_id, &storage_key)
                    .await;
            }
            let message = denial.exceeded_message();
            if let Some(lost) =
                fail_completion_lease(&state.db, &session, &message.to_lowercase()).await
            {
                return Err(lost);
            }
            return Err(denial.into_error().into_response());
        }
    }
    // #6971 CU1/CU2/CU4: fence the artifact commit on the completion lease.
    // The session row is locked inside this transaction so a completer that lost
    // (or never held) the lease cannot upsert artifact rows or publish side
    // effects after another completer/reclaimer owns the session.
    match UploadService::lock_owned_commit_lease(&mut tx, &session).await {
        Ok(true) => {}
        Ok(false) => {
            let _ = tx.rollback().await;
            return Err(completion_lease_lost());
        }
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(release_after_precommit_failure(&state.db, &session, e).await);
        }
    }

    // #4832: the `WHERE` is the live-overwrite rule of the
    // `enforce_path_immutability` gate above, applied atomically: that gate
    // runs outside this transaction, so two completions racing to one path
    // both passed it and the later upsert silently replaced the earlier one.
    // A live row at the same version is now left untouched (no row returned)
    // and this completion is refused with the gate's own 409.
    //
    // #4989: a conditional completion re-evaluates its precondition here
    // with the target row locked, as `upload_content_conditional` does for
    // the whole-body PUT, so of two conditional writers racing on one ETag
    // exactly one commits and the other gets 412. When no live row existed,
    // the upsert must not touch one that a concurrent writer committed in
    // the meantime; the second pass evaluates the precondition against it.
    let versioning_active = crate::services::artifact_service::versioning_applies(
        &repo.format,
        repo.versioning_enabled,
    );
    // GHSA-2f3m-rx6c-qp6f: check 2 of the gate, applied again here as
    // `finalize_upload` does: a released row trashed since the gate comes back
    // with its own bytes only.
    let guard_released_tombstone = !versioning_active
        && !crate::services::cache_classifier::is_explicitly_mutable_index(
            &repo.format,
            &session.artifact_path,
        );
    let released_path =
        crate::services::cache_classifier::classify_stored(&repo.format, &session.artifact_path)
            .is_immutable();
    let mut attempt = 0;
    let (inserted_artifact_id, replaced, prior_head) = loop {
        attempt += 1;
        let gate = match &precondition {
            Some(precondition) => {
                match locked_precondition_gate(&mut tx, &session, precondition).await {
                    Ok(Some(gate)) => gate,
                    Ok(None) => {
                        let _ = tx.rollback().await;
                        if !content_exists {
                            state
                                .create_artifact_service(storage.clone())
                                .journal_unreferenced_upload_object(
                                    session.repository_id,
                                    &storage_key,
                                )
                                .await;
                        }
                        UploadService::release_commit_lease(&state.db, &session).await;
                        return Err(precondition_failed(&session.artifact_path));
                    }
                    Err(e) => {
                        let _ = tx.rollback().await;
                        return Err(release_after_precommit_failure(&state.db, &session, e).await);
                    }
                }
            }
            None => LockedPreconditionGate::default(),
        };
        // #7653: the live row the upsert overwrites, for the revision
        // history of a versioned repository.
        let prior_head = if versioning_active {
            match ArtifactService::lock_prior_head(
                &mut tx,
                session.repository_id,
                &session.artifact_path,
            )
            .await
            {
                Ok(prior_head) => prior_head,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(release_after_precommit_failure(&state.db, &session, e).await);
                }
            }
        } else {
            None
        };
        let inserted = sqlx::query_scalar::<_, Uuid>(concat!(
            r#"
            INSERT INTO artifacts (repository_id, path, name, version, size_bytes,
                                   checksum_sha256, content_type, storage_key, uploaded_by,
                                   checksum_sha1, checksum_md5)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $17, $18)
            ON CONFLICT (repository_id, path) DO UPDATE SET "#,
            crate::services::quarantine_service::upsert_hold_reset_sql!(),
            crate::services::artifact_service::content_replaced_sql!("EXCLUDED.checksum_sha256"),
            r#"
                name = $3, version = $4, size_bytes = $5, checksum_sha256 = $6,
                checksum_sha1 = EXCLUDED.checksum_sha1, checksum_md5 = EXCLUDED.checksum_md5,
                content_type = $7, storage_key = $8, uploaded_by = $9,
                updated_at = NOW(), is_deleted = false,
                indexed_at = CASE
                    WHEN LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256)
                    THEN artifacts.indexed_at END,
                index_pending = false
            WHERE (artifacts.is_deleted
                OR $10
                OR artifacts.version IS DISTINCT FROM EXCLUDED.version
                OR ($11 AND LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256))
                OR $12
                OR $13)
              AND (NOT $14 OR artifacts.is_deleted)
              AND (NOT artifacts.is_deleted
                OR NOT $15
                OR (artifacts.version IS NULL AND NOT $16)
                OR LOWER(artifacts.checksum_sha256) = LOWER(EXCLUDED.checksum_sha256))
            RETURNING id
            "#,
        ))
        .bind(session.repository_id)
        .bind(&session.artifact_path)
        .bind(artifact_name)
        .bind(artifact_version)
        .bind(session.total_size)
        .bind(&session.checksum_sha256)
        .bind(content_type)
        .bind(&storage_key)
        .bind(user_id)
        .bind(versioning_active)
        .bind(identical_replay)
        .bind(mutable_replication)
        .bind(gate.replaces_current)
        .bind(gate.expect_absent)
        .bind(guard_released_tombstone)
        .bind(released_path)
        .bind(digests.as_ref().map(|d| d.sha1.as_str()))
        .bind(digests.as_ref().map(|d| d.md5.as_str()))
        .fetch_optional(&mut *tx)
        .await;
        match inserted {
            Ok(None) if gate.expect_absent && attempt == 1 => continue,
            other => break (other, gate.replaced_key, prior_head),
        }
    };
    // Storage GC may have removed the trashed row and recorded the release
    // since the gate; the upsert waited for it, so the entry is visible now.
    let mut refusal = "Artifact version already exists and is immutable".to_string();
    let inserted_artifact_id = match inserted_artifact_id {
        // A replay of the live row's own bytes changes no release.
        Ok(Some(id)) if guard_released_tombstone && !identical_replay => {
            match crate::services::release_ledger::refuse_other_bytes_after_write(
                &mut tx,
                session.repository_id,
                &session.artifact_path,
                &session.checksum_sha256,
            )
            .await
            {
                Ok(()) => Ok(Some(id)),
                Err(crate::error::AppError::Conflict(message)) => {
                    refusal = message;
                    Ok(None)
                }
                Err(e) => Err(e.to_string()),
            }
        }
        other => other.map_err(|e| e.to_string()),
    };
    let artifact_id: Uuid = match inserted_artifact_id {
        Ok(Some(id)) => id,
        Ok(None) => {
            // Same response and lease handling as the gate's own 409: the
            // write becomes legal once the occupying artifact is deleted, so
            // the session stays retryable. An object this completion wrote
            // goes to storage GC's candidate sweep meanwhile (#4990); a retry
            // that commits makes it referenced again.
            let _ = tx.rollback().await;
            if !content_exists {
                state
                    .create_artifact_service(storage.clone())
                    .journal_unreferenced_upload_object(session.repository_id, &storage_key)
                    .await;
            }
            UploadService::release_commit_lease(&state.db, &session).await;
            return Err(crate::error::AppError::Conflict(refusal).into_response());
        }
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(release_after_precommit_failure(&state.db, &session, e).await);
        }
    };
    // GHSA-wprr-wrrq-4m66: a PyPI release file keeps one set of bytes per
    // repository, as on the twine upload. A replay of the live row's own bytes
    // changes nothing. Refused like the upsert's own 409 above.
    if repo.format.handler_key() == "pypi" && !identical_replay {
        match crate::services::artifact_service::claim_pypi_file(
            &mut tx,
            session.repository_id,
            &session.artifact_path,
            artifact_name,
            &session.checksum_sha256,
        )
        .await
        {
            Ok(()) => {}
            Err(crate::error::AppError::Conflict(message)) => {
                drop(tx);
                if !content_exists {
                    state
                        .create_artifact_service(storage.clone())
                        .journal_unreferenced_upload_object(session.repository_id, &storage_key)
                        .await;
                }
                UploadService::release_commit_lease(&state.db, &session).await;
                return Err(crate::error::AppError::Conflict(message).into_response());
            }
            Err(e) => {
                drop(tx);
                return Err(release_after_precommit_failure(&state.db, &session, e).await);
            }
        }
    }
    // #4989: an `If-Match` replace on a repository without revision history
    // leaves the old object with no row; storage GC's candidate sweep
    // re-checks every reference before deleting it (as on the whole-body PUT).
    if let Some(old_key) = replaced.filter(|key| !versioning_active && *key != storage_key) {
        if let Err(e) = crate::services::artifact_service::record_replaced_object_gc_candidate(
            &mut tx, &repo, &old_key,
        )
        .await
        {
            let _ = tx.rollback().await;
            return Err(release_after_precommit_failure(&state.db, &session, e).await);
        }
    }
    // #6525: a hosted conda package's hold and indexing time, decided with
    // the row, as on the conda upload route.
    if let Some(hold_until) = conda_hold_until {
        if let Err(e) =
            crate::services::index_time::settle_written_row(&mut tx, artifact_id, hold_until).await
        {
            let _ = tx.rollback().await;
            return Err(release_after_precommit_failure(&state.db, &session, e).await);
        }
    }
    // The upload-time quarantine hold every native upload route applies, so
    // an artifact pushed through the chunked flow is held exactly as one
    // pushed through its format's own route. In the row's own transaction
    // (GHSA-7jgx-44vm-93pr), after the upsert above cleared the hold state of
    // any earlier bytes at the path. Chunked uploads only reach hosted
    // repositories.
    if let Err(e) = crate::services::quarantine_service::apply_upload_hold_hosted(
        &mut tx,
        session.repository_id,
        artifact_id,
    )
    .await
    {
        drop(tx);
        return Err(release_after_precommit_failure(&state.db, &session, e).await);
    }
    // #6527: a trusted peer's replication carries when the source row entered
    // its index; keep it, in the row's own transaction, so this peer serves
    // the same CEP-47 `indexed_timestamp` (an untrusted session's value was
    // dropped with its other replication fields).
    if let Some(at) = session.indexed_at {
        if let Err(e) =
            crate::services::index_time::adopt_replicated(&mut tx, artifact_id, at).await
        {
            let _ = tx.rollback().await;
            return Err(release_after_precommit_failure(&state.db, &session, e).await);
        }
    }
    // #7653: append the revision in the row's own transaction, as
    // `finalize_upload` does for the whole-body PUT.
    if versioning_active {
        if let Err(e) = record_revision(&mut tx, artifact_id, prior_head, artifact_version).await {
            let _ = tx.rollback().await;
            return Err(release_after_precommit_failure(&state.db, &session, e).await);
        }
    }
    // #5002: write the format metadata in the same transaction as the
    // artifact row. The native finalize's document (or the client's, for a
    // non-native format) used to be written after the commit; a crash in
    // between left an indexed row without metadata. Native Maven and npm
    // already take this shape.
    let native_metadata = match (staged_native.as_ref(), native_target.as_ref()) {
        (Some(staged), Some(target)) => {
            match format_finalize::metadata_document(
                staged,
                target,
                &(&session).into(),
                rpm_upload_metadata.as_ref(),
            ) {
                Ok(document) => document,
                Err(reason) => {
                    let _ = tx.rollback().await;
                    if let Some(lost) = fail_completion_lease(&state.db, &session, &reason).await {
                        return Err(lost);
                    }
                    return Err(map_err(StatusCode::BAD_REQUEST, reason));
                }
            }
        }
        _ => None,
    };
    // A natively finalized format records the document derived from the bytes;
    // a client-supplied one is not written first, so none of its
    // `format`/`properties` can outlive it (#1846).
    let mut pacman_files = None;
    let session_metadata = if native_metadata.is_some() {
        None
    } else if let Some((format, mut metadata)) = session
        .artifact_metadata_format
        .as_deref()
        .zip(session.artifact_metadata.clone())
    {
        // #3801: a repodata block renders verbatim and bypasses every header
        // budget, so one supplied by an UNTRUSTED client is dropped; the
        // block parsed from the uploaded bytes above (if any) replaces it,
        // and otherwise the repodata heal derives it from the stored object.
        if !replication_trusted
            && rpm_header_metadata_eligible(&repo.format, &session.artifact_path)
        {
            if let Some(obj) = metadata.as_object_mut() {
                obj.remove(super::rpm::RPM_REPODATA_KEY);
                if let Some(block) = rpm_upload_metadata
                    .as_ref()
                    .and_then(|m| m.get(super::rpm::RPM_REPODATA_KEY))
                {
                    obj.insert(super::rpm::RPM_REPODATA_KEY.to_string(), block.clone());
                }
            }
        }
        // #4424: a pacman file list lives in `pacman_file_lists`, never in
        // the document. A trusted peer's list is re-attached by its sync
        // worker or moved here; an untrusted client's is dropped.
        if format == "pacman" {
            pacman_files =
                super::pacman::take_file_list(&mut metadata).filter(|_| replication_trusted);
        }
        let properties = session
            .artifact_metadata_properties
            .clone()
            .unwrap_or_else(|| serde_json::json!({}));
        Some((format.to_string(), metadata, properties))
    } else if staged_native.is_none() {
        // #2588: the RPM header parse produced a document even though this
        // path has no native target to dispatch (an RPM repository holding a
        // file the native route would not index as a package).
        if let Some(metadata) = rpm_upload_metadata.clone() {
            Some(("rpm".to_string(), metadata, serde_json::json!({})))
        } else if !replication_trusted {
            // #5002: formats without a native finalize still get a format
            // dispatch on chunked completion. The handler derives the document
            // from the path alone (an empty body), and the document is written
            // in the artifact transaction below. A trusted peer replication
            // without a document keeps the source row's behaviour instead of
            // inventing metadata the source did not have.
            format_finalize::generic_metadata_document(&repo.format, &session.artifact_path)
                .await
                .map(|document| {
                    (
                        document.format.to_string(),
                        document.metadata,
                        document.properties,
                    )
                })
        } else {
            None
        }
    } else {
        None
    };
    let metadata_document = native_metadata
        .map(|document| {
            (
                document.format.to_string(),
                document.metadata,
                document.properties,
            )
        })
        .or(session_metadata);
    if let Some((format, metadata, properties)) = metadata_document {
        let written = if format == "rpm" {
            // The RPM document keeps the native route's size-limit fallback,
            // behind a savepoint so a retry does not abort the artifact
            // transaction.
            crate::api::handlers::rpm::record_rpm_metadata_in_tx(
                &mut tx,
                artifact_id,
                session.repository_id,
                &metadata,
            )
            .await
            .map(|_| ())
            .map_err(|e| crate::error::AppError::Database(e.to_string()))
        } else {
            crate::services::artifact_service::ArtifactService::set_metadata_in_tx(
                &mut tx,
                artifact_id,
                &format,
                metadata,
                properties,
            )
            .await
            .map(|_| ())
        };
        if let Err(e) = written {
            let _ = tx.rollback().await;
            if let Some(lost) = fail_completion_lease(
                &state.db,
                &session,
                &format!("artifact metadata write failed: {e}"),
            )
            .await
            {
                return Err(lost);
            }
            return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
        }
    }
    // #6971 CU1/CU4: finalize the session in the same fenced transaction as
    // the artifact row so a stale completer cannot publish bytes without owning
    // the terminal session state.
    let finalize = match UploadService::finalize_completed_in_tx(&mut tx, &session).await {
        Ok(ok) => ok,
        Err(e) => {
            let _ = tx.rollback().await;
            if let Some(lost) = fail_completion_lease(
                &state.db,
                &session,
                &format!("artifact/session commit failed: {e}"),
            )
            .await
            {
                return Err(lost);
            }
            return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
        }
    };
    if !finalize {
        let _ = tx.rollback().await;
        return Err(completion_lease_lost());
    }
    if let Err(e) = tx.commit().await {
        if let Some(lost) =
            fail_completion_lease(&state.db, &session, &format!("artifact commit failed: {e}"))
                .await
        {
            return Err(lost);
        }
        return Err(map_err(StatusCode::INTERNAL_SERVER_ERROR, e));
    }

    // #4424: the pacman file list is an auxiliary table, written after the
    // artifact transaction that stored the document without it. A failure is
    // logged, not fatal: the artifact is already committed and indexed.
    if let Some(files) = &pacman_files {
        if let Err(e) = super::pacman::store_file_list(&state.db, artifact_id, files).await {
            tracing::warn!(
                artifact_id = %artifact_id,
                error = %e,
                "pacman file list could not be recorded"
            );
        }
    }

    // #2382: summarise a `.safetensors` header into `artifact_metadata` from
    // the stored object (two ranged reads, never the tensor data), as the
    // direct upload path does in `finalize_upload`. A TRUSTED replication
    // session's own metadata (written above) is the source row's and wins.
    // For any other session this intentionally REPLACES whatever document
    // the client supplied (written above by `set_metadata`) with
    // server-derived data -- the summary or a `safetensors_error` marker,
    // never a merge -- so a client cannot plant a forged `safetensors`
    // block, mirroring how #3801 drops an untrusted client's repodata.
    if safetensors_extraction_applies(
        &repo.format,
        &session.artifact_path,
        replication_trusted && session.artifact_metadata_format.is_some(),
    ) {
        crate::services::artifact_service::record_safetensors_metadata(
            &state.db,
            storage.as_ref(),
            artifact_id,
            &storage_key,
            session.total_size,
        )
        .await;
    }

    if let (Some(staged), Some(target)) = (staged_native, &native_target) {
        let recorded = format_finalize::record(
            state,
            &(&session).into(),
            artifact_id,
            target,
            staged,
            rpm_upload_metadata.as_ref(),
        )
        .await;
        if let Err(e) = recorded {
            tracing::error!(
                artifact_id = %artifact_id,
                path = %session.artifact_path,
                error = %e,
                "chunked completion committed the artifact row but not its format metadata"
            );
            // #6971: the artifact transaction already moved the session to
            // `completed`, so the lease is gone and `fail_committing` cannot
            // match. This completer is still the one that committed.
            return Err(fail_after_completed_commit(
                &state.db,
                session.id,
                &format!("artifact metadata write failed: {e}"),
            )
            .await);
        }
    } else if let Some((package_name, package_version)) =
        completed_package_catalog_entry(&session, &repo.format)
    {
        PackageService::new(state.db.clone())
            .try_create_or_update_from_artifact(
                session.repository_id,
                &package_name,
                &package_version,
                session.total_size,
                &session.checksum_sha256,
                completed_package_description(&session),
                completed_package_metadata(&session),
            )
            .await;
    }

    // #4791: this path writes its own `artifacts` row instead of going through
    // `ArtifactService::finalize_upload`, so the peer fan-out that path performs
    // for every other generic upload never runs here. Queue it explicitly, like
    // the native-format handlers do, and only once the row, its metadata and the
    // catalog entry above are committed so a peer cannot fetch a half-registered
    // artifact. `queue_push_sync_tasks_for_upload` applies the #4725 guard (a
    // request carrying the replication marker is never fanned back out); the
    // stored session flag covers a replication session that completes without
    // repeating the header.
    if !session.is_replication {
        super::queue_push_sync_tasks_for_upload(
            &state.db,
            headers,
            session.repository_id,
            artifact_id,
            &session.artifact_path,
            session.total_size,
        )
        .await;
    }

    // #4166: this path inserts its own row, so it mirrors finalize_upload's
    // scan-on-upload gate itself (metadata is written above).
    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        session.repository_id,
        artifact_id,
    )
    .await;
    // #3939: and, for the same reason, its `artifact.uploaded` event. The
    // catalog registration above goes through `PackageService` directly (as
    // `finalize_upload`'s does), so this is the path's only emit.
    state
        .event_bus
        .emit_artifact_uploaded(artifact_id, session.repository_id, Some(user_id));
    // #5455: a replicated MCP server.json leaves the publish audit row.
    super::repositories::audit_generic_mcp_publish(
        &state.db,
        &repo,
        user_id,
        artifact_id,
        &session.artifact_path,
    );

    drop(commit_renewal);

    // #3922: the staged chunks are no longer needed. Best-effort: a failure
    // leaves `staging_purged_at` unset and the hourly reaper retries.
    if let Err(e) = UploadService::purge_staged_chunks(
        &state.db,
        storage.as_ref(),
        session.id,
        session.total_chunks,
    )
    .await
    {
        tracing::warn!(session = %session.id, error = %e, "failed to purge staged upload chunks");
    }

    tracing::info!(
        assembly = if stream_assembly { "backend" } else { "local" },
        "Finalized chunked upload {} -> artifact {} ({}B, sha256:{})",
        session_id,
        artifact_id,
        session.total_size,
        &session.checksum_sha256[..12.min(session.checksum_sha256.len())]
    );

    if is_replication_request || session.is_replication {
        cleanup_completed_upload_session(&state.db, session_id).await;
    }

    Ok(Json(CompleteResponse {
        artifact_id,
        path: session.artifact_path,
        size: session.total_size,
        checksum_sha256: session.checksum_sha256,
    })
    .into_response())
}

/// True for the registry-generated protobuf label index (`_labels`), the one
/// protobuf path a trusted peer may rewrite in place (#4889).
fn is_protobuf_label_index_path(path: &str) -> bool {
    path.trim_start_matches('/')
        .trim_end_matches('/')
        .ends_with("/_labels")
}

/// Compare an incoming replicated label document with the index already held
/// at this path (#4916).
///
/// Returns `Some((artifact_id, size, checksum))` when the incoming write is
/// stale and must be ignored. The revision is the primary order; equal
/// revisions are broken deterministically by checksum (the larger wins), so
/// two peers that moved different labels from the same base converge on the
/// same document. A document without a revision (a peer older than #4916) is
/// accepted as before.
async fn stale_label_index_replication(
    db: &sqlx::PgPool,
    repository_id: Uuid,
    path: &str,
    incoming_checksum: &str,
    incoming_metadata: Option<&serde_json::Value>,
) -> Result<Option<(Uuid, i64, String)>, sqlx::Error> {
    let Some(incoming_metadata) = incoming_metadata else {
        return Ok(None);
    };
    let Some(incoming_revision) = incoming_metadata
        .get("revision")
        .and_then(serde_json::Value::as_i64)
    else {
        // Backward compatibility: pre-#4916 peers send no revision.
        return Ok(None);
    };
    let existing: Option<(Uuid, i64, String, Option<serde_json::Value>)> = sqlx::query_as(
        "SELECT a.id, a.size_bytes, a.checksum_sha256, am.metadata \
         FROM artifacts a \
         LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
         WHERE a.repository_id = $1 AND a.path = $2 AND a.is_deleted = false",
    )
    .bind(repository_id)
    .bind(path)
    .fetch_optional(db)
    .await?;
    let Some((artifact_id, size, current_checksum, current_metadata)) = existing else {
        return Ok(None);
    };
    let Some(current_revision) = current_metadata
        .as_ref()
        .and_then(|metadata| metadata.get("revision"))
        .and_then(serde_json::Value::as_i64)
    else {
        // The receiver's row predates revisions; the first revisioned write
        // wins.
        return Ok(None);
    };
    let incoming_checksum = incoming_checksum.trim().to_ascii_lowercase();
    let stale = incoming_revision < current_revision
        || (incoming_revision == current_revision
            && incoming_checksum <= current_checksum.trim().to_ascii_lowercase());
    Ok(stale.then_some((artifact_id, size, current_checksum)))
}

/// Finish a replication session whose label document lost the revision
/// comparison: settle the session so the peer records a successful delivery,
/// drop the staged chunks, and report the winner that is already stored.
async fn finish_stale_label_index_replication(
    state: &SharedState,
    session: &upload_service::UploadSession,
    storage: &dyn crate::storage::StorageBackend,
    artifact_id: Uuid,
    size: i64,
    checksum_sha256: String,
    is_replication_request: bool,
) -> Result<Response, Response> {
    let finalize_result = UploadService::finalize_completed(&state.db, session).await;
    settle_completed_session(&state.db, session, finalize_result).await?;
    if let Err(e) =
        UploadService::purge_staged_chunks(&state.db, storage, session.id, session.total_chunks)
            .await
    {
        tracing::warn!(session = %session.id, error = %e, "failed to purge staged upload chunks");
    }
    if is_replication_request || session.is_replication {
        cleanup_completed_upload_session(&state.db, session.id).await;
    }
    tracing::info!(
        session = %session.id,
        path = %session.artifact_path,
        "Ignored a stale replicated protobuf label index"
    );
    Ok(Json(CompleteResponse {
        artifact_id,
        path: session.artifact_path.clone(),
        size,
        checksum_sha256,
    })
    .into_response())
}

/// The 412 a chunked completion whose `If-Match` / `If-None-Match` does not
/// hold is answered with (#4989): the whole-body PUT's `PRECONDITION_FAILED`.
fn precondition_failed(path: &str) -> Response {
    crate::services::artifact_service::WritePrecondition::failed(path).into_response()
}

/// How a conditional completion's upsert may treat the row at its path
/// (#4989), decided with that row locked.
#[derive(Default)]
struct LockedPreconditionGate {
    /// A matched `If-Match` names the live row: the upsert may replace it.
    replaces_current: bool,
    /// No live row held the path: the upsert must not touch one a concurrent
    /// writer committed since.
    expect_absent: bool,
    /// The storage key of the live row a matched `If-Match` replaces.
    replaced_key: Option<String>,
}

/// Lock the row at the session's path and evaluate `precondition` against it
/// (#4989). `Ok(None)` when the precondition does not hold.
async fn locked_precondition_gate(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    session: &upload_service::UploadSession,
    precondition: &crate::services::artifact_service::WritePrecondition,
) -> crate::error::Result<Option<LockedPreconditionGate>> {
    let row = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT checksum_sha256, storage_key, is_deleted FROM artifacts \
         WHERE repository_id = $1 AND path = $2 FOR UPDATE",
    )
    .bind(session.repository_id)
    .bind(&session.artifact_path)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    let live = row.filter(|(_, _, deleted)| !deleted);
    if !precondition.holds(live.as_ref().map(|(checksum, _, _)| checksum.trim())) {
        return Ok(None);
    }
    let replaces_current = live.is_some() && precondition.replaces_current();
    Ok(Some(LockedPreconditionGate {
        replaces_current,
        expect_absent: live.is_none(),
        replaced_key: live.filter(|_| replaces_current).map(|(_, key, _)| key),
    }))
}

/// Append the revision of the row this completion has just written (#7653).
async fn record_revision(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    artifact_id: Uuid,
    prior_head: Option<PriorHeadRow>,
    version_label: Option<&str>,
) -> crate::error::Result<()> {
    let artifact = sqlx::query_as::<_, crate::models::artifact::Artifact>(
        "SELECT id, repository_id, path, name, version, size_bytes, checksum_sha256, \
                checksum_md5, checksum_sha1, content_type, storage_key, is_deleted, \
                uploaded_by, quarantine_status, quarantine_until, created_at, updated_at \
         FROM artifacts WHERE id = $1",
    )
    .bind(artifact_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| crate::error::AppError::Database(e.to_string()))?;
    ArtifactService::record_version_in_tx(tx, &artifact, prior_head, version_label).await
}

/// Whether a live artifact at `(repository_id, path)` already holds exactly
/// the bytes `checksum_sha256` names (#4792). A lookup error reads as `false`,
/// which keeps the full immutability gate in force.
async fn is_identical_live_artifact(
    db: &sqlx::PgPool,
    repository_id: Uuid,
    path: &str,
    checksum_sha256: &str,
) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM artifacts \
         WHERE repository_id = $1 AND path = $2 AND is_deleted = false \
           AND LOWER(checksum_sha256) = LOWER($3))",
    )
    .bind(repository_id)
    .bind(path)
    .bind(checksum_sha256)
    .fetch_one(db)
    .await
    .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// DELETE /{session_id} -- Cancel upload
// ---------------------------------------------------------------------------

#[utoipa::path(
    delete,
    path = "/api/v1/uploads/{session_id}",
    tag = "uploads",
    params(
        ("session_id" = Uuid, Path, description = "Upload session ID"),
    ),
    responses(
        (status = 204, description = "Upload cancelled"),
        (status = 404, description = "Session not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
async fn cancel(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(session_id): Path<Uuid>,
) -> Result<Response, Response> {
    // Token action-scope ceiling (GHSA-5f2q). Aborting an in-flight upload is a
    // destructive action; require the `delete:artifacts` scope, matching the
    // direct artifact-delete path (`repositories::delete_artifact`). The bare
    // `delete` parent is deliberately not mintable (#2996), so the gate names
    // the colon-form scope tokens can actually carry (#3831).
    auth.require_scope("delete:artifacts")
        .map_err(IntoResponse::into_response)?;

    let user_id = auth.user_id;
    require_session_in_token_scope(&state.db, &auth, session_id).await?;

    // C3: Verify user owns this session
    let cancelled = UploadService::cancel_session(&state.db, session_id, user_id)
        .await
        .map_err(map_upload_err)?;
    if let Some(session) = cancelled {
        // #3922: reclaim the staged chunks now; the reaper backstops failure.
        purge_session_staging_best_effort(
            &state,
            session.id,
            session.repository_id,
            session.total_chunks,
        )
        .await;
    }

    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------
// OpenAPI doc
// ---------------------------------------------------------------------------

#[derive(OpenApi)]
#[openapi(
    paths(
        create_session,
        upload_chunk,
        get_session_status,
        complete,
        cancel,
    ),
    components(schemas(
        CreateSessionRequest,
        CreateSessionResponse,
        ChunkResponse,
        SessionStatusResponse,
        CompleteResponse,
    )),
    tags(
        (name = "uploads", description = "Chunked/resumable file uploads"),
    )
)]
pub struct UploadApiDoc;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Map an UploadError to an HTTP response.
fn map_upload_err(e: UploadError) -> Response {
    let (status, msg) = match &e {
        UploadError::NotFound => (StatusCode::NOT_FOUND, e.to_string()),
        UploadError::Expired => (StatusCode::GONE, e.to_string()),
        UploadError::InvalidChunk(_) => (StatusCode::BAD_REQUEST, e.to_string()),
        // A duplicate PATCH for a chunk another request is actively uploading:
        // a transient, retriable condition, not a client error (#2316).
        UploadError::ChunkInProgress(_) => (StatusCode::CONFLICT, e.to_string()),
        UploadError::InvalidChunkSize => (StatusCode::BAD_REQUEST, e.to_string()),
        UploadError::TooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
        UploadError::PathTooLong { .. } => (StatusCode::BAD_REQUEST, e.to_string()),
        UploadError::InvalidStatus(_) => (StatusCode::BAD_REQUEST, e.to_string()),
        UploadError::ChecksumMismatch { .. } => (StatusCode::CONFLICT, e.to_string()),
        UploadError::IncompleteChunks { .. } => (StatusCode::BAD_REQUEST, e.to_string()),
        UploadError::SizeMismatch { .. } => (StatusCode::BAD_REQUEST, e.to_string()),
        UploadError::RepositoryNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
        UploadError::Database(msg) => (
            crate::api::handlers::db_status(msg),
            "Database error".into(),
        ),
        UploadError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "I/O error".into()),
        // Staged chunks live in the repository's storage backend (#3918); a
        // failure reaching it is transient from the client's point of view.
        // A pre-upgrade session cannot be continued; the client must start a
        // new one. 410 (not 409, which means "chunk in progress, retry") is
        // what the web UI and CLI already treat as "discard the saved session
        // and start over".
        UploadError::LegacySession => (StatusCode::GONE, e.to_string()),
        UploadError::Storage(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Storage backend error; retry the request".into(),
        ),
    };

    super::with_retry_after_on_503(
        (status, axum::Json(serde_json::json!({"error": msg}))).into_response(),
    )
}

/// Finish a token-guarded `committing -> completed` transition made outside
/// the artifact transaction (the stale label-index replication path). A lost
/// lease answers 409: another completer owns the session, so this one must not
/// report success nor go on to purge the staged chunks. On a database error
/// only the lease owner may fail the session.
async fn settle_completed_session(
    db: &sqlx::PgPool,
    session: &upload_service::UploadSession,
    finalize_result: Result<bool, UploadError>,
) -> Result<(), Response> {
    match finalize_result {
        Ok(true) => Ok(()),
        Ok(false) => Err(completion_lease_lost()),
        Err(e) => match UploadService::fail_committing(
            db,
            session,
            &format!("artifact committed but session completion update failed: {e}"),
        )
        .await
        {
            Ok(false) => Err(completion_lease_lost()),
            Ok(true) => Err(map_upload_err(e)),
            Err(fail_err) => {
                tracing::warn!(
                    session = %session.id,
                    error = %fail_err,
                    "could not mark the upload session failed; its lease will expire"
                );
                Err(map_upload_err(e))
            }
        },
    }
}

/// Answer for a completer whose lease another completer now holds (#6971).
const COMPLETION_LEASE_LOST: &str = "completion lease lost; session is owned by another completer";

fn completion_lease_lost() -> Response {
    map_err(StatusCode::CONFLICT, COMPLETION_LEASE_LOST)
}

/// Fail a committing session on a terminal completion error (#6971).
///
/// Returns `Some(409)` only when the lease was lost: another completer owns
/// the session, so this one must not report its own failure as the session's
/// outcome. Otherwise returns `None` and the caller answers with its own
/// error. That includes a database error from the update itself: ownership
/// is then unknown, the lease is left to expire, and the real cause of the
/// failure is still the most useful answer.
async fn fail_completion_lease(
    db: &sqlx::PgPool,
    session: &upload_service::UploadSession,
    error: &str,
) -> Option<Response> {
    match UploadService::fail_committing(db, session, error).await {
        Ok(true) => None,
        Ok(false) => Some(completion_lease_lost()),
        Err(e) => {
            tracing::warn!(
                session = %session.id,
                error = %e,
                "could not mark the upload session failed; its lease will expire"
            );
            None
        }
    }
}

/// A failure AFTER the artifact transaction committed. That transaction also
/// moved the session to `completed` (#6971), so the lease token is gone and
/// [`UploadService::fail_committing`] cannot match. Mark the session `failed`
/// with the cause, as before #6971, and answer 500: this completer committed,
/// so it is not a lost lease.
async fn fail_after_completed_commit(db: &sqlx::PgPool, session_id: Uuid, error: &str) -> Response {
    match UploadService::fail_completed_after_commit(db, session_id, error).await {
        Ok(true) => {}
        Ok(false) => tracing::warn!(
            session = %session_id,
            "upload session left `completed` before it could be marked failed"
        ),
        Err(e) => tracing::warn!(
            session = %session_id,
            error = %e,
            "could not mark the committed upload session failed"
        ),
    }
    map_err(StatusCode::INTERNAL_SERVER_ERROR, error)
}

/// A database failure BEFORE the artifact transaction commits (opening it,
/// quota-ledger admission, the artifact upsert) leaves nothing written that a
/// retry could collide with, and the staged chunks are still in storage: give
/// the lease back so the client can re-issue the completion, and answer 500.
/// The caller must already have dropped (rolled back) its transaction.
async fn release_after_precommit_failure(
    db: &sqlx::PgPool,
    session: &upload_service::UploadSession,
    error: impl std::fmt::Display,
) -> Response {
    tracing::warn!(
        session = %session.id,
        error = %error,
        "chunked completion failed before commit; lease released for retry"
    );
    UploadService::release_commit_lease(db, session).await;
    map_err(StatusCode::INTERNAL_SERVER_ERROR, error)
}

/// Map any displayable error to an HTTP error response.
fn map_err(status: StatusCode, e: impl std::fmt::Display) -> Response {
    if let Some(error) = crate::services::rpm_layout::database_error(&e.to_string()) {
        return error.into_response();
    }
    (
        status,
        axum::Json(serde_json::json!({"error": e.to_string()})),
    )
        .into_response()
}

/// Build the rejection for a direct upload-session create against a
/// `promotion_only` repository, or `None` if the upload is permitted.
///
/// Mirrors the direct artifact-write path (`repositories::upload_artifact`):
/// direct uploads to a promotion-only repo are blocked (`403`) so the chunked
/// upload-session API cannot be used to sidestep promotion/approval. All direct
/// uploads (including admin tokens) are blocked; normal (non-promotion_only)
/// repositories are never blocked here. The promotion service writes through its
/// own raw-SQL path and does not pass through this handler, so promotions are
/// unaffected.
fn reject_session_if_promotion_only(promotion_only: bool, is_admin: bool) -> Option<Response> {
    if proxy_helpers::promotion_only_blocks_direct_upload(promotion_only, is_admin) {
        Some(map_err(
            StatusCode::FORBIDDEN,
            "Direct uploads are disabled for this repository; publish via promotion",
        ))
    } else {
        None
    }
}

/// [`reject_session_if_promotion_only`] for a session that is already open,
/// against the repository's current flag.
async fn require_session_accepts_direct_upload(
    db: &sqlx::PgPool,
    repository_id: Uuid,
    is_admin: bool,
) -> Result<(), Response> {
    let promotion_only: bool =
        sqlx::query_scalar("SELECT promotion_only FROM repositories WHERE id = $1")
            .bind(repository_id)
            .fetch_optional(db)
            .await
            .map_err(|e| map_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
            .ok_or_else(|| map_err(StatusCode::NOT_FOUND, "Repository not found"))?;
    match reject_session_if_promotion_only(promotion_only, is_admin) {
        Some(rejection) => Err(rejection),
        None => Ok(()),
    }
}

/// `upload_sessions.error_message` for a completion refused because the
/// repository is not hosted (#4420).
const NOT_HOSTED_SESSION_ERROR: &str =
    "repository does not accept direct uploads (remote or virtual repository)";

/// `upload_sessions.error_message` for a completion refused because the
/// repository is an MCP registry and the committer is not an authenticated
/// peer replicating into it (#5455).
const MCP_SESSION_ERROR: &str = super::repositories::MCP_GENERIC_WRITE_REFUSED;

/// Extract a simple artifact name from its path (last path component without extension).
/// Read the leading bytes of an uploaded `.rpm` that hold its lead,
/// signature header and main header (#2588): a 64 KiB read grown to the
/// size the headers declare, never past what a within-limits package can
/// need ([`crate::formats::rpm::RPM_HEADER_READ_MAX`]). Reading the whole
/// header lets every over-limit case be answered with 400 at upload (#3801)
/// rather than being discovered later by the repodata heal.
pub(crate) async fn read_rpm_header_prefix(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let mut prefix = read_file_prefix(path, 64 * 1024).await?;
    for _ in 0..3 {
        match crate::formats::rpm::RpmHandler::header_bytes_needed(&prefix) {
            Some(needed)
                if needed > prefix.len() && needed <= crate::formats::rpm::RPM_HEADER_READ_MAX =>
            {
                let grown = read_file_prefix(path, needed as u64).await?;
                if grown.len() <= prefix.len() {
                    break; // the file ends inside the header
                }
                prefix = grown;
            }
            _ => break,
        }
    }
    Ok(prefix)
}

/// Whether the chunked commit extracts safetensors header metadata (#2382):
/// an eligible `.safetensors` path in an Mlmodel repository, unless the
/// session is a trusted replication carrying the source row's metadata.
fn safetensors_extraction_applies(
    format: &crate::models::repository::RepositoryFormat,
    path: &str,
    trusted_replication_metadata: bool,
) -> bool {
    !trusted_replication_metadata
        && crate::formats::mlmodel::safetensors_metadata_eligible(format, path)
}

/// Whether a completed generic upload should get RPM header metadata
/// extracted (#2588): the target repo is RPM-format and the object is an
/// actual `.rpm` package. Companion objects (checksum sidecars, `.repo`
/// snippets, `.drpm` deltas) are left alone.
pub(crate) fn rpm_header_metadata_eligible(
    format: &crate::models::repository::RepositoryFormat,
    artifact_path: &str,
) -> bool {
    matches!(format, crate::models::repository::RepositoryFormat::Rpm)
        && artifact_path.ends_with(".rpm")
}

/// Read at most `limit` bytes from the start of `path`.
async fn read_file_prefix(path: &std::path::Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path).await?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).await?;
    Ok(buf)
}

fn artifact_name_from_path(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn completed_artifact_name(session: &upload_service::UploadSession) -> &str {
    session
        .artifact_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| artifact_name_from_path(&session.artifact_path))
}

fn completed_artifact_version(session: &upload_service::UploadSession) -> Option<&str> {
    session
        .artifact_version
        .as_deref()
        .filter(|version| !version.is_empty())
}

/// Whether a repository format requires a non-empty artifact `version` for the
/// artifact to surface correctly through its format index/read paths.
///
/// Generic repositories serve artifacts by raw path and never key on `version`,
/// so a path with no package coordinate can keep a NULL version. Every
/// other (format-native) repository runs a finalizer/index generator that keys
/// on `version`; a NULL there silently drops the artifact (#1975 / #1846).
fn format_repo_requires_version(format: &crate::models::repository::RepositoryFormat) -> bool {
    !matches!(format, crate::models::repository::RepositoryFormat::Generic)
}

/// Derive a version segment from an artifact path laid out as
/// `<product>/<version>/<filename>` (the shape the format-native paths build,
/// e.g. incus `build_artifact_path`). Returns the middle segment when the path
/// has at least three non-empty components, otherwise `None`.
fn version_from_artifact_path(path: &str) -> Option<&str> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() >= 3 {
        // second-to-last segment is the version in `<product>/<version>/<file>`
        segments.get(segments.len() - 2).copied()
    } else {
        None
    }
}

/// Resolve the `version` to persist for a completed chunked upload, accounting
/// for the target repository format (#1975, stopgap for #1846).
///
/// * Generic repositories use the resolved session version (possibly `None`).
/// * Format repositories must not persist a NULL/empty version (their index
///   generators drop such rows). Prefer the explicit create-session version;
///   otherwise derive it from the `<product>/<version>/<filename>` path layout;
///   as a last resort fall back to the upload checksum prefix so the artifact is
///   still retrievable with stable, non-null coordinates instead of being
///   silently dropped.
fn completed_format_artifact_version(
    session: &upload_service::UploadSession,
    format: &crate::models::repository::RepositoryFormat,
) -> Option<String> {
    if let Some(explicit) = completed_artifact_version(session) {
        return Some(explicit.to_string());
    }
    if !format_repo_requires_version(format) {
        return None;
    }
    if let Some(derived) = version_from_artifact_path(&session.artifact_path) {
        return Some(derived.to_string());
    }
    // Deterministic, non-empty fallback so the row is never dropped.
    let checksum = &session.checksum_sha256;
    let suffix = &checksum[..12.min(checksum.len())];
    Some(format!("sha256-{}", suffix))
}

fn replicated_maven_artifact_metadata(
    session: &upload_service::UploadSession,
) -> Option<&serde_json::Value> {
    match session.artifact_metadata_format.as_deref() {
        Some(format) if format.eq_ignore_ascii_case("maven") => session.artifact_metadata.as_ref(),
        _ => None,
    }
}

fn maven_package_name_from_metadata(metadata: &serde_json::Value) -> Option<String> {
    let group_id = metadata.get("groupId")?.as_str()?.trim();
    let artifact_id = metadata.get("artifactId")?.as_str()?.trim();
    if group_id.is_empty() || artifact_id.is_empty() {
        return None;
    }
    Some(format!("{group_id}:{artifact_id}"))
}

fn replicated_maven_artifact_is_pom(session: &upload_service::UploadSession) -> bool {
    let metadata_extension_is_pom = replicated_maven_artifact_metadata(session)
        .and_then(|metadata| metadata.get("extension"))
        .and_then(|extension| extension.as_str())
        .map(|extension| extension.eq_ignore_ascii_case("pom"))
        .unwrap_or(false);

    metadata_extension_is_pom || session.artifact_path.ends_with(".pom")
}

fn maven_package_metadata_from_artifact_metadata(
    session: &upload_service::UploadSession,
) -> Option<serde_json::Value> {
    if !replicated_maven_artifact_is_pom(session) {
        return None;
    }

    let metadata = replicated_maven_artifact_metadata(session)?;
    let group_id = metadata.get("groupId")?.as_str()?.trim();
    let artifact_id = metadata.get("artifactId")?.as_str()?.trim();
    if group_id.is_empty() || artifact_id.is_empty() {
        return None;
    }

    let mut catalog = serde_json::json!({
        "format": "maven",
        "groupId": group_id,
        "artifactId": artifact_id,
    });

    for key in ["name", "description", "url", "dependencies"] {
        if let Some(value) = metadata.get(key) {
            catalog[key] = value.clone();
        }
    }

    Some(catalog)
}

fn completed_package_catalog_entry(
    session: &upload_service::UploadSession,
    format: &crate::models::repository::RepositoryFormat,
) -> Option<(String, String)> {
    use crate::models::repository::RepositoryFormat;
    // #4889: the protobuf `_labels` index is a generated pointer, not a
    // publishable version. The source never registers it in `packages`; do not
    // create a bogus `_labels` package row when a peer replicates it.
    if matches!(format, RepositoryFormat::Protobuf) && session.artifact_path.ends_with("/_labels") {
        return None;
    }
    // #2723: Maven/Gradle grouped listings key the catalog `packages` row on
    // `groupId:artifactId`. Prefer the replicated POM metadata's coordinates;
    // otherwise, for a Maven/Gradle repo, derive the grouped name from the
    // artifact path so a generically-pushed asset joins the same component
    // instead of landing under a bare artifactId/filename.
    //
    // #3064: for Maven/Gradle repos the catalog `package_versions.version`
    // must come from the same GAV coordinates as the name — the replicated POM
    // metadata's version when present, else the version segment of the
    // artifact path. Requiring an explicit create-session version dropped
    // chunked Maven uploads that carry their coordinates only in the path.
    let metadata = replicated_maven_artifact_metadata(session);
    let maven_layout = matches!(format, RepositoryFormat::Maven | RepositoryFormat::Gradle);
    // #6271: without replicated POM metadata the path is the only coordinate,
    // and a file outside the GAV layout is not a package
    if maven_layout && metadata.is_none() {
        return crate::services::package_service::maven_catalog_coordinates(&session.artifact_path)
            .map(|(name, version, _)| (name, version));
    }
    let version = if maven_layout {
        metadata
            .and_then(|m| m.get("version"))
            .and_then(serde_json::Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .or_else(|| {
                crate::formats::maven::MavenHandler::parse_coordinates(&session.artifact_path)
                    .ok()
                    .map(|coords| coords.version)
            })
            .or_else(|| completed_artifact_version(session).map(str::to_string))
    } else {
        completed_artifact_version(session).map(str::to_string)
    }?;
    let name = metadata
        .and_then(maven_package_name_from_metadata)
        .or_else(|| maven_grouped_name_for_format(session, format))
        .unwrap_or_else(|| completed_artifact_name(session).to_string());
    Some((name, version))
}

/// Derive the grouped `groupId:artifactId` catalog name from the completed
/// upload's path for Maven/Gradle repositories (#2723). Returns `None` for
/// other formats or when the path is not a parseable Maven GAV layout, leaving
/// the caller's bare-name fallback in place.
fn maven_grouped_name_for_format(
    session: &upload_service::UploadSession,
    format: &crate::models::repository::RepositoryFormat,
) -> Option<String> {
    use crate::models::repository::RepositoryFormat;
    if !matches!(format, RepositoryFormat::Maven | RepositoryFormat::Gradle) {
        return None;
    }
    match crate::formats::maven::MavenHandler::parse_coordinates(&session.artifact_path) {
        Ok(coords) => Some(format!("{}:{}", coords.group_id, coords.artifact_id)),
        Err(_) => None,
    }
}

/// Drop the caller-supplied replication fields (artifact metadata and its
/// properties, package description and metadata) from `session` unless the
/// commit is a trusted peer replication (#5455). Every later read of those
/// fields in the commit (the metadata document, the rpm repodata and pacman
/// file-list subsets, the catalog entry) then sees only what a trusted peer
/// sent.
fn without_untrusted_replication_metadata(
    mut session: upload_service::UploadSession,
    replication_trusted: bool,
) -> upload_service::UploadSession {
    if !replication_trusted {
        session.artifact_metadata_format = None;
        session.artifact_metadata = None;
        session.artifact_metadata_properties = None;
        session.package_description = None;
        session.package_metadata = None;
        session.indexed_at = None;
    }
    session
}

fn completed_package_description(session: &upload_service::UploadSession) -> Option<&str> {
    session.package_description.as_deref().or_else(|| {
        if !replicated_maven_artifact_is_pom(session) {
            return None;
        }
        replicated_maven_artifact_metadata(session)?
            .get("description")?
            .as_str()
    })
}

fn completed_package_metadata(
    session: &upload_service::UploadSession,
) -> Option<serde_json::Value> {
    session
        .package_metadata
        .clone()
        .or_else(|| maven_package_metadata_from_artifact_metadata(session))
}

/// Resolve the storage backend a session's chunks are staged in: the
/// repository's own backend, which every replica resolves identically (#3918).
async fn staging_storage(
    state: &SharedState,
    repository_id: Uuid,
) -> Result<std::sync::Arc<dyn crate::storage::StorageBackend>, Response> {
    let repo = RepositoryService::new(state.db.clone())
        .get_by_id(repository_id)
        .await
        .map_err(|e| map_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| map_err(StatusCode::INTERNAL_SERVER_ERROR, e))
}

/// Delete a session's staged chunks now, best-effort (#3922). A failure is
/// logged and left to the hourly reaper, which retries every terminal session
/// whose `staging_purged_at` is still unset.
async fn purge_session_staging_best_effort(
    state: &SharedState,
    session_id: Uuid,
    repository_id: Uuid,
    total_chunks: i32,
) {
    let result = match staging_storage(state, repository_id).await {
        Ok(storage) => {
            UploadService::purge_staged_chunks(
                &state.db,
                storage.as_ref(),
                session_id,
                total_chunks,
            )
            .await
        }
        Err(_) => Err(UploadError::Storage(
            "could not resolve the repository's storage backend".into(),
        )),
    };
    if let Err(e) = result {
        tracing::warn!(
            session = %session_id,
            error = %e,
            "failed to purge staged upload chunks; the upload reaper will retry"
        );
    }
}

/// After an unsuccessful completion: purge the staged chunks if the session
/// ended `failed` (terminal). A session released back to `in_progress` keeps
/// its chunks so the client can retry the completion.
async fn reclaim_failed_session_staging(state: &SharedState, session_id: Uuid) {
    let row = sqlx::query_as::<_, (Uuid, i32)>(
        "SELECT repository_id, total_chunks FROM upload_sessions \
         WHERE id = $1 AND status = 'failed' \
           AND staged_in_storage AND staging_purged_at IS NULL",
    )
    .bind(session_id)
    .fetch_optional(&state.db)
    .await;
    if let Ok(Some((repository_id, total_chunks))) = row {
        purge_session_staging_best_effort(state, session_id, repository_id, total_chunks).await;
    }
}

async fn cleanup_completed_upload_session(db: &sqlx::PgPool, session_id: Uuid) {
    // A row whose staged chunks were not purged is kept: it is the reaper's
    // only record of those objects (#3922).
    match sqlx::query(
        "DELETE FROM upload_sessions WHERE id = $1 AND status = 'completed' \
         AND (NOT staged_in_storage OR staging_purged_at IS NOT NULL)",
    )
    .bind(session_id)
    .execute(db)
    .await
    {
        Ok(result) if result.rows_affected() == 0 => {
            tracing::warn!(
                %session_id,
                "Completed upload session cleanup did not remove a row"
            );
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                %session_id,
                error = %e,
                "Failed to clean up completed upload session"
            );
        }
    }
}

async fn cleanup_stale_replication_upload_sessions(
    state: &SharedState,
    repository_id: Uuid,
    artifact_path: &str,
) {
    let stale = match sqlx::query_as::<_, (Uuid, String, bool, bool, i32)>(
        r#"
        DELETE FROM upload_sessions
        WHERE repository_id = $1
          AND artifact_path = $2
          AND is_replication = true
        RETURNING id, temp_file_path, staged_in_storage,
                  staging_purged_at IS NULL, total_chunks
        "#,
    )
    .bind(repository_id)
    .bind(artifact_path)
    .fetch_all(&state.db)
    .await
    {
        Ok(stale) => stale,
        Err(e) => {
            tracing::warn!(
                %repository_id,
                artifact_path = %artifact_path,
                error = %e,
                "Failed to clean up stale replication upload sessions"
            );
            return;
        }
    };

    for (session_id, temp_file_path, staged, unpurged, total_chunks) in &stale {
        if !staged {
            let _ = tokio::fs::remove_file(temp_file_path).await;
        } else if *unpurged {
            // The row is gone, so the reaper can no longer find these chunks:
            // delete them now (#3922).
            if let Ok(storage) = staging_storage(state, repository_id).await {
                let _ = UploadService::purge_staged_chunks(
                    &state.db,
                    storage.as_ref(),
                    *session_id,
                    *total_chunks,
                )
                .await;
            }
        }
        tracing::info!(
            %session_id,
            %repository_id,
            artifact_path = %artifact_path,
            "Removed stale replication upload session before retry"
        );
    }
}

struct ReplicationSessionMetadata<'a> {
    artifact_metadata_format: Option<&'a str>,
    artifact_metadata: Option<&'a serde_json::Value>,
    artifact_metadata_properties: Option<&'a serde_json::Value>,
    package_description: Option<&'a str>,
    package_metadata: Option<&'a serde_json::Value>,
    indexed_at: Option<chrono::DateTime<chrono::Utc>>,
}

fn replication_session_metadata_from_request(
    trusted_replication: bool,
    req: &CreateSessionRequest,
) -> ReplicationSessionMetadata<'_> {
    if !trusted_replication {
        return ReplicationSessionMetadata {
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            indexed_at: None,
        };
    }

    ReplicationSessionMetadata {
        artifact_metadata_format: req.artifact_metadata_format.as_deref(),
        artifact_metadata: req.artifact_metadata.as_ref(),
        artifact_metadata_properties: req.artifact_metadata_properties.as_ref(),
        package_description: req.package_description.as_deref(),
        package_metadata: req.package_metadata.as_ref(),
        indexed_at: req.indexed_at,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[allow(clippy::io_other_error, clippy::unnecessary_literal_unwrap)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// Observable backend for chunked-completion tests. It overrides
    /// `put_file` so the regression asserts the handler-level write decision,
    /// not an incidental `put_stream` fallback implementation detail.
    #[derive(Default)]
    struct CompleteRecordingStorage {
        objects: Mutex<HashMap<String, Bytes>>,
        put_file_calls: AtomicUsize,
        put_stream_calls: AtomicUsize,
        copy_calls: AtomicUsize,
        fail_exists: AtomicBool,
        fail_put_file: AtomicBool,
        exists_may_match_fallback_key: AtomicBool,
        streamed_assembly: AtomicBool,
        fail_copy: AtomicBool,
    }

    impl CompleteRecordingStorage {
        fn put_file_calls(&self) -> usize {
            self.put_file_calls.load(Ordering::SeqCst)
        }

        fn put_stream_calls(&self) -> usize {
            self.put_stream_calls.load(Ordering::SeqCst)
        }

        fn copy_calls(&self) -> usize {
            self.copy_calls.load(Ordering::SeqCst)
        }

        fn content(&self, key: &str) -> Option<Bytes> {
            self.objects.lock().unwrap().get(key).cloned()
        }

        fn contains(&self, key: &str) -> bool {
            self.objects.lock().unwrap().contains_key(key)
        }

        fn set_fail_exists(&self, fail: bool) {
            self.fail_exists.store(fail, Ordering::SeqCst);
        }

        fn set_fail_put_file(&self, fail: bool) {
            self.fail_put_file.store(fail, Ordering::SeqCst);
        }

        fn set_exists_may_match_fallback_key(&self, fallback: bool) {
            self.exists_may_match_fallback_key
                .store(fallback, Ordering::SeqCst);
        }

        /// Advertise native streaming assembly, as S3/GCS/Azure do. Off by
        /// default so the filesystem-shaped completion tests keep exercising
        /// the local assembly path.
        fn set_streamed_assembly(&self, streamed: bool) {
            self.streamed_assembly.store(streamed, Ordering::SeqCst);
        }

        fn set_fail_copy(&self, fail: bool) {
            self.fail_copy.store(fail, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl crate::storage::StorageBackend for CompleteRecordingStorage {
        async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_string(), content);
            Ok(())
        }

        async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| crate::error::AppError::NotFound(format!("missing key: {key}")))
        }

        async fn exists(&self, key: &str) -> crate::error::Result<bool> {
            if self.fail_exists.load(Ordering::SeqCst) {
                return Err(crate::error::AppError::Storage(format!(
                    "forced exists failure: {key}"
                )));
            }
            Ok(self.objects.lock().unwrap().contains_key(key))
        }

        async fn delete(&self, key: &str) -> crate::error::Result<()> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }

        async fn put_file(&self, key: &str, path: &std::path::Path) -> crate::error::Result<()> {
            self.put_file_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_put_file.load(Ordering::SeqCst) {
                return Err(crate::error::AppError::Storage(format!(
                    "forced put_file failure: {key}"
                )));
            }
            self.put(key, Bytes::from(tokio::fs::read(path).await?))
                .await
        }

        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            self.put_stream_calls.fetch_add(1, Ordering::SeqCst);
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }

        async fn copy(&self, source: &str, dest: &str) -> crate::error::Result<()> {
            self.copy_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_copy.load(Ordering::SeqCst) {
                return Err(crate::error::AppError::Storage(
                    "injected copy failure".to_string(),
                ));
            }
            let content = self.get(source).await?;
            self.put(dest, content).await
        }

        fn supports_streamed_assembly(&self) -> bool {
            self.streamed_assembly.load(Ordering::SeqCst)
        }

        fn exists_may_match_fallback_key(&self) -> bool {
            self.exists_may_match_fallback_key.load(Ordering::SeqCst)
        }
    }

    /// Cross-tenant authz guard (xtenant-write-authz-systemic). `create_session`
    /// must enforce the tenant/token gate `require_repo_write_access` (visibility
    /// plus role-assignment membership plus the #504 token scope) in addition to
    /// the deny-by-default `require_repo_action` (#2603 G1) action choke-point,
    /// so a non-member non-admin can never open a session against another
    /// tenant's repository regardless of fine-grained rule existence. String-grep
    /// because the handler needs a real DB to run.
    #[test]
    fn test_create_session_enforces_tenant_gate() {
        let source = include_str!("upload.rs");
        let start = source
            .find("async fn create_session(")
            .expect("create_session not found");
        let rest = &source[start..];
        let end = rest.find("\nasync fn ").unwrap_or(rest.len());
        assert!(
            rest[..end].contains("require_repo_write_access("),
            "create_session must call require_repo_write_access independent of \
             fine-grained rule existence (xtenant)"
        );
    }

    // -----------------------------------------------------------------------
    // RPM header metadata extraction on generic completion (#2588)
    // -----------------------------------------------------------------------

    #[test]
    fn rpm_header_metadata_eligible_only_for_rpm_repo_and_rpm_path() {
        use crate::models::repository::RepositoryFormat;
        // .rpm in an rpm repo: eligible (nested paths included).
        assert!(rpm_header_metadata_eligible(
            &RepositoryFormat::Rpm,
            "hello-1.0-1.x86_64.rpm"
        ));
        assert!(rpm_header_metadata_eligible(
            &RepositoryFormat::Rpm,
            "nested/dir/hello-1.0-1.x86_64.rpm"
        ));
        // Companion objects in an rpm repo: not eligible.
        assert!(!rpm_header_metadata_eligible(
            &RepositoryFormat::Rpm,
            "CHECKSUMS.sha256"
        ));
        assert!(!rpm_header_metadata_eligible(
            &RepositoryFormat::Rpm,
            "hello-1.0-1.x86_64.drpm"
        ));
        // .rpm pushed into a non-rpm repo: not eligible.
        assert!(!rpm_header_metadata_eligible(
            &RepositoryFormat::Generic,
            "hello-1.0-1.x86_64.rpm"
        ));
    }

    #[tokio::test]
    async fn read_file_prefix_caps_at_limit() {
        let dir = std::env::temp_dir().join(format!("ak2588-prefix-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blob.bin");
        std::fs::write(&path, [7u8; 64]).unwrap();

        // Whole file when under the limit.
        let all = read_file_prefix(&path, 1024).await.unwrap();
        assert_eq!(all.len(), 64);
        // Bounded read when over the limit.
        let capped = read_file_prefix(&path, 16).await.unwrap();
        assert_eq!(capped, vec![7u8; 16]);
        // Missing file surfaces the io error (callers treat it as "no metadata").
        assert!(read_file_prefix(&dir.join("missing"), 16).await.is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // Token action-scope ceiling on the chunked-upload verbs (GHSA-5f2q).
    //
    // The chunked-upload router runs under auth_middleware only, so the token's
    // action-scope (`scopes`) was never enforced on these write verbs — a
    // read-scoped token whose OWNER holds repo RBAC write could push artifacts
    // via /uploads/*, sidestepping the token's action ceiling. Each verb must
    // call `require_scope` with the same scope its direct-path twin uses:
    //   create_session / upload_chunk / complete -> "write:artifacts"
    //   cancel                                    -> "delete"
    // The handlers need a real DB to execute, so these are string-grep gates
    // (mirroring `test_create_session_enforces_tenant_gate`), plus a behavioral
    // unit test of the underlying scope decision below.
    // -----------------------------------------------------------------------

    /// Return the source of a single `async fn <name>(...)` body from this file.
    fn handler_body(name: &str) -> &'static str {
        let source = include_str!("upload.rs");
        let needle = format!("async fn {}(", name);
        let start = source
            .find(&needle)
            .unwrap_or_else(|| panic!("{} not found", name));
        let rest = &source[start..];
        let end = rest.find("\nasync fn ").unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn create_session_requires_write_scope() {
        assert!(
            handler_body("create_session").contains("require_scope(\"write:artifacts\")"),
            "create_session must enforce the token `write:artifacts` action-scope (GHSA-5f2q, #2989)"
        );
    }

    #[test]
    fn upload_chunk_requires_write_scope() {
        assert!(
            handler_body("upload_chunk").contains("require_scope(\"write:artifacts\")"),
            "upload_chunk must enforce the token `write:artifacts` action-scope (GHSA-5f2q, #2989)"
        );
    }

    #[test]
    fn complete_requires_write_scope() {
        assert!(
            handler_body("complete").contains("require_scope(\"write:artifacts\")"),
            "complete must enforce the token `write:artifacts` action-scope (GHSA-5f2q, #2989)"
        );
    }

    #[test]
    fn cancel_requires_delete_scope() {
        assert!(
            handler_body("cancel").contains("require_scope(\"delete:artifacts\")"),
            "cancel must enforce the mintable `delete:artifacts` action-scope (GHSA-5f2q, #3831)"
        );
    }

    /// Behavioral contract of the gate the handlers now call: a read-scoped
    /// token is denied `write`/`delete` (the exploit path -> 403), while a
    /// write-scoped token is allowed `write` (legit path unchanged). This is the
    /// exact decision `require_scope` returns; `AppError::Authorization` maps to
    /// HTTP 403.
    fn auth_with_scopes(scopes: Vec<&str>) -> AuthExtension {
        AuthExtension {
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@example.test".to_string(),
            is_admin: false,
            is_api_token: true,
            is_service_account: false,
            scopes: Some(scopes.into_iter().map(String::from).collect()),
            allowed_repo_ids: crate::models::access_scope::AccessScope::from(None::<Vec<Uuid>>),
            iat_ms: None,
        }
    }

    #[test]
    fn read_scoped_token_denied_upload_write_and_delete() {
        // Read-scoped token (its owner may hold repo write) -> the upload verbs'
        // scope gate denies both write and delete -> 403.
        for read in [
            auth_with_scopes(vec!["read"]),
            auth_with_scopes(vec!["read:artifacts"]),
        ] {
            assert!(
                read.require_scope("write:artifacts").is_err(),
                "read-scoped token must be denied the upload write scope"
            );
            assert!(
                read.require_scope("delete").is_err(),
                "read-scoped token must be denied the cancel delete scope"
            );
        }
    }

    #[test]
    fn artifact_delete_scoped_token_allowed_cancel() {
        // #3831: bare `delete` is not mintable, so the cancel gate must name
        // the colon-form scope a token can actually carry.
        let deleter = auth_with_scopes(vec!["delete:artifacts"]);
        assert!(
            deleter.require_scope("delete:artifacts").is_ok(),
            "delete:artifacts token must be able to cancel its own upload session"
        );
        // ...without gaining the bare `delete` parent, which stays
        // un-satisfiable by any colon-form scope.
        assert!(
            deleter.require_scope("delete").is_err(),
            "delete:artifacts token must not satisfy the bare delete scope"
        );
    }

    #[test]
    fn write_scoped_token_allowed_upload_write() {
        // Global bare `write` still covers the artifact-specific requirement
        // via the parent rule (#2989) -> the write verbs remain 2xx.
        let write = auth_with_scopes(vec!["write"]);
        assert!(
            write.require_scope("write:artifacts").is_ok(),
            "bare write-scoped token must retain upload access (no regression)"
        );
    }

    #[test]
    fn artifact_write_scoped_token_allowed_upload_write() {
        // #2989: a repo-scoped token minted with the colon-form
        // `write:artifacts` must pass the upload verbs' scope gate...
        let write = auth_with_scopes(vec!["write:artifacts"]);
        assert!(
            write.require_scope("write:artifacts").is_ok(),
            "write:artifacts token must be able to upload"
        );
        // ...without gaining the bare `write` used by non-artifact
        // (settings-class) handlers.
        assert!(
            write.require_scope("write").is_err(),
            "write:artifacts token must not satisfy the bare write scope"
        );
    }

    // -----------------------------------------------------------------------
    // Repository write authorization for the chunked-upload path is now the
    // single canonical `require_repo_action` -> `check_repository_action`
    // choke-point (#2603 G1). Its per-action decision is unit-tested with a DB
    // in `services::permission_service`, and the handler wiring is covered by
    // the DB-backed `create_session_*` tests below.
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // reject_session_if_promotion_only (#817 parity with direct upload path)
    // -----------------------------------------------------------------------

    #[test]
    fn test_promotion_only_session_blocks_non_admin() {
        // Non-admin opening a session against a promotion_only repo is rejected
        // with 403, mirroring the direct upload path. This is the re-attack:
        // a promotion_only release repo with NO permission rules must still be
        // blocked, independent of the RBAC permission-rule check.
        let rejection = reject_session_if_promotion_only(true, false)
            .expect("non-admin direct upload session to promotion_only repo must be rejected");
        assert_eq!(rejection.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_promotion_only_session_blocks_admin_too() {
        // Admins are no longer exempt: an upload-session create against a
        // promotion_only repo is rejected (403) regardless of admin status.
        let rejection = reject_session_if_promotion_only(true, true)
            .expect("admin direct upload session to promotion_only repo must be rejected");
        assert_eq!(rejection.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_promotion_only_session_normal_repo_allowed() {
        // A normal (non-promotion_only) repo is never blocked here -> no
        // regression for legitimate uploads by either non-admins or admins.
        assert!(reject_session_if_promotion_only(false, false).is_none());
        assert!(reject_session_if_promotion_only(false, true).is_none());
    }

    #[test]
    fn test_artifact_name_from_path() {
        assert_eq!(artifact_name_from_path("images/vm.ova"), "vm.ova");
        assert_eq!(artifact_name_from_path("vm.ova"), "vm.ova");
        assert_eq!(artifact_name_from_path("a/b/c/file.tar.gz"), "file.tar.gz");
    }

    #[test]
    fn test_artifact_name_from_path_empty() {
        assert_eq!(artifact_name_from_path(""), "");
    }

    #[test]
    fn test_artifact_name_from_path_trailing_slash() {
        // rsplit('/').next() on "dir/" gives ""
        assert_eq!(artifact_name_from_path("dir/"), "");
    }

    #[test]
    fn test_artifact_name_from_path_no_slash() {
        assert_eq!(artifact_name_from_path("standalone.bin"), "standalone.bin");
    }

    #[test]
    fn test_artifact_name_from_path_deeply_nested() {
        assert_eq!(
            artifact_name_from_path("a/b/c/d/e/f/artifact.tar.gz"),
            "artifact.tar.gz"
        );
    }

    #[test]
    fn test_artifact_name_from_path_with_dots() {
        assert_eq!(
            artifact_name_from_path("releases/v1.2.3/app-1.2.3.jar"),
            "app-1.2.3.jar"
        );
    }

    #[test]
    fn test_artifact_name_from_path_unicode() {
        assert_eq!(
            artifact_name_from_path("packages/build-2024.pkg"),
            "build-2024.pkg"
        );
    }

    fn test_upload_session(
        path: &str,
        name: Option<&str>,
        version: Option<&str>,
    ) -> upload_service::UploadSession {
        upload_service::UploadSession {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            repository_id: Uuid::nil(),
            repository_key: "repo".to_string(),
            artifact_path: path.to_string(),
            artifact_name: name.map(str::to_string),
            artifact_version: version.map(str::to_string),
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            is_replication: false,
            indexed_at: None,
            content_type: "application/octet-stream".to_string(),
            total_size: 1,
            chunk_size: 1_048_576,
            total_chunks: 1,
            completed_chunks: 1,
            bytes_received: 1,
            checksum_sha256: "deadbeef".to_string(),
            temp_file_path: "/tmp/upload-session".to_string(),
            status: "completed".to_string(),
            error_message: None,
            state_token: None,
            committing_expires_at: None,
            staged_in_storage: true,
            staging_purged_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn test_completed_artifact_metadata_prefers_session_metadata() {
        let session = test_upload_session(
            "name-check/20260603T072902Z/large-160m.bin",
            Some("name-check"),
            Some("20260603T072902Z"),
        );

        assert_eq!(completed_artifact_name(&session), "name-check");
        assert_eq!(
            completed_artifact_version(&session),
            Some("20260603T072902Z")
        );
    }

    #[test]
    fn test_completed_artifact_metadata_falls_back_to_path_basename() {
        let session = test_upload_session("name-check/large-160m.bin", None, None);

        assert_eq!(completed_artifact_name(&session), "large-160m.bin");
        assert_eq!(completed_artifact_version(&session), None);
    }

    #[test]
    fn test_completed_package_catalog_entry_uses_session_metadata() {
        let session = test_upload_session(
            "large-check/20260603T082854Z/large-160m.bin",
            Some("large-check"),
            Some("20260603T082854Z"),
        );

        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Generic),
            Some(("large-check".to_string(), "20260603T082854Z".to_string()))
        );
    }

    #[test]
    fn test_completed_package_catalog_entry_derives_grouped_name_for_maven_repo() {
        // #2723: a generically-pushed Maven asset (no replicated POM metadata)
        // must still land under the grouped `groupId:artifactId` catalog name
        // derived from its GAV path, not the bare artifactId/filename.
        let session = test_upload_session(
            "org/example/ak/maven/ak-core/1.0.0/ak-core-1.0.0.jar",
            None,
            Some("1.0.0"),
        );

        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Maven),
            Some((
                "org.example.ak.maven:ak-core".to_string(),
                "1.0.0".to_string()
            ))
        );
        // A non-Maven native repo keeps the bare artifact name.
        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Incus),
            Some(("ak-core-1.0.0.jar".to_string(), "1.0.0".to_string()))
        );
    }

    #[test]
    fn test_completed_package_catalog_entry_derives_version_from_gav_path() {
        // #3064: a chunked Maven upload without an explicit create-session
        // version must still produce a catalog row — name AND version come
        // from the GAV path.
        let session = test_upload_session("com/example/demo/app/1.2.3/app-1.2.3.jar", None, None);

        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Maven),
            Some(("com.example.demo:app".to_string(), "1.2.3".to_string()))
        );
    }

    #[test]
    fn test_completed_package_catalog_entry_skips_non_gav_maven_files_6271() {
        for path in [
            "com/myDomain/notes.txt",
            "com/acme/widget/1.2.3/_remote.repositories",
        ] {
            let session = test_upload_session(path, Some("com"), Some("myDomain"));
            assert_eq!(
                completed_package_catalog_entry(&session, &RepositoryFormat::Maven),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn test_completed_package_catalog_entry_path_version_beats_explicit_for_maven() {
        // #3064: for Maven/Gradle repos the GAV path is the authoritative
        // coordinate; an explicit create-session version that disagrees with
        // the path must not split the component across two version rows.
        let session = test_upload_session(
            "com/example/demo/app/1.2.3/app-1.2.3.jar",
            Some("app"),
            Some("example"),
        );

        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Maven),
            Some(("com.example.demo:app".to_string(), "1.2.3".to_string()))
        );
        // Non-Maven formats keep the explicit version as-is.
        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Generic),
            Some(("app".to_string(), "example".to_string()))
        );
    }

    #[test]
    fn test_completed_package_catalog_entry_uses_replicated_maven_metadata() {
        let mut session = test_upload_session(
            "org/example/ak/maven/ak-core/1.0.0/ak-core-1.0.0.pom",
            Some("ak-core"),
            Some("1.0.0"),
        );
        session.artifact_metadata_format = Some("maven".to_string());
        session.artifact_metadata = Some(serde_json::json!({
            "format": "maven",
            "groupId": "org.example.ak.maven",
            "artifactId": "ak-core",
            "version": "1.0.0",
            "extension": "pom",
            "description": "Replicated Maven package",
            "dependencies": [
                {"groupId": "com.example", "artifactId": "dep", "version": "2.0.0"}
            ]
        }));

        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Maven),
            Some((
                "org.example.ak.maven:ak-core".to_string(),
                "1.0.0".to_string()
            ))
        );
        assert_eq!(
            completed_package_description(&session),
            Some("Replicated Maven package")
        );
        let metadata = completed_package_metadata(&session).expect("maven package metadata");
        assert_eq!(metadata["format"], "maven");
        assert_eq!(metadata["groupId"], "org.example.ak.maven");
        assert_eq!(metadata["artifactId"], "ak-core");
        assert_eq!(metadata["description"], "Replicated Maven package");
        assert_eq!(metadata["dependencies"][0]["artifactId"], "dep");
    }

    #[test]
    fn test_completed_package_metadata_does_not_synthesize_for_replicated_maven_jar() {
        let mut session = test_upload_session(
            "org/example/ak/maven/ak-core/1.0.0/ak-core-1.0.0.jar",
            Some("ak-core"),
            Some("1.0.0"),
        );
        session.artifact_metadata_format = Some("maven".to_string());
        session.artifact_metadata = Some(serde_json::json!({
            "format": "maven",
            "groupId": "org.example.ak.maven",
            "artifactId": "ak-core",
            "version": "1.0.0",
            "extension": "jar"
        }));

        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Maven),
            Some((
                "org.example.ak.maven:ak-core".to_string(),
                "1.0.0".to_string()
            ))
        );
        assert_eq!(completed_package_description(&session), None);
        assert_eq!(completed_package_metadata(&session), None);
    }

    #[test]
    fn test_completed_package_catalog_entry_skips_unversioned_upload() {
        let session = test_upload_session("large-check/large-160m.bin", None, None);

        assert_eq!(
            completed_package_catalog_entry(&session, &RepositoryFormat::Generic),
            None
        );
    }

    // -----------------------------------------------------------------------
    // completed_format_artifact_version (#1975 stopgap for #1846)
    // -----------------------------------------------------------------------

    use crate::models::repository::RepositoryFormat;

    #[test]
    fn test_version_from_artifact_path_three_segments() {
        assert_eq!(
            version_from_artifact_path("ubuntu/20240215/disk.qcow2"),
            Some("20240215")
        );
        assert_eq!(version_from_artifact_path("p/v/a/b/file.bin"), Some("b"));
    }

    #[test]
    fn test_version_from_artifact_path_too_short() {
        assert_eq!(version_from_artifact_path("file.bin"), None);
        assert_eq!(version_from_artifact_path("dir/file.bin"), None);
        assert_eq!(version_from_artifact_path(""), None);
    }

    #[test]
    fn test_format_repo_requires_version() {
        assert!(!format_repo_requires_version(&RepositoryFormat::Generic));
        assert!(format_repo_requires_version(&RepositoryFormat::Incus));
        assert!(format_repo_requires_version(&RepositoryFormat::Debian));
    }

    #[test]
    fn test_completed_format_version_generic_keeps_none() {
        // A shallow generic path has no version to register.
        let session = test_upload_session("images/vm.ova", None, None);
        assert_eq!(
            completed_format_artifact_version(&session, &RepositoryFormat::Generic),
            None
        );
    }

    #[test]
    fn test_completed_format_version_prefers_explicit() {
        // An explicit create-session version wins for every format.
        let session = test_upload_session("ubuntu/20240215/disk.qcow2", None, Some("2026.06.03"));
        assert_eq!(
            completed_format_artifact_version(&session, &RepositoryFormat::Incus),
            Some("2026.06.03".to_string())
        );
        assert_eq!(
            completed_format_artifact_version(&session, &RepositoryFormat::Generic),
            Some("2026.06.03".to_string())
        );
    }

    #[test]
    fn test_completed_format_version_derives_from_path() {
        // Format repo, no explicit version: derive from <product>/<version>/<file>.
        let session = test_upload_session("ubuntu/20240215/disk.qcow2", None, None);
        assert_eq!(
            completed_format_artifact_version(&session, &RepositoryFormat::Incus),
            Some("20240215".to_string())
        );
    }

    #[test]
    fn test_completed_format_version_falls_back_to_checksum() {
        // Format repo, no explicit version and path too shallow to derive one:
        // fall back to a deterministic non-null version so the row is not dropped.
        let mut session = test_upload_session("flat.bin", None, None);
        session.checksum_sha256 = "abcdef0123456789".to_string();
        assert_eq!(
            completed_format_artifact_version(&session, &RepositoryFormat::Incus),
            Some("sha256-abcdef012345".to_string())
        );
    }

    fn request_with_replication_metadata() -> CreateSessionRequest {
        CreateSessionRequest {
            repository_key: "repo".to_string(),
            artifact_path: "pool/main/a/app/app_1_amd64.deb".to_string(),
            artifact_name: Some("app".to_string()),
            artifact_version: Some("1".to_string()),
            artifact_metadata_format: Some("debian".to_string()),
            artifact_metadata: Some(serde_json::json!({
                "format": "debian",
                "architecture": "amd64"
            })),
            artifact_metadata_properties: Some(serde_json::json!({"source": "peer"})),
            package_description: Some("replicated Debian package".to_string()),
            package_metadata: Some(serde_json::json!({
                "format": "debian",
                "component": "main"
            })),
            total_size: 1024,
            checksum_sha256: "deadbeef".to_string(),
            chunk_size: None,
            content_type: None,
            skip_if_present: false,
            indexed_at: None,
        }
    }

    #[test]
    fn test_replication_session_metadata_keeps_fields_for_peer_request() {
        let req = request_with_replication_metadata();

        let metadata = replication_session_metadata_from_request(true, &req);

        assert_eq!(metadata.artifact_metadata_format, Some("debian"));
        assert_eq!(
            metadata.artifact_metadata.unwrap()["architecture"],
            serde_json::json!("amd64")
        );
        assert_eq!(
            metadata.artifact_metadata_properties.unwrap()["source"],
            serde_json::json!("peer")
        );
        assert_eq!(
            metadata.package_description,
            Some("replicated Debian package")
        );
        assert_eq!(
            metadata.package_metadata.unwrap()["component"],
            serde_json::json!("main")
        );
    }

    #[test]
    fn test_replication_session_metadata_drops_fields_without_peer_marker() {
        let req = request_with_replication_metadata();

        let metadata = replication_session_metadata_from_request(false, &req);

        assert!(metadata.artifact_metadata_format.is_none());
        assert!(metadata.artifact_metadata.is_none());
        assert!(metadata.artifact_metadata_properties.is_none());
        assert!(metadata.package_description.is_none());
        assert!(metadata.package_metadata.is_none());
    }

    // -----------------------------------------------------------------------
    // CreateSessionRequest deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_session_request_deserialize_full() {
        let json = r#"{
            "repository_key": "my-repo",
            "artifact_path": "images/vm.ova",
            "artifact_name": "vm-image",
            "artifact_version": "2026.06.03",
            "artifact_metadata_format": "debian",
            "artifact_metadata": {"format": "debian", "architecture": "amd64"},
            "artifact_metadata_properties": {"source": "peer"},
            "package_description": "Debian package",
            "package_metadata": {"format": "debian", "component": "main"},
            "total_size": 21474836480,
            "checksum_sha256": "abc123def456",
            "chunk_size": 16777216,
            "content_type": "application/x-ova"
        }"#;
        let req: CreateSessionRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.repository_key, "my-repo");
        assert_eq!(req.artifact_path, "images/vm.ova");
        assert_eq!(req.artifact_name.as_deref(), Some("vm-image"));
        assert_eq!(req.artifact_version.as_deref(), Some("2026.06.03"));
        assert_eq!(req.artifact_metadata_format.as_deref(), Some("debian"));
        assert_eq!(
            req.artifact_metadata.as_ref().unwrap()["architecture"],
            "amd64"
        );
        assert_eq!(
            req.artifact_metadata_properties.as_ref().unwrap()["source"],
            "peer"
        );
        assert_eq!(req.package_description.as_deref(), Some("Debian package"));
        assert_eq!(req.package_metadata.as_ref().unwrap()["component"], "main");
        assert_eq!(req.total_size, 21_474_836_480);
        assert_eq!(req.checksum_sha256, "abc123def456");
        assert_eq!(req.chunk_size, Some(16_777_216));
        assert_eq!(req.content_type.as_deref(), Some("application/x-ova"));
    }

    #[test]
    fn test_create_session_request_deserialize_minimal() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "file.bin",
            "total_size": 1024,
            "checksum_sha256": "deadbeef"
        }"#;
        let req: CreateSessionRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.repository_key, "repo");
        assert_eq!(req.artifact_path, "file.bin");
        assert_eq!(req.artifact_name, None);
        assert_eq!(req.artifact_version, None);
        assert_eq!(req.artifact_metadata_format, None);
        assert_eq!(req.artifact_metadata, None);
        assert_eq!(req.artifact_metadata_properties, None);
        assert_eq!(req.package_description, None);
        assert_eq!(req.package_metadata, None);
        assert_eq!(req.total_size, 1024);
        assert_eq!(req.checksum_sha256, "deadbeef");
        assert!(req.chunk_size.is_none());
        assert!(req.content_type.is_none());
    }

    #[test]
    fn test_create_session_request_missing_required_field() {
        // Missing repository_key
        let json = r#"{
            "artifact_path": "file.bin",
            "total_size": 1024,
            "checksum_sha256": "deadbeef"
        }"#;
        let result: Result<CreateSessionRequest, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_session_request_missing_total_size() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "file.bin",
            "checksum_sha256": "deadbeef"
        }"#;
        let result: Result<CreateSessionRequest, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_session_request_missing_checksum() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "file.bin",
            "total_size": 1024
        }"#;
        let result: Result<CreateSessionRequest, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_session_request_missing_artifact_path() {
        let json = r#"{
            "repository_key": "repo",
            "total_size": 1024,
            "checksum_sha256": "abc"
        }"#;
        let result: Result<CreateSessionRequest, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_create_session_request_extra_fields_ignored() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "file.bin",
            "total_size": 1024,
            "checksum_sha256": "abc",
            "unknown_field": "should be ignored"
        }"#;
        // serde defaults to ignoring unknown fields
        let req: CreateSessionRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.repository_key, "repo");
    }

    #[test]
    fn test_create_session_request_null_optional_fields() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "file.bin",
            "total_size": 1024,
            "checksum_sha256": "abc",
            "chunk_size": null,
            "content_type": null
        }"#;
        let req: CreateSessionRequest = serde_json::from_str(json).unwrap();
        assert!(req.chunk_size.is_none());
        assert!(req.content_type.is_none());
    }

    #[test]
    fn test_create_session_request_zero_total_size() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "empty.bin",
            "total_size": 0,
            "checksum_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }"#;
        let req: CreateSessionRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.total_size, 0);
    }

    // -----------------------------------------------------------------------
    // CreateSessionResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_session_response_serialize() {
        let resp = CreateSessionResponse {
            session_id: Uuid::nil(),
            chunk_count: 3,
            chunk_size: 8_388_608,
            expires_at: "2026-03-25T12:00:00Z".into(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["session_id"], "00000000-0000-0000-0000-000000000000");
        assert_eq!(json["chunk_count"], 3);
        assert_eq!(json["chunk_size"], 8_388_608);
        assert_eq!(json["expires_at"], "2026-03-25T12:00:00Z");
    }

    #[test]
    fn test_create_session_response_field_names() {
        // The CLI and web frontend depend on these exact field names
        let resp = CreateSessionResponse {
            session_id: Uuid::nil(),
            chunk_count: 1,
            chunk_size: 1,
            expires_at: String::new(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"session_id\""));
        assert!(json.contains("\"chunk_count\""));
        assert!(json.contains("\"chunk_size\""));
        assert!(json.contains("\"expires_at\""));
        // Verify no typos in field names (these should NOT appear)
        assert!(!json.contains("\"sessionId\""));
        assert!(!json.contains("\"chunkCount\""));
        assert!(!json.contains("\"chunkSize\""));
        assert!(!json.contains("\"expiresAt\""));
    }

    // -----------------------------------------------------------------------
    // ChunkResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_chunk_response_serialize() {
        let resp = ChunkResponse {
            chunk_index: 2,
            bytes_received: 25_165_824,
            chunks_completed: 3,
            chunks_remaining: 7,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["chunk_index"], 2);
        assert_eq!(json["bytes_received"], 25_165_824);
        assert_eq!(json["chunks_completed"], 3);
        assert_eq!(json["chunks_remaining"], 7);
    }

    #[test]
    fn test_chunk_response_field_names() {
        let resp = ChunkResponse {
            chunk_index: 0,
            bytes_received: 0,
            chunks_completed: 0,
            chunks_remaining: 0,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"chunk_index\""));
        assert!(json.contains("\"bytes_received\""));
        assert!(json.contains("\"chunks_completed\""));
        assert!(json.contains("\"chunks_remaining\""));
    }

    #[test]
    fn test_chunk_response_zero_remaining() {
        let resp = ChunkResponse {
            chunk_index: 9,
            bytes_received: 104_857_600,
            chunks_completed: 10,
            chunks_remaining: 0,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["chunks_remaining"], 0);
        assert_eq!(json["chunks_completed"], 10);
    }

    // -----------------------------------------------------------------------
    // SessionStatusResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_session_status_response_serialize() {
        let session_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let resp = SessionStatusResponse {
            session_id,
            status: "in_progress".into(),
            total_size: 104_857_600,
            bytes_received: 25_165_824,
            chunks_completed: 3,
            chunks_total: 13,
            repository_key: "docker-local".into(),
            artifact_path: "images/app.tar.gz".into(),
            created_at: "2026-03-25T10:00:00Z".into(),
            expires_at: "2026-03-26T10:00:00Z".into(),
            artifact_id: None,
            error: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["session_id"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(json["status"], "in_progress");
        assert_eq!(json["total_size"], 104_857_600);
        assert_eq!(json["bytes_received"], 25_165_824);
        assert_eq!(json["chunks_completed"], 3);
        assert_eq!(json["chunks_total"], 13);
        assert_eq!(json["repository_key"], "docker-local");
        assert_eq!(json["artifact_path"], "images/app.tar.gz");
    }

    #[test]
    fn test_session_status_response_field_names() {
        let resp = SessionStatusResponse {
            session_id: Uuid::nil(),
            status: String::new(),
            total_size: 0,
            bytes_received: 0,
            chunks_completed: 0,
            chunks_total: 0,
            repository_key: String::new(),
            artifact_path: String::new(),
            created_at: String::new(),
            expires_at: String::new(),
            artifact_id: None,
            error: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        // Verify snake_case field names (API contract)
        assert!(json.contains("\"session_id\""));
        assert!(json.contains("\"status\""));
        assert!(json.contains("\"total_size\""));
        assert!(json.contains("\"bytes_received\""));
        assert!(json.contains("\"chunks_completed\""));
        assert!(json.contains("\"chunks_total\""));
        assert!(json.contains("\"repository_key\""));
        assert!(json.contains("\"artifact_path\""));
        assert!(json.contains("\"created_at\""));
        assert!(json.contains("\"expires_at\""));
    }

    #[test]
    fn test_session_status_response_pending_state() {
        let resp = SessionStatusResponse {
            session_id: Uuid::nil(),
            status: "pending".into(),
            total_size: 1024,
            bytes_received: 0,
            chunks_completed: 0,
            chunks_total: 1,
            repository_key: "test".into(),
            artifact_path: "f.bin".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2026-01-02T00:00:00Z".into(),
            artifact_id: None,
            error: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["status"], "pending");
        assert_eq!(json["bytes_received"], 0);
        assert_eq!(json["chunks_completed"], 0);
    }

    // -----------------------------------------------------------------------
    // CompleteResponse serialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_complete_response_serialize() {
        let artifact_id = Uuid::parse_str("a1b2c3d4-e5f6-7890-abcd-ef1234567890").unwrap();
        let resp = CompleteResponse {
            artifact_id,
            path: "images/vm.ova".into(),
            size: 21_474_836_480,
            checksum_sha256: "abc123".into(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["artifact_id"], "a1b2c3d4-e5f6-7890-abcd-ef1234567890");
        assert_eq!(json["path"], "images/vm.ova");
        assert_eq!(json["size"], 21_474_836_480_i64);
        assert_eq!(json["checksum_sha256"], "abc123");
    }

    #[test]
    fn test_complete_response_field_names() {
        let resp = CompleteResponse {
            artifact_id: Uuid::nil(),
            path: String::new(),
            size: 0,
            checksum_sha256: String::new(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"artifact_id\""));
        assert!(json.contains("\"path\""));
        assert!(json.contains("\"size\""));
        assert!(json.contains("\"checksum_sha256\""));
        // camelCase variants must NOT appear
        assert!(!json.contains("\"artifactId\""));
        assert!(!json.contains("\"checksumSha256\""));
    }

    #[test]
    fn test_complete_response_large_size() {
        let resp = CompleteResponse {
            artifact_id: Uuid::nil(),
            path: "big-file.iso".into(),
            size: 107_374_182_400, // 100 GB
            checksum_sha256: "abc".into(),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["size"], 107_374_182_400_i64);
    }

    // -----------------------------------------------------------------------
    // map_upload_err status code mapping
    // -----------------------------------------------------------------------

    #[test]
    fn test_map_upload_err_not_found() {
        let resp = map_upload_err(UploadError::NotFound);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_map_upload_err_expired() {
        let resp = map_upload_err(UploadError::Expired);
        assert_eq!(resp.status(), StatusCode::GONE);
    }

    #[test]
    fn test_map_upload_err_invalid_chunk() {
        let resp = map_upload_err(UploadError::InvalidChunk("bad".into()));
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_map_upload_err_invalid_chunk_size() {
        let resp = map_upload_err(UploadError::InvalidChunkSize);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_map_upload_err_invalid_status() {
        let resp = map_upload_err(UploadError::InvalidStatus("completed".into()));
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_map_upload_err_checksum_mismatch() {
        let resp = map_upload_err(UploadError::ChecksumMismatch {
            expected: "a".into(),
            actual: "b".into(),
        });
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn test_map_upload_err_incomplete_chunks() {
        let resp = map_upload_err(UploadError::IncompleteChunks {
            completed: 5,
            total: 10,
        });
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_map_upload_err_size_mismatch() {
        let resp = map_upload_err(UploadError::SizeMismatch {
            expected: 100,
            actual: 50,
        });
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_map_upload_err_repository_not_found() {
        let resp = map_upload_err(UploadError::RepositoryNotFound("gone-repo".into()));
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_map_upload_err_too_large() {
        let resp = map_upload_err(UploadError::TooLarge {
            size: 9_999_999_999_999,
            max: 10_737_418_240,
        });
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn test_map_upload_err_io_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::Other, "disk full");
        let resp = map_upload_err(UploadError::Io(io_err));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // -----------------------------------------------------------------------
    // map_err helper
    // -----------------------------------------------------------------------

    #[test]
    fn test_map_err_returns_correct_status() {
        let resp = map_err(StatusCode::BAD_REQUEST, "something went wrong");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_map_err_internal_server_error() {
        let resp = map_err(StatusCode::INTERNAL_SERVER_ERROR, "boom");
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn test_map_err_not_found() {
        let resp = map_err(StatusCode::NOT_FOUND, "Repository 'x' not found");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // Round-trip: CreateSessionRequest JSON stability
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_session_request_roundtrip_optional_present() {
        let json_in = serde_json::json!({
            "repository_key": "npm-local",
            "artifact_path": "packages/@scope/pkg-1.0.0.tgz",
            "total_size": 52428800,
            "checksum_sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "chunk_size": 4194304,
            "content_type": "application/gzip"
        });
        let req: CreateSessionRequest = serde_json::from_value(json_in.clone()).unwrap();
        assert_eq!(req.repository_key, "npm-local");
        assert_eq!(req.chunk_size, Some(4_194_304));
        assert_eq!(req.content_type.as_deref(), Some("application/gzip"));
    }

    #[test]
    fn test_create_session_request_wrong_type_total_size() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "file.bin",
            "total_size": "not a number",
            "checksum_sha256": "abc"
        }"#;
        let result: Result<CreateSessionRequest, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Debug implementations on DTOs
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_session_request_debug() {
        let req = CreateSessionRequest {
            repository_key: "repo".into(),
            artifact_path: "file.bin".into(),
            artifact_name: None,
            artifact_version: None,
            artifact_metadata_format: None,
            artifact_metadata: None,
            artifact_metadata_properties: None,
            package_description: None,
            package_metadata: None,
            total_size: 100,
            checksum_sha256: "abc".into(),
            chunk_size: None,
            content_type: None,
            skip_if_present: false,
            indexed_at: None,
        };
        let debug = format!("{:?}", req);
        assert!(debug.contains("CreateSessionRequest"));
        assert!(debug.contains("repo"));
    }

    #[test]
    fn test_create_session_response_debug() {
        let resp = CreateSessionResponse {
            session_id: Uuid::nil(),
            chunk_count: 1,
            chunk_size: 8388608,
            expires_at: "2026-01-01".into(),
        };
        let debug = format!("{:?}", resp);
        assert!(debug.contains("CreateSessionResponse"));
    }

    #[test]
    fn test_chunk_response_debug() {
        let resp = ChunkResponse {
            chunk_index: 0,
            bytes_received: 0,
            chunks_completed: 0,
            chunks_remaining: 0,
        };
        let debug = format!("{:?}", resp);
        assert!(debug.contains("ChunkResponse"));
    }

    #[test]
    fn test_session_status_response_debug() {
        let resp = SessionStatusResponse {
            session_id: Uuid::nil(),
            status: "pending".into(),
            total_size: 0,
            bytes_received: 0,
            chunks_completed: 0,
            chunks_total: 0,
            repository_key: String::new(),
            artifact_path: String::new(),
            created_at: String::new(),
            expires_at: String::new(),
            artifact_id: None,
            error: None,
        };
        let debug = format!("{:?}", resp);
        assert!(debug.contains("SessionStatusResponse"));
    }

    #[test]
    fn test_complete_response_debug() {
        let resp = CompleteResponse {
            artifact_id: Uuid::nil(),
            path: String::new(),
            size: 0,
            checksum_sha256: String::new(),
        };
        let debug = format!("{:?}", resp);
        assert!(debug.contains("CompleteResponse"));
    }

    // -----------------------------------------------------------------------
    // Content-Range header extraction logic
    // (tests the same parse function but from the handler's perspective)
    // -----------------------------------------------------------------------

    #[test]
    fn test_chunk_index_from_byte_offset() {
        // The handler computes chunk_index = start / chunk_size
        let chunk_size: i64 = 8 * 1024 * 1024; // 8 MB

        // First chunk
        let start: i64 = 0;
        assert_eq!((start / chunk_size) as i32, 0);

        // Second chunk
        let start: i64 = 8 * 1024 * 1024;
        assert_eq!((start / chunk_size) as i32, 1);

        // Third chunk
        let start: i64 = 16 * 1024 * 1024;
        assert_eq!((start / chunk_size) as i32, 2);

        // 100th chunk
        let start: i64 = 99 * 8 * 1024 * 1024;
        assert_eq!((start / chunk_size) as i32, 99);
    }

    #[test]
    fn test_expected_body_length_from_content_range() {
        // The handler validates: data.len() == (end - start + 1)
        let (start, end, _total) =
            upload_service::parse_content_range("bytes 0-8388607/20971520").unwrap();
        let expected_len = (end - start + 1) as usize;
        assert_eq!(expected_len, 8_388_608); // 8 MB
    }

    #[test]
    fn test_expected_body_length_last_partial_chunk() {
        // Last chunk of 20 MB file, 8 MB chunks: bytes 16777216-20971519/20971520
        let (start, end, _total) =
            upload_service::parse_content_range("bytes 16777216-20971519/20971520").unwrap();
        let expected_len = (end - start + 1) as usize;
        assert_eq!(expected_len, 4 * 1024 * 1024); // 4 MB
    }

    #[test]
    fn test_expected_body_length_single_byte() {
        let (start, end, _total) = upload_service::parse_content_range("bytes 0-0/1").unwrap();
        let expected_len = (end - start + 1) as usize;
        assert_eq!(expected_len, 1);
    }

    // -----------------------------------------------------------------------
    // map_upload_err response body verification (new error branches)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_map_upload_err_database_hides_details() {
        // Database errors should NOT leak SQL details to the client
        let db_err = sqlx::Error::Configuration("secret connection string".into());
        let resp = map_upload_err(UploadError::Database(db_err));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "Database error");
        // Must NOT contain the raw sqlx error
        assert!(!json["error"].as_str().unwrap().contains("secret"));
    }

    #[test]
    fn test_map_upload_err_database_pool_timeout_returns_503() {
        // A saturated pool during publish must shed to 503 (transient capacity),
        // not 500, so clients back off instead of retrying into it (#2083).
        let resp = map_upload_err(UploadError::Database(sqlx::Error::PoolTimedOut));
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_map_upload_err_io_hides_details() {
        let io_err = std::io::Error::new(std::io::ErrorKind::Other, "/secret/path/file.tmp");
        let resp = map_upload_err(UploadError::Io(io_err));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "I/O error");
        assert!(!json["error"].as_str().unwrap().contains("/secret"));
    }

    #[tokio::test]
    async fn test_map_upload_err_checksum_includes_details() {
        let resp = map_upload_err(UploadError::ChecksumMismatch {
            expected: "aaa".into(),
            actual: "bbb".into(),
        });
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let err_msg = json["error"].as_str().unwrap();
        assert!(err_msg.contains("aaa"));
        assert!(err_msg.contains("bbb"));
    }

    #[tokio::test]
    async fn test_map_upload_err_incomplete_includes_counts() {
        let resp = map_upload_err(UploadError::IncompleteChunks {
            completed: 7,
            total: 10,
        });
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let err_msg = json["error"].as_str().unwrap();
        assert!(err_msg.contains("7"));
        assert!(err_msg.contains("10"));
    }

    #[tokio::test]
    async fn test_map_upload_err_size_mismatch_includes_sizes() {
        let resp = map_upload_err(UploadError::SizeMismatch {
            expected: 1048576,
            actual: 1048575,
        });
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let err_msg = json["error"].as_str().unwrap();
        assert!(err_msg.contains("1048576"));
        assert!(err_msg.contains("1048575"));
    }

    #[tokio::test]
    async fn test_map_err_body_is_json() {
        let resp = map_err(StatusCode::BAD_REQUEST, "test error message");
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "test error message");
    }

    // -----------------------------------------------------------------------
    // C2: body size cap arithmetic
    // -----------------------------------------------------------------------

    #[test]
    fn test_body_cap_prevents_oversized_allocation() {
        // Vec::with_capacity should cap at 256 MB even if Content-Range
        // declares a larger range
        let expected_len: usize = 512 * 1024 * 1024; // 512 MB
        let capped = expected_len.min(256 * 1024 * 1024);
        assert_eq!(capped, 256 * 1024 * 1024);
    }

    #[test]
    fn test_body_cap_passthrough_for_small_chunks() {
        let expected_len: usize = 8 * 1024 * 1024; // 8 MB
        let capped = expected_len.min(256 * 1024 * 1024);
        assert_eq!(capped, expected_len);
    }

    // -----------------------------------------------------------------------
    // C5: total_size validation at the DTO level
    // -----------------------------------------------------------------------

    #[test]
    fn test_create_session_request_negative_total_size() {
        let json = r#"{
            "repository_key": "repo",
            "artifact_path": "file.bin",
            "total_size": -1,
            "checksum_sha256": "abc"
        }"#;
        // The JSON deserializes fine (i64 accepts negatives), but
        // create_session will reject it. Verify deserialization works.
        let req: CreateSessionRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.total_size, -1);
    }

    #[test]
    fn test_create_session_request_max_i64_total_size() {
        let json = format!(
            r#"{{
                "repository_key": "repo",
                "artifact_path": "huge.bin",
                "total_size": {},
                "checksum_sha256": "abc"
            }}"#,
            i64::MAX
        );
        let req: CreateSessionRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.total_size, i64::MAX);
    }

    // -----------------------------------------------------------------------
    // C3: ownership check is exercised via the service layer
    // (these test the handler-level plumbing that now passes user_id)
    // -----------------------------------------------------------------------

    #[test]
    fn test_upload_error_not_found_is_used_for_auth_failure() {
        // When a user tries to access another user's session, the service
        // returns NotFound (not Unauthorized) to avoid leaking session existence.
        let err = UploadError::NotFound;
        let resp = map_upload_err(err);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // C4: validate_artifact_path is called from handler (tested in service)
    // Verify the handler maps the error correctly
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_path_error_maps_to_bad_request() {
        let err = upload_service::validate_artifact_path("../../etc/passwd");
        assert!(err.is_err());
        let resp = map_upload_err(err.unwrap_err());
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_validate_path_null_byte_maps_to_bad_request() {
        let err = upload_service::validate_artifact_path("file\0.txt");
        assert!(err.is_err());
        let resp = map_upload_err(err.unwrap_err());
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_validate_path_encoded_traversal_maps_to_bad_request() {
        let err = upload_service::validate_artifact_path("a/%2e%2e/b");
        assert!(err.is_err());
        let resp = map_upload_err(err.unwrap_err());
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_validate_path_backslash_maps_to_bad_request() {
        let err = upload_service::validate_artifact_path("a\\b");
        assert!(err.is_err());
        let resp = map_upload_err(err.unwrap_err());
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // -----------------------------------------------------------------------
    // Regression: issue #1168 -- chunked upload uses content-addressable
    // storage key matching non-chunked uploads, so download can find it.
    // -----------------------------------------------------------------------

    #[test]
    fn complete_uses_content_addressable_storage_key() {
        // The chunked-upload finalize path must derive the same storage key
        // as ArtifactService::storage_key_from_checksum so the repo-scoped
        // download handler finds the bytes. Before #1168, finalize used
        // "uploads/<repo_id>/<path>" which broke downloads.
        let checksum = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
        let expected =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(checksum);
        assert_eq!(
            expected,
            "de/ad/deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567"
        );
        // The leading two-char shards are what the download path expects.
        assert!(expected.starts_with("de/ad/"));
        assert!(!expected.starts_with("uploads/"));
    }

    // -----------------------------------------------------------------------
    // Regression: issue #1168 part 1 -- create_session must accept a valid
    // repository key. The pre-fix predicate `AND is_deleted = false` referred
    // to a column that does not exist on `repositories`, so every call to the
    // handler crashed with a database error. These DB-backed tests exercise
    // the rewritten repository lookup end-to-end through the axum router.
    //
    // No-ops without `DATABASE_URL` (matches the project-wide handler test
    // pattern); CI runs `cargo llvm-cov --workspace --lib` with Postgres up
    // and applied migrations so the coverage gate sees these instrumented.
    // -----------------------------------------------------------------------
    use crate::api::handlers::test_db_helpers as tdh;

    /// Build a JSON POST request for the create_session route.
    fn create_session_req(body: &serde_json::Value) -> axum::http::Request<axum::body::Body> {
        let payload = bytes::Bytes::from(serde_json::to_vec(body).unwrap());
        tdh::post("/".to_string(), "application/json", payload)
    }

    fn create_replication_session_req(
        body: &serde_json::Value,
    ) -> axum::http::Request<axum::body::Body> {
        let mut req = create_session_req(body);
        req.headers_mut().insert(
            "x-artifact-keeper-replication",
            axum::http::HeaderValue::from_static("true"),
        );
        req
    }

    /// Wrap the upload router with a bare `Extension(AuthExtension)` layer.
    ///
    /// `tdh::router_with_auth` inserts `Extension::<Option<AuthExtension>>`,
    /// but the upload handlers use the non-optional `Extension<AuthExtension>`
    /// extractor (the real middleware chain populates the bare type). The
    /// handlers expect the bare value so we mimic that here.
    fn upload_router_with_auth(state: crate::api::SharedState, auth: AuthExtension) -> Router {
        super::router()
            .with_state(state)
            .layer(Extension::<AuthExtension>(auth))
    }

    #[tokio::test]
    async fn create_session_returns_201_for_existing_repo() {
        // Verify the repo lookup at line 134 returns the row (previously
        // crashed with `column "is_deleted" does not exist`).
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);

        let req = create_session_req(&serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": "images/test.bin",
            "total_size": 1024_i64,
            "checksum_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        }));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "create_session must succeed for an existing repo (issue #1168); body: {}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json.get("session_id").is_some());
        assert!(json.get("chunk_count").is_some());
        assert!(json.get("chunk_size").is_some());
        assert!(json.get("expires_at").is_some());

        // Clean up any upload_sessions / upload_chunks rows seeded by the
        // handler before fixture teardown drops the repo. Fail-soft because
        // tables may use ON DELETE CASCADE in some environments.
        let session_id: Uuid =
            serde_json::from_value(json["session_id"].clone()).expect("session_id is a UUID");
        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        f.teardown().await;
    }

    /// #2474: the session-create quota preflight also enforces the
    /// repository's PROJECT quota and names that scope in the rejection.
    #[tokio::test]
    async fn create_session_rejects_upload_over_project_quota() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let project_id: Uuid = sqlx::query_scalar(
            "INSERT INTO projects (key, name, quota_bytes) VALUES ($1, $1, 100) RETURNING id",
        )
        .bind(format!("upl-pq-{}", Uuid::new_v4().simple()))
        .fetch_one(&f.pool)
        .await
        .expect("create project");
        sqlx::query("UPDATE repositories SET project_id = $2 WHERE id = $1")
            .bind(f.repo_id)
            .bind(project_id)
            .execute(&f.pool)
            .await
            .expect("assign project");
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);

        let req = create_session_req(&serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": "images/over.bin",
            "total_size": 1024_i64,
            "checksum_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        }));
        let (status, body) = tdh::send(app, req).await;
        f.teardown().await;
        let _ = sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(project_id)
            .execute(&f.pool)
            .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("Project storage quota exceeded"), "{body}");
    }

    #[tokio::test]
    async fn create_session_returns_404_for_unknown_repo() {
        // Drives the `ok_or_else` branch of the repository lookup. Before
        // #1168 this branch was never reached because the SQL itself errored
        // on the phantom column.
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);

        let req = create_session_req(&serde_json::json!({
            "repository_key": "this-repo-does-not-exist-1168",
            "artifact_path": "x.bin",
            "total_size": 16_i64,
            "checksum_sha256": "abc",
        }));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        f.teardown().await;
        assert_eq!(json["code"], "NOT_FOUND");
        assert_eq!(json["message"], "Repository not found");
    }

    /// Opening a session on a private repository the caller may not see
    /// answers exactly what an unknown key does.
    #[tokio::test]
    async fn create_session_answers_a_hidden_and_an_unknown_key_alike() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        // `create_repo` makes a private repository; this user has no role on it.
        let (outsider, outsider_name) = tdh::create_user(&f.pool).await;
        let unknown = format!("unknown-{}", Uuid::new_v4().simple());
        let mut answers = Vec::new();
        for key in [f.repo_key.as_str(), unknown.as_str()] {
            let app =
                upload_router_with_auth(f.state.clone(), tdh::make_auth(outsider, &outsider_name));
            let req = create_session_req(&serde_json::json!({
                "repository_key": key,
                "artifact_path": "a/b.bin",
                "total_size": 3_i64,
                "checksum_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
            }));
            let (status, body) = tdh::send(app, req).await;
            answers.push((status, String::from_utf8_lossy(&body).into_owned()));
        }
        tdh::cleanup_user(&f.pool, outsider).await;
        f.teardown().await;

        assert_eq!(answers[0].0, StatusCode::NOT_FOUND, "{answers:?}");
        assert_eq!(answers[0], answers[1], "hidden and unknown must match");
    }

    /// Insert a fine-grained permission rule granting `principal_id` the given
    /// actions on the repository. Used to exercise the #817 write-authorization
    /// gate on the session-create path.
    async fn grant_repo_permission(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        principal_id: Uuid,
        actions: &[&str],
    ) {
        let actions: Vec<String> = actions.iter().map(|s| s.to_string()).collect();
        sqlx::query(
            "INSERT INTO permissions \
             (principal_type, principal_id, target_type, target_id, actions) \
             VALUES ('user', $1, 'repository', $2, $3)",
        )
        .bind(principal_id)
        .bind(repo_id)
        .bind(&actions)
        .execute(pool)
        .await
        .expect("insert permission rule");
    }

    async fn delete_repo_permissions(pool: &sqlx::PgPool, repo_id: Uuid) {
        let _ = sqlx::query("DELETE FROM permissions WHERE target_id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
    }

    /// Delete any `upload_sessions`/`upload_chunks` rows the handler created in
    /// response to a successful `create_session` call, parsing the session id
    /// out of the JSON response body. Fail-soft on every step.
    async fn cleanup_created_session(pool: &sqlx::PgPool, body: &[u8]) {
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
            return;
        };
        let Some(session_id) = json
            .get("session_id")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<Uuid>().ok())
        else {
            return;
        };
        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(session_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(pool)
            .await;
    }

    async fn upload_session_row_counts(pool: &sqlx::PgPool, session_id: Uuid) -> (i64, i64) {
        let sessions =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(pool)
                .await
                .expect("count upload session rows");
        let chunks = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM upload_chunks WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_one(pool)
        .await
        .expect("count upload chunk rows");
        (sessions, chunks)
    }

    fn sha256_hex(payload: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(payload);
        hex::encode(hasher.finalize())
    }

    async fn complete_replication_upload(
        f: &tdh::Fixture,
        create_body: serde_json::Value,
        payload: &[u8],
    ) -> Uuid {
        // A peer replicates under an administrator's token (#5455).
        complete_replication_upload_as(
            f,
            || tdh::admin_auth(f.user_id, &f.username),
            create_body,
            payload,
        )
        .await
    }

    /// [`complete_replication_upload`] under the identity `auth` returns.
    async fn complete_replication_upload_as(
        f: &tdh::Fixture,
        auth: impl Fn() -> AuthExtension,
        create_body: serde_json::Value,
        payload: &[u8],
    ) -> Uuid {
        let auth_for = &auth;
        let auth = auth_for();
        let app = upload_router_with_auth(f.state.clone(), auth);
        let create_req = create_replication_session_req(&create_body);
        let (status, body) = tdh::send(app, create_req).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "create_session must preserve replication metadata; body: {}",
            String::from_utf8_lossy(&body)
        );
        let create_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let session_id: Uuid =
            serde_json::from_value(create_resp["session_id"].clone()).expect("session_id");

        let auth = auth_for();
        let app = upload_router_with_auth(f.state.clone(), auth);
        let req = axum::http::Request::builder()
            .method("PATCH")
            .uri(format!("/{}", session_id))
            .header(
                "content-range",
                format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
            )
            .header("content-type", "application/octet-stream")
            .body(axum::body::Body::from(payload.to_vec()))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "chunk PATCH must succeed; body: {}",
            String::from_utf8_lossy(&body)
        );

        let auth = auth_for();
        let app = upload_router_with_auth(f.state.clone(), auth);
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/{}/complete", session_id))
            .header("x-artifact-keeper-replication", "true")
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "complete must succeed; body: {}",
            String::from_utf8_lossy(&body)
        );

        session_id
    }

    #[tokio::test]
    async fn create_replication_session_removes_stale_replication_session_for_same_path() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let peer = tdh::admin_auth(f.user_id, &f.username);
        replication_session_retry_case(f, peer, true).await;
    }

    /// #5455: the replication header from a caller that is not an
    /// authenticated peer (a service account with `write`, or a plain
    /// writer) opens an ordinary session. It neither removes another
    /// session's in-flight replication upload nor records the new session as
    /// a replication one, so the commit cannot inherit an exemption.
    #[tokio::test]
    async fn forged_replication_session_is_an_ordinary_session_5455() {
        for service_account in [true, false] {
            let Some(f) = tdh::Fixture::setup("local", "generic").await else {
                return;
            };
            let mut writer = tdh::make_auth(f.user_id, &f.username);
            writer.is_service_account = service_account;
            replication_session_retry_case(f, writer, false).await;
        }
    }

    async fn replication_session_retry_case(f: tdh::Fixture, auth: AuthExtension, peer: bool) {
        let artifact_path = "torch/2.0.0/torch-2.0.0-cp311-cp311-win_amd64.whl";
        let stale_session_id = Uuid::new_v4();
        let stale_temp = f
            .storage_dir
            .join(".uploads")
            .join(stale_session_id.to_string());
        tokio::fs::create_dir_all(stale_temp.parent().expect("stale temp parent"))
            .await
            .expect("create stale temp dir");
        tokio::fs::write(&stale_temp, b"partial replication bytes")
            .await
            .expect("write stale temp file");

        sqlx::query(
            r#"
            INSERT INTO upload_sessions
                (id, user_id, repository_id, repository_key, artifact_path,
                 content_type, total_size, chunk_size, total_chunks,
                 completed_chunks, bytes_received, checksum_sha256, temp_file_path,
                 status, is_replication)
            VALUES ($1, $2, $3, $4, $5, 'application/zip', 172305868, 52428800, 4,
                    2, 104857600, $6, $7, 'in_progress', true)
            "#,
        )
        .bind(stale_session_id)
        .bind(f.user_id)
        .bind(f.repo_id)
        .bind(&f.repo_key)
        .bind(artifact_path)
        .bind("2802f84f021907deee7e9470ed10c0e78af7457ac9a08a6cd7d55adef835fede")
        .bind(&*stale_temp.to_string_lossy())
        .execute(&f.pool)
        .await
        .expect("insert stale replication session");

        sqlx::query(
            "INSERT INTO upload_chunks (session_id, chunk_index, byte_offset, byte_length, status) \
             VALUES ($1, 0, 0, 52428800, 'completed')",
        )
        .bind(stale_session_id)
        .execute(&f.pool)
        .await
        .expect("insert stale chunk row");

        let app = upload_router_with_auth(f.state.clone(), auth);
        let req = create_replication_session_req(&serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": artifact_path,
            "artifact_name": "torch",
            "artifact_version": "2.0.0",
            "artifact_metadata_format": "pypi",
            "artifact_metadata": {"format": "pypi", "filename": "torch-2.0.0-cp311-cp311-win_amd64.whl"},
            "package_metadata": {"format": "pypi", "filename": "torch-2.0.0-cp311-cp311-win_amd64.whl"},
            "total_size": 172305868_i64,
            "checksum_sha256": "2802f84f021907deee7e9470ed10c0e78af7457ac9a08a6cd7d55adef835fede",
            "chunk_size": 52428800_i64,
        }));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "retry create_session must succeed; body: {}",
            String::from_utf8_lossy(&body)
        );

        let stale_rows = upload_session_row_counts(&f.pool, stale_session_id).await;
        let stale_temp_survived = stale_temp.exists();

        let create_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let new_session_id: Uuid =
            serde_json::from_value(create_resp["session_id"].clone()).expect("session_id");
        let (is_replication, metadata_format): (bool, Option<String>) = sqlx::query_as(
            "SELECT is_replication, artifact_metadata_format FROM upload_sessions WHERE id = $1",
        )
        .bind(new_session_id)
        .fetch_one(&f.pool)
        .await
        .expect("query new upload session");

        cleanup_created_session(&f.pool, &body).await;
        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(stale_session_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(stale_session_id)
            .execute(&f.pool)
            .await;
        let _ = tokio::fs::remove_file(&stale_temp).await;
        f.teardown().await;

        if peer {
            assert_eq!(
                stale_rows,
                (0, 0),
                "retrying peer replication must remove stale upload session/chunk rows"
            );
            assert!(
                !stale_temp_survived,
                "retry cleanup should remove the stale replication temp file"
            );
        } else {
            assert_eq!(
                stale_rows,
                (1, 1),
                "a forged replication header must not remove another session"
            );
            assert!(stale_temp_survived, "nor its staged bytes");
        }
        assert_eq!(
            is_replication, peer,
            "only a peer-created upload session is marked as replication"
        );
        assert_eq!(
            metadata_format.is_some(),
            peer,
            "only a peer session keeps caller-supplied metadata"
        );
    }

    #[tokio::test]
    async fn create_session_allows_non_admin_with_write_grant() {
        // (a) Non-admin holding a fine-grained `write` rule on the target repo
        // creates a session -> 201.
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        grant_repo_permission(&f.pool, f.repo_id, f.user_id, &["read", "write"]).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);

        let req = create_session_req(&serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": "grant/ok.bin",
            "total_size": 16_i64,
            "checksum_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        }));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "non-admin with write grant must be allowed; body: {}",
            String::from_utf8_lossy(&body)
        );

        cleanup_created_session(&f.pool, &body).await;
        delete_repo_permissions(&f.pool, f.repo_id).await;
        f.teardown().await;
    }

    #[tokio::test]
    async fn create_session_denies_non_admin_without_grant_when_rules_exist() {
        // (b) The exploit case: a NON-MEMBER (no role assignment, no rule for
        // them) targeting a repo that has fine-grained rules for someone else is
        // denied -> 403. Mirrors a cross-tenant write attempt. Under the
        // deny-by-default `check_repository_action` choke-point (#2603 G1) a
        // caller needs an action-granting role or an allowing rule; a rule for a
        // different principal grants this caller nothing.
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        // Make the fixture user a pure non-member: drop the developer role
        // assignment that `Fixture::setup` granted, so the only authz signal is
        // the (absent) per-principal grant.
        let _ = sqlx::query("DELETE FROM role_assignments WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await;
        // Rules exist for the repo, but they grant another principal, not the
        // caller.
        grant_repo_permission(&f.pool, f.repo_id, Uuid::new_v4(), &["read", "write"]).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);

        let req = create_session_req(&serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": "xtenant/blocked.bin",
            "total_size": 16_i64,
            "checksum_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        }));
        let (status, _body) = tdh::send(app, req).await;
        // #5458: the non-member cannot read this private repository, so the
        // denial is the unknown-key 404, not a 403 that confirms the key.
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "non-member on a ruled repo must be denied"
        );
        // No session must have been created for this repo.
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM upload_sessions WHERE repository_id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .unwrap_or(0);
        assert_eq!(count, 0, "denied request must not create a session");

        delete_repo_permissions(&f.pool, f.repo_id).await;
        f.teardown().await;
    }

    #[tokio::test]
    async fn create_session_allows_admin_on_ruled_repo() {
        // (c) An admin bypasses the fine-grained checks even when rules exist
        // and grant the admin nothing -> 201.
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        grant_repo_permission(&f.pool, f.repo_id, Uuid::new_v4(), &["read", "write"]).await;
        let mut auth = tdh::make_auth(f.user_id, &f.username);
        auth.is_admin = true;
        let app = upload_router_with_auth(f.state.clone(), auth);

        let req = create_session_req(&serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": "admin/ok.bin",
            "total_size": 16_i64,
            "checksum_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        }));
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "admin must bypass fine-grained rules; body: {}",
            String::from_utf8_lossy(&body)
        );

        cleanup_created_session(&f.pool, &body).await;
        delete_repo_permissions(&f.pool, f.repo_id).await;
        f.teardown().await;
    }

    /// An `.rpm` whose header the server refuses to index: 3,300 files all
    /// naming one 20 KB dirname (a ~40 KB header expanding to ~64 MiB).
    fn over_limit_rpm() -> Vec<u8> {
        {
            let files = 3_300u32;
            let mut store = Vec::new();
            for _ in 0..files {
                store.extend_from_slice(b"a\0");
            }
            let dir_off = store.len() as u32;
            store.extend_from_slice(b"/usr/bin/");
            store.extend(std::iter::repeat_n(b'd', 20 * 1024));
            store.push(0);
            let idx_off = store.len() as u32;
            store.extend(std::iter::repeat_n(0u8, files as usize * 4));
            let entries: [(u32, u32, u32, u32); 3] = [
                (1117, 8, 0, files),       // BASENAMES
                (1118, 8, dir_off, 1),     // DIRNAMES
                (1116, 4, idx_off, files), // DIRINDEXES
            ];
            let mut p = vec![0u8; 96];
            p[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
            p[4] = 3;
            p.extend_from_slice(&[0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            p.extend_from_slice(&[0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0]);
            p.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            p.extend_from_slice(&(store.len() as u32).to_be_bytes());
            for (tag, ty, off, count) in entries {
                for v in [tag, ty, off, count] {
                    p.extend_from_slice(&v.to_be_bytes());
                }
            }
            p.extend_from_slice(&store);
            p
        }
    }

    /// Drive create (optionally as a replication session carrying its own
    /// `(format, metadata)`, optionally as an admin, which makes such a
    /// session trusted), one chunk and complete for `payload`; returns the
    /// completion status/body, whether the content key exists afterwards and
    /// the repository's artifact row count.
    async fn chunked_upload(
        f: &tdh::Fixture,
        payload: &[u8],
        path: &str,
        replication_metadata: Option<(&str, serde_json::Value)>,
        as_admin: bool,
    ) -> (StatusCode, bytes::Bytes, bool, i64) {
        let auth = || {
            let mut auth = tdh::make_auth(f.user_id, &f.username);
            auth.is_admin = as_admin;
            auth
        };
        use sha2::{Digest, Sha256};
        let checksum = hex::encode(Sha256::digest(payload));
        let extra = match &replication_metadata {
            Some((format, metadata)) => serde_json::json!({
                "artifact_metadata_format": format,
                "artifact_metadata": metadata,
            }),
            None => serde_json::json!({}),
        };
        let (status, resp) = f
            .chunked_upload_as(auth(), path, payload, extra, replication_metadata.is_some())
            .await;
        let key = crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
            &checksum,
        );
        let stored = f.storage_dir.join(&key).exists();
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .unwrap();
        (status, resp, stored, rows)
    }

    /// #3801: an over-limit `.rpm` is rejected with 400 at chunked
    /// completion, BEFORE the reassembled bytes are stored: no object at the
    /// content key, no artifact row.
    #[tokio::test]
    async fn complete_rejects_over_limit_rpm_before_storing() {
        let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
            return;
        };
        let (status, body, stored, rows) = chunked_upload(
            &f,
            &over_limit_rpm(),
            "hostile-1.0-1.noarch.rpm",
            None,
            false,
        )
        .await;
        f.teardown().await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "over-limit RPM must be refused: {}",
            String::from_utf8_lossy(&body)
        );
        assert!(!stored, "nothing may be stored for a refused RPM");
        assert_eq!(rows, 0, "no artifact row for a refused RPM");
    }

    /// A plain writer (not admin, not a service account) cannot skip the
    /// parse by sending the client-set replication header with its own
    /// metadata — including a forged repodata block, which would otherwise
    /// render verbatim past every budget.
    #[tokio::test]
    async fn complete_parses_untrusted_replication_sessions() {
        let Some(f) = tdh::Fixture::setup("local", "rpm").await else {
            return;
        };
        let forged = serde_json::json!({
            "name": "hostile",
            "repodata": {"v": 1, "header_start": 0, "header_end": 0,
                         "provides": [{"name": "forged"}]},
        });
        let (status, body, stored, rows) = chunked_upload(
            &f,
            &over_limit_rpm(),
            "hostile-1.0-1.noarch.rpm",
            Some(("rpm", forged)),
            false,
        )
        .await;
        f.teardown().await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "an untrusted replication session is still parsed: {}",
            String::from_utf8_lossy(&body)
        );
        assert!(!stored);
        assert_eq!(rows, 0);
    }

    /// Complete `.safetensors` bytes into a fresh Mlmodel repo through the
    /// chunked flow; returns the completion status and the recorded
    /// `(format, metadata)` row, if any.
    async fn chunked_safetensors_upload(
        replication_metadata: Option<(&str, serde_json::Value)>,
        as_admin: bool,
    ) -> Option<(StatusCode, Option<(String, serde_json::Value)>)> {
        let f = tdh::Fixture::setup("local", "mlmodel").await?;
        let header = serde_json::json!({
            "w": {"dtype": "BF16", "shape": [3, 5], "data_offsets": [0, 30]}
        });
        let payload = crate::formats::mlmodel::safetensors_fixture(&header, 30);
        let path = "models/tiny/versions/1/artifacts/model.safetensors";
        let (status, body, _stored, _rows) =
            chunked_upload(&f, &payload, path, replication_metadata, as_admin).await;
        let row: Option<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT am.format, am.metadata FROM artifact_metadata am \
             JOIN artifacts a ON a.id = am.artifact_id \
             WHERE a.repository_id = $1 AND a.path = $2",
        )
        .bind(f.repo_id)
        .bind(path)
        .fetch_optional(&f.pool)
        .await
        .unwrap();
        f.teardown().await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        Some((status, row))
    }

    /// #2382: a `.safetensors` file completed through the chunked flow into
    /// an Mlmodel repository gets its header summary recorded, exactly as
    /// the direct upload path does.
    #[tokio::test]
    async fn complete_records_safetensors_header_metadata_for_mlmodel() {
        let Some((_, row)) = chunked_safetensors_upload(None, false).await else {
            return;
        };
        let (format, metadata) = row.expect("safetensors metadata recorded");
        assert_eq!(format, "mlmodel");
        assert_eq!(metadata["safetensors"]["total_parameters"], 15);
        assert_eq!(
            metadata["safetensors"]["tensors"]["w"]["shape"],
            serde_json::json!([3, 5])
        );
    }

    /// A TRUSTED (admin) replication session carrying the source row's
    /// metadata keeps it verbatim: no extraction runs over it.
    #[tokio::test]
    async fn complete_keeps_trusted_replication_metadata_for_safetensors() {
        let source = serde_json::json!({"source": "x"});
        let Some((_, row)) =
            chunked_safetensors_upload(Some(("mlmodel", source.clone())), true).await
        else {
            return;
        };
        let (format, metadata) = row.expect("replicated metadata recorded");
        assert_eq!(format, "mlmodel");
        assert_eq!(metadata, source, "the source row's metadata wins");
    }

    /// An UNTRUSTED session's client-supplied document, including a forged
    /// `safetensors` block, is replaced by the server-derived summary.
    #[tokio::test]
    async fn complete_replaces_untrusted_client_metadata_for_safetensors() {
        let forged = serde_json::json!({"safetensors": {"total_parameters": 1}});
        let Some((_, row)) = chunked_safetensors_upload(Some(("mlmodel", forged)), false).await
        else {
            return;
        };
        let (_, metadata) = row.expect("metadata recorded");
        assert_eq!(metadata["safetensors"]["total_parameters"], 15);
    }

    #[test]
    fn safetensors_extraction_skips_trusted_replication_metadata() {
        use crate::models::repository::RepositoryFormat;
        let path = "models/m/versions/1/artifacts/model.safetensors";
        assert!(safetensors_extraction_applies(
            &RepositoryFormat::Mlmodel,
            path,
            false
        ));
        assert!(!safetensors_extraction_applies(
            &RepositoryFormat::Mlmodel,
            path,
            true
        ));
        assert!(!safetensors_extraction_applies(
            &RepositoryFormat::Generic,
            path,
            false
        ));
    }

    #[tokio::test]
    async fn complete_uses_repo_scoped_storage_and_writes_to_content_addressed_key() {
        // End-to-end: create session, upload one chunk equal to the full
        // file, complete. Drives `complete()` past `complete_session` and
        // through the new `storage_for_repo` + `storage_key_from_checksum`
        // path (lines 364-385). Asserts the bytes land at the hashed key
        // under the repo storage dir and that a subsequent download finds
        // them via the same backend.
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };

        // Compute checksum of test payload up front -- complete_session
        // verifies the temp-file SHA256 matches.
        let payload: &[u8] = b"chunked-upload-test-bytes-for-1168";
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let checksum = hex::encode(hasher.finalize());

        // 1) Create session via the handler.
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let create_req = create_session_req(&serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": "bundles/test.bin",
            "total_size": payload.len() as i64,
            "checksum_sha256": checksum,
            "chunk_size": 1024 * 1024_i64, // 1 MB, so total fits in one chunk
        }));
        let (status, body) = tdh::send(app, create_req).await;
        assert_eq!(status, StatusCode::CREATED, "create_session must succeed");
        let create_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let session_id: Uuid =
            serde_json::from_value(create_resp["session_id"].clone()).expect("session_id");

        // 2) PATCH chunk index 0 with the full payload.
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let req = axum::http::Request::builder()
            .method("PATCH")
            .uri(format!("/{}", session_id))
            .header(
                "content-range",
                format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
            )
            .header("content-type", "application/octet-stream")
            .body(axum::body::Body::from(payload.to_vec()))
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "chunk PATCH must succeed; body: {}",
            String::from_utf8_lossy(&body)
        );

        // 3) PUT /:session_id/complete -- runs the new code path.
        let mut events = f.state.event_bus.subscribe();
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/{}/complete", session_id))
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = tdh::send(app, req).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "complete must succeed; body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            upload_session_row_counts(&f.pool, session_id).await,
            (1, 1),
            "regular completed upload sessions remain queryable for client status"
        );
        // #3939: the completion writes its own artifacts row, so it must fire
        // that row's one artifact.uploaded itself.
        let artifact_id = tdh::artifact_id_at(&f.pool, f.repo_id, "bundles/test.bin").await;
        tdh::assert_one_artifact_uploaded_event(&mut events, f.repo_id, artifact_id);
        // #3918/#3922: the chunk was staged in the repository's backend (not
        // a replica-local temp file) and is purged once the upload completes.
        assert!(
            !f.storage_dir
                .join(upload_service::staged_chunk_key(session_id, 0))
                .exists(),
            "staged chunk must be purged after completion"
        );
        let purged: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT staging_purged_at FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("purge marker");
        assert!(purged.is_some(), "completion must record the staging purge");

        // 4) The new path uses content-addressable storage under the
        //    repo-scoped backend. Verify the bytes are there at the expected
        //    key (proves we no longer use the broken "uploads/<repo_id>/..."
        //    layout, regression for #1168 part 3).
        //
        // The storage key produced by `storage_key_from_checksum` is
        // hierarchical (`<hash[:2]>/<hash[2:4]>/<full-hash>`). For hierarchical
        // keys, `FilesystemStorage::key_to_path` does NOT prepend an extra
        // shard prefix (see #1073): keys containing `/` already distribute
        // themselves across directories, so the on-disk layout is simply
        // `<base>/<key>`. We assert the bytes land there with the right
        // content, and as a safety net, also verify the legacy "uploads/..."
        // path from before #1168 does NOT exist.
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &checksum,
            );
        let on_disk_path = f.storage_dir.join(&expected_key);
        assert!(
            on_disk_path.exists(),
            "expected hashed bytes at {} (issue #1168 part 3)",
            on_disk_path.display()
        );
        let read_back = std::fs::read(&on_disk_path).expect("read back");
        assert_eq!(
            read_back, payload,
            "bytes round-trip through content-addressable storage"
        );
        // Regression guard: the old (broken) path scheme must NOT be in use.
        let legacy_path = f
            .storage_dir
            .join("uploads")
            .join(f.repo_id.to_string())
            .join("bundles/test.bin");
        assert!(
            !legacy_path.exists(),
            "legacy uploads/<repo_id>/<path> layout must not be used after #1168"
        );

        // Clean up everything we wrote.
        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        f.teardown().await;
    }

    /// A session's staged payload: its single chunk object in the backend the
    /// repository resolves to (#3918). `exists` reads the object back rather
    /// than calling `exists`, which some tests fail on purpose.
    struct StagedPayload {
        storage: Arc<dyn crate::storage::StorageBackend>,
        key: String,
    }

    impl StagedPayload {
        async fn exists(&self) -> bool {
            self.storage.get(&self.key).await.is_ok()
        }
    }

    /// Stage a one-chunk, fully uploaded session directly in the database and
    /// the fixture repository's filesystem backend, so a completion can run
    /// straight to the lease — without needing an authorized create/PATCH
    /// first.
    async fn stage_completable_session(f: &tdh::Fixture, payload: &[u8]) -> (Uuid, StagedPayload) {
        stage_completable_session_at(f, payload, "authz/staged.bin").await
    }

    /// As [`stage_completable_session`], but at a caller-chosen artifact path.
    ///
    /// Content dedup and path immutability are different axes: since #3924 a
    /// completion onto an *occupied* path is a 409, so a test that means to
    /// exercise "same bytes, second session" has to stage the second session
    /// at its own coordinate or it is really testing the immutability gate.
    async fn stage_completable_session_at(
        f: &tdh::Fixture,
        payload: &[u8],
        artifact_path: &str,
    ) -> (Uuid, StagedPayload) {
        let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
            crate::storage::filesystem::FilesystemStorage::new(&f.storage_dir),
        );
        stage_completable_session_in(f, storage, payload, artifact_path).await
    }

    /// As [`stage_completable_session_at`], staging into `storage` (the
    /// backend the fixture repository was pointed at).
    async fn stage_completable_session_in(
        f: &tdh::Fixture,
        storage: Arc<dyn crate::storage::StorageBackend>,
        payload: &[u8],
        artifact_path: &str,
    ) -> (Uuid, StagedPayload) {
        let session_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO upload_sessions \
                 (id, user_id, repository_id, repository_key, artifact_path, \
                  total_size, chunk_size, total_chunks, completed_chunks, \
                  bytes_received, checksum_sha256, temp_file_path, status, \
                  staged_in_storage, staging_storage_backend, staging_storage_path) \
             SELECT $1, $2, $3, $4, $7, $5, 1048576, 1, 1, $5, $6, \
                    'upload-staging', 'in_progress', TRUE, \
                    r.storage_backend, r.storage_path \
             FROM repositories r WHERE r.id = $3",
        )
        .bind(session_id)
        .bind(f.user_id)
        .bind(f.repo_id)
        .bind(&f.repo_key)
        .bind(payload.len() as i64)
        .bind(sha256_hex(payload))
        .bind(artifact_path)
        .execute(&f.pool)
        .await
        .expect("insert staged session");

        let key = upload_service::staged_chunk_key(session_id, 0);
        crate::storage::StorageBackend::put(
            storage.as_ref(),
            &key,
            Bytes::copy_from_slice(payload),
        )
        .await
        .expect("stage chunk");
        (session_id, StagedPayload { storage, key })
    }

    /// Point the fixture repository at an observable registered backend while
    /// preserving the fixture's database, auth, and permission setup.
    async fn state_with_complete_recording_storage(
        f: &tdh::Fixture,
        storage: Arc<CompleteRecordingStorage>,
    ) -> crate::api::SharedState {
        const BACKEND_NAME: &str = "chunked-complete-recording";

        sqlx::query("UPDATE repositories SET storage_backend = $1 WHERE id = $2")
            .bind(BACKEND_NAME)
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("point fixture repository at recording backend");

        let mut backends: HashMap<String, Arc<dyn crate::storage::StorageBackend>> = HashMap::new();
        backends.insert(BACKEND_NAME.to_string(), storage);

        let mut state = (*f.state).clone();
        state.storage_registry = Arc::new(crate::storage::StorageRegistry::new(
            backends,
            BACKEND_NAME.to_string(),
        ));
        Arc::new(state)
    }

    async fn assert_completion_is_retryable(
        f: &tdh::Fixture,
        session_id: Uuid,
        temp_path: &StagedPayload,
    ) {
        let (status, token, deadline): (
            String,
            Option<Uuid>,
            Option<chrono::DateTime<chrono::Utc>>,
        ) = sqlx::query_as(
            "SELECT status, state_token, committing_expires_at \
             FROM upload_sessions WHERE id = $1",
        )
        .bind(session_id)
        .fetch_one(&f.pool)
        .await
        .expect("read released completion lease");
        assert_eq!(
            status, "in_progress",
            "storage failure must release the lease"
        );
        assert!(token.is_none(), "released lease must clear its state token");
        assert!(
            deadline.is_none(),
            "released lease must clear its committing deadline"
        );
        assert!(
            temp_path.exists().await,
            "storage failure must retain the staged payload for retry"
        );
    }

    async fn cleanup_staged_session(f: &tdh::Fixture, session_id: Uuid, temp_path: &StagedPayload) {
        let _ = temp_path.storage.delete(&temp_path.key).await;
        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
    }

    /// A database error from the final `committing -> completed` update happens
    /// after the artifact is durable and the temp file is gone. It must produce
    /// a non-success response and leave a terminal session instead of logging
    /// the error and returning 200 with the row still `committing`.
    #[tokio::test]
    async fn finalize_database_error_marks_committing_session_failed() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload: &[u8] = b"post-artifact-finalize-db-error";
        let (session_id, temp_path) = stage_completable_session(&f, payload).await;
        let session = UploadService::complete_session(&f.pool, session_id, f.user_id)
            .await
            .expect("claim completion lease");

        // Synthesize the error result from finalize_completed while keeping the
        // fixture pool healthy so the token-fenced failure transition itself is
        // observable.
        let err = settle_completed_session(
            &f.pool,
            &session,
            Err(UploadError::Database(sqlx::Error::PoolClosed)),
        )
        .await
        .expect_err("a failed terminal update must not report success");
        // A closed pool is a database outage, which answers a retryable 503
        // since #4765 (it was 500); either way, never a 200.
        assert_eq!(
            err.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the handler must not return 200 after losing the terminal update"
        );

        let (status, token, deadline, message): (
            String,
            Option<Uuid>,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT status, state_token, committing_expires_at, error_message \
             FROM upload_sessions WHERE id = $1",
        )
        .bind(session_id)
        .fetch_one(&f.pool)
        .await
        .expect("read terminal session state");
        assert_eq!(status, "failed");
        assert!(
            token.is_none(),
            "terminal failure must clear the lease token"
        );
        assert!(
            deadline.is_none(),
            "terminal failure must clear the lease deadline"
        );
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("session completion update failed")),
            "terminal failure must explain the post-artifact database error"
        );
        // #3922: the handler's post-failure hook reclaims a terminally failed
        // session's staged chunks at once instead of leaving them behind.
        assert!(temp_path.exists().await);
        reclaim_failed_session_staging(&f.state, session_id).await;
        assert!(
            !temp_path.exists().await,
            "#3922: a terminally failed completion must reclaim its staged chunks"
        );
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        f.teardown().await;
    }

    /// #6971: the artifact transaction now also moves the session to
    /// `completed`, so a failure in the post-commit format-metadata write can
    /// no longer use the token-guarded `fail_committing` (it matches nothing).
    /// It must still answer 500 and leave the session `failed` with the cause,
    /// not a 409 "lease lost" over a session that reads `completed`.
    #[tokio::test]
    async fn post_commit_metadata_failure_answers_500_and_fails_the_session() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (session_id, staged) =
            stage_completable_session_at(&f, b"post-commit-metadata", "meta/fail.bin").await;
        let session = UploadService::complete_session(&f.pool, session_id, f.user_id)
            .await
            .expect("claim completion lease");
        // What the fenced artifact transaction leaves behind on commit.
        assert!(UploadService::finalize_completed(&f.pool, &session)
            .await
            .expect("finalize"));
        assert!(
            !UploadService::fail_committing(&f.pool, &session, "unused")
                .await
                .expect("fail_committing query"),
            "the lease token is gone once the session is completed"
        );

        let response = fail_after_completed_commit(
            &f.pool,
            session_id,
            "artifact metadata write failed: scripted",
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let (status, message): (String, Option<String>) =
            sqlx::query_as("SELECT status, error_message FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("read session");
        assert_eq!(status, "failed");
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("artifact metadata write failed")),
            "the failure records its cause, got {message:?}"
        );
        // A failed session is reclaimed like any other terminal failure.
        assert!(staged.exists().await);
        reclaim_failed_session_staging(&f.state, session_id).await;
        assert!(!staged.exists().await);

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// #6971: on the stale label-index replication path the session is
    /// finalized outside any artifact transaction. A completer whose lease was
    /// reclaimed (`finalize_completed` -> `Ok(false)`) must answer 409, leave
    /// the new owner's session untouched, and not purge its staged chunks.
    #[tokio::test]
    async fn stale_label_index_finish_with_a_lost_lease_answers_409_and_keeps_chunks() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (session_id, staged) =
            stage_completable_session_at(&f, b"stale-label-index", "proto/_labels").await;
        let stale = UploadService::complete_session(&f.pool, session_id, f.user_id)
            .await
            .expect("claim completion lease");
        sqlx::query(
            "UPDATE upload_sessions \
             SET committing_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
        )
        .bind(session_id)
        .execute(&f.pool)
        .await
        .expect("expire lease");
        let fresh = UploadService::complete_session(&f.pool, session_id, f.user_id)
            .await
            .expect("reclaim lease");
        assert_ne!(stale.state_token, fresh.state_token);

        let settled = settle_completed_session(&f.pool, &stale, Ok(false))
            .await
            .expect_err("a lost lease is not a success");
        assert_eq!(settled.status(), StatusCode::CONFLICT);

        let response = finish_stale_label_index_replication(
            &f.state,
            &stale,
            staged.storage.as_ref(),
            Uuid::new_v4(),
            1,
            "0".repeat(64),
            false,
        )
        .await
        .expect_err("a stale completer must not report success");
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let (status, token): (String, Option<Uuid>) =
            sqlx::query_as("SELECT status, state_token FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("read session");
        assert_eq!(status, "committing", "the new owner still holds the lease");
        assert_eq!(token, fresh.state_token);
        assert!(
            staged.exists().await,
            "the new owner's staged chunks are kept"
        );

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    fn complete_req(session_id: Uuid) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/{}/complete", session_id))
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// #3924: the chunked completion path must enforce the same immutability
    /// rule as the single `PUT`. It committed the artifact through a bare
    /// `INSERT ... ON CONFLICT (repository_id, path) DO UPDATE`, so it
    /// silently replaced the content at an occupied coordinate while
    /// `PUT /repositories/{key}/artifacts/{path}` returned 409 for the very
    /// same write. This is the data-loss half: DIFFERENT bytes onto an
    /// occupied path.
    #[tokio::test]
    async fn complete_refuses_to_overwrite_an_occupied_immutable_path() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let first_payload: &[u8] = b"chunked immutability original bytes";
        let second_payload: &[u8] = b"chunked immutability REPLACEMENT bytes";
        let path = "authz/immutable-target.bin";

        let (first_session, first_temp) =
            stage_completable_session_at(&f, first_payload, path).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(first_session)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "first completion must take the coordinate: {}",
            String::from_utf8_lossy(&body)
        );

        let (second_session, second_temp) =
            stage_completable_session_at(&f, second_payload, path).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(second_session)).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "completing onto an occupied immutable path must be 409, not a \
             silent overwrite: {}",
            String::from_utf8_lossy(&body)
        );

        let stored: String = sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(f.repo_id)
        .bind(path)
        .fetch_one(&f.pool)
        .await
        .expect("read the occupying artifact");
        assert_eq!(
            stored,
            sha256_hex(first_payload),
            "the rejected completion must leave the original content in place"
        );

        // A 409 becomes a legal write once the occupying artifact is deleted,
        // so the gate releases the lease instead of failing the session.
        assert_completion_is_retryable(&f, second_session, &second_temp).await;

        cleanup_staged_session(&f, first_session, &first_temp).await;
        cleanup_staged_session(&f, second_session, &second_temp).await;
        f.teardown().await;
    }

    /// GHSA-7jgx-44vm-93pr: a chunked upload that revives a deleted path with
    /// new bytes starts a fresh upload hold. The deleted row's hold had
    /// lapsed, and the revived row used to keep it, so the new bytes were
    /// served at once.
    #[tokio::test]
    async fn complete_over_a_deleted_path_starts_a_fresh_hold() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        tdh::enable_proxy_quarantine(&f.pool, f.repo_id, 60).await;
        let path = "held/reuploaded.bin";

        let (first_session, first_temp) =
            stage_completable_session_at(&f, b"chunked hold first bytes", path).await;
        let app = upload_router_with_auth(f.state.clone(), tdh::make_auth(f.user_id, &f.username));
        let (first, _) = tdh::send(app, complete_req(first_session)).await;
        let (id, first_status, _) = tdh::live_hold_at(&f.pool, f.repo_id, path)
            .await
            .expect("first completion stored");
        // The first bytes' hold has lapsed; then the artifact is deleted.
        sqlx::query(
            "UPDATE artifacts SET quarantine_until = NOW() - INTERVAL '1 minute', \
             is_deleted = true WHERE id = $1",
        )
        .bind(id)
        .execute(&f.pool)
        .await
        .expect("lapse and delete");

        let (second_session, second_temp) =
            stage_completable_session_at(&f, b"chunked hold OTHER bytes", path).await;
        let app = upload_router_with_auth(f.state.clone(), tdh::make_auth(f.user_id, &f.username));
        let (second, body) = tdh::send(app, complete_req(second_session)).await;
        let revived = tdh::live_hold_at(&f.pool, f.repo_id, path).await;
        cleanup_staged_session(&f, first_session, &first_temp).await;
        cleanup_staged_session(&f, second_session, &second_temp).await;
        f.teardown().await;

        assert_eq!(first, StatusCode::OK);
        assert_eq!(
            first_status.as_deref(),
            Some("quarantined"),
            "control: held"
        );
        assert_eq!(
            second,
            StatusCode::OK,
            "revive: {}",
            String::from_utf8_lossy(&body)
        );
        let (revived_id, status, until) = revived.expect("the revived row");
        assert_eq!(revived_id, id, "the tombstone row is revived");
        assert_eq!(status.as_deref(), Some("quarantined"));
        assert!(
            tdh::is_fresh_hour_hold(until),
            "new bytes must start a fresh hold, got {until:?}"
        );
    }

    /// A chunked upload that revives a deleted path with other bytes stamps
    /// `content_updated_at` (artifact-keeper-web#1042)
    #[tokio::test]
    async fn complete_over_a_deleted_path_sets_content_updated_at_1042() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let path = "replaced/install.sh";
        let mut stamps = Vec::new();
        let mut sessions = Vec::new();
        for payload in [&b"chunked first bytes"[..], b"chunked OTHER bytes"] {
            sqlx::query(
                "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND path = $2",
            )
            .bind(f.repo_id)
            .bind(path)
            .execute(&f.pool)
            .await
            .expect("delete");
            let (session, temp) = stage_completable_session_at(&f, payload, path).await;
            let app =
                upload_router_with_auth(f.state.clone(), tdh::make_auth(f.user_id, &f.username));
            let (status, body) = tdh::send(app, complete_req(session)).await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            let stamp: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "SELECT content_updated_at FROM artifacts WHERE repository_id = $1 AND path = $2",
            )
            .bind(f.repo_id)
            .bind(path)
            .fetch_one(&f.pool)
            .await
            .expect("row");
            stamps.push(stamp);
            sessions.push((session, temp));
        }
        for (session, temp) in &sessions {
            cleanup_staged_session(&f, *session, temp).await;
        }
        f.teardown().await;
        assert_eq!(stamps[0], None, "first completion");
        assert!(stamps[1].is_some(), "other bytes over the deleted row");
    }

    /// #3924's literal reproduction: the *same* content re-completed onto the
    /// same occupied path. It returned 200 and overwrote; the single-`PUT`
    /// path answers 409 for this because the live-overwrite check compares
    /// coordinates, not bytes. Pinned separately from the different-bytes
    /// case above so a future relaxation of one cannot quietly take the
    /// other with it.
    #[tokio::test]
    async fn complete_refuses_an_identical_republish_of_an_occupied_path() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload: &[u8] = b"chunked immutability identical republish";
        let path = "authz/immutable-identical.bin";

        let (first_session, first_temp) = stage_completable_session_at(&f, payload, path).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, _) = tdh::send(app, complete_req(first_session)).await;
        assert_eq!(status, StatusCode::OK, "first completion must succeed");

        let (second_session, second_temp) = stage_completable_session_at(&f, payload, path).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(second_session)).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "an identical republish onto an occupied path is still a 409 on \
             the single-PUT path, so the chunked path must agree: {}",
            String::from_utf8_lossy(&body)
        );

        cleanup_staged_session(&f, first_session, &first_temp).await;
        cleanup_staged_session(&f, second_session, &second_temp).await;
        f.teardown().await;
    }

    /// `PUT /api/v1/uploads/{id}/complete` with `If-Match` / `If-None-Match`.
    fn conditional_complete_req(
        session_id: Uuid,
        header: &'static str,
        value: &str,
    ) -> axum::http::Request<axum::body::Body> {
        let mut req = complete_req(session_id);
        req.headers_mut().insert(
            header,
            axum::http::HeaderValue::from_str(value).expect("header value"),
        );
        req
    }

    async fn live_checksum_at(f: &tdh::Fixture, path: &str) -> Option<String> {
        sqlx::query_scalar(
            "SELECT checksum_sha256 FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(f.repo_id)
        .bind(path)
        .fetch_optional(&f.pool)
        .await
        .expect("read live artifact")
    }

    /// #4989: chunked completion ignored `If-Match` / `If-None-Match`, so a
    /// client's compare-and-swap through the chunked flow was a blind write:
    /// `If-Match` on a free path committed, `If-None-Match: *` on an occupied
    /// one answered the immutability 409 instead of 412, and a matched
    /// `If-Match` could not replace the artifact it named. The completion now
    /// applies the whole-body `PUT`'s rule (#4186): 412 `PRECONDITION_FAILED`
    /// on a mismatch with nothing written and the session left completable,
    /// a matched `If-Match` replaces the live artifact, and a malformed
    /// header is a 400.
    #[tokio::test]
    async fn complete_honours_if_match_and_if_none_match_4989() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let original: &[u8] = b"chunked precondition original 4989";
        let replacement: &[u8] = b"chunked precondition REPLACEMENT 4989";
        let path = "cas4989/target.bin";
        let free = "cas4989/free.bin";
        let send = |req| {
            let app =
                upload_router_with_auth(f.state.clone(), tdh::make_auth(f.user_id, &f.username));
            tdh::send(app, req)
        };
        let mut staged = Vec::new();

        // If-Match on a path no artifact holds: 412, nothing committed.
        let (session, temp) = stage_completable_session_at(&f, original, free).await;
        let (status, body) = send(conditional_complete_req(session, "if-match", "*")).await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_FAILED,
            "If-Match * on a free path: {}",
            String::from_utf8_lossy(&body)
        );
        let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON error body");
        assert_eq!(json["code"], "PRECONDITION_FAILED");
        assert_eq!(live_checksum_at(&f, free).await, None, "nothing committed");
        assert_completion_is_retryable(&f, session, &temp).await;
        // The same session commits once its precondition holds.
        let (status, _) = send(conditional_complete_req(session, "if-none-match", "*")).await;
        assert_eq!(status, StatusCode::OK, "If-None-Match * on a free path");
        staged.push((session, temp));

        // Occupy `path` unconditionally.
        let (session, temp) = stage_completable_session_at(&f, original, path).await;
        let (status, _) = send(complete_req(session)).await;
        assert_eq!(status, StatusCode::OK, "first completion takes the path");
        staged.push((session, temp));
        let original_etag = format!("\"{}\"", sha256_hex(original));

        let (session, temp) = stage_completable_session_at(&f, replacement, path).await;
        for (header, value, want) in [
            ("if-none-match", "*", StatusCode::PRECONDITION_FAILED),
            (
                "if-match",
                "\"0000000000000000000000000000000000000000000000000000000000000000\"",
                StatusCode::PRECONDITION_FAILED,
            ),
            ("if-match", "not-an-entity-tag", StatusCode::BAD_REQUEST),
        ] {
            let (status, body) = send(conditional_complete_req(session, header, value)).await;
            assert_eq!(
                status,
                want,
                "{header}: {value}: {}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(
                live_checksum_at(&f, path).await.as_deref(),
                Some(sha256_hex(original).as_str()),
                "{header}: {value} must leave the original in place"
            );
            assert_completion_is_retryable(&f, session, &temp).await;
        }

        // A matched If-Match is a compare-and-swap: it replaces the original.
        let (status, body) = send(conditional_complete_req(
            session,
            "if-match",
            &original_etag,
        ))
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "matched If-Match: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            live_checksum_at(&f, path).await.as_deref(),
            Some(sha256_hex(replacement).as_str()),
            "the matched If-Match replaced the artifact it named"
        );
        // The replaced object has no row left: it is a storage GC candidate.
        let original_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(original),
            );
        let candidates: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_gc_candidates \
             WHERE storage_key = $1 AND source_repository_id = $2",
        )
        .bind(&original_key)
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .expect("count GC candidates");
        assert_eq!(candidates, 1, "the replaced object is journalled for GC");
        staged.push((session, temp));

        let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await;
        for (session, temp) in &staged {
            cleanup_staged_session(&f, *session, temp).await;
        }
        f.teardown().await;
    }

    #[tokio::test]
    async fn complete_skips_put_file_for_existing_content_addressed_object() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;
        let payload = b"chunked completion deduplication payload";

        let (first_session, first_temp_path) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/staged.bin").await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(first_session)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "first completion must write the object: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(storage.put_file_calls(), 1, "first completion writes once");
        assert!(
            !first_temp_path.exists().await,
            "successful completion removes the staged payload"
        );
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );
        assert_eq!(
            storage.content(&expected_key),
            Some(Bytes::copy_from_slice(payload)),
            "first completion must write the payload at its content-addressed key"
        );

        // Own coordinate: the point here is content dedup, not the #3924
        // immutability gate that an occupied path would trip.
        let (second_session, second_temp_path) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/staged-second.bin")
                .await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(second_session)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "second completion must still finalize its artifact row: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            storage.put_file_calls(),
            1,
            "existing content-addressed object must not be written again"
        );
        assert!(
            !second_temp_path.exists().await,
            "deduplicated completion still removes its staged payload"
        );

        cleanup_staged_session(&f, first_session, &first_temp_path).await;
        cleanup_staged_session(&f, second_session, &second_temp_path).await;
        f.teardown().await;
    }

    /// #4980: a completion whose content-addressed key a storage GC pass holds
    /// a fresh delete lease on must not commit (the delete may land after the
    /// row): it answers a retryable 503, commits no row and releases the
    /// lease, and the same session completes once the lease is gone.
    #[tokio::test]
    async fn complete_waits_out_a_gc_delete_lease_then_refuses_retryably_4980() {
        // Serialized with the storage GC tests, which age and sweep
        // `oci_gc_candidates` cluster-wide and would lapse the seeded lease.
        let _serial = crate::services::storage_gc_service::storage_gc_test_guard().await;
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;
        let payload = b"chunked completion behind a gc delete lease";
        let (first_session, first_temp_path) =
            stage_completable_session_in(&f, storage.clone(), payload, "gc/first.bin").await;
        let app = upload_router_with_auth(state.clone(), tdh::make_auth(f.user_id, &f.username));
        let (status, body) = tdh::send(app, complete_req(first_session)).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        let key = crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
            &sha256_hex(payload),
        );
        let (backend, path): (String, String) =
            sqlx::query_as("SELECT storage_backend, storage_path FROM repositories WHERE id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .expect("repo");
        let scope = crate::services::storage_gc_service::oci_gc_candidate_scope(
            &crate::storage::StorageLocation { backend, path },
        );
        // GC's orphan-key claim journals a key it is deleting this way.
        sqlx::query(
            "INSERT INTO oci_gc_candidates (storage_key, storage_backend, storage_path) \
             VALUES ($1, $2, $3)",
        )
        .bind(&key)
        .bind(&scope.backend)
        .bind(&scope.path)
        .execute(&f.pool)
        .await
        .expect("gc delete lease");

        let (second_session, second_temp_path) =
            stage_completable_session_in(&f, storage.clone(), payload, "gc/second.bin").await;
        let app = upload_router_with_auth(state.clone(), tdh::make_auth(f.user_id, &f.username));
        let (status, body) = tdh::send(app, complete_req(second_session)).await;
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = 'gc/second.bin' \
             AND NOT is_deleted",
        )
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .expect("rows");
        let session_status: String =
            sqlx::query_scalar("SELECT status FROM upload_sessions WHERE id = $1")
                .bind(second_session)
                .fetch_one(&f.pool)
                .await
                .expect("session");

        sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_key = $1")
            .bind(&key)
            .execute(&f.pool)
            .await
            .expect("lapse the lease");
        let app = upload_router_with_auth(state, tdh::make_auth(f.user_id, &f.username));
        let (retry_status, retry_body) = tdh::send(app, complete_req(second_session)).await;

        cleanup_staged_session(&f, first_session, &first_temp_path).await;
        cleanup_staged_session(&f, second_session, &second_temp_path).await;
        f.teardown().await;

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(rows, 0, "a refused completion commits no row");
        assert_ne!(
            session_status, "committing",
            "the commit lease is released for the retry"
        );
        assert_eq!(
            retry_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&retry_body)
        );
    }

    /// #3916: a chunked completion into an object-storage repository must
    /// reassemble the staged chunks **on the backend**, not in one full-size
    /// local scratch file. Local scratch is made unusable (STORAGE_PATH sits
    /// under a regular file), so before this change the completion failed with
    /// a 500 on the scratch spool. The second, deduplicated completion proves
    /// the read-only verification path writes nothing at all.
    #[tokio::test]
    async fn complete_streams_chunks_to_object_storage_without_local_scratch() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_streamed_assembly(true);
        let mut state = state_with_complete_recording_storage(&f, storage.clone()).await;

        let blocker = std::env::temp_dir().join(format!("ak3916-complete-{}", Uuid::new_v4()));
        std::fs::write(&blocker, b"not a directory").expect("write scratch blocker");
        Arc::get_mut(&mut state)
            .expect("freshly built state")
            .config
            .storage_path = blocker.join("storage").to_string_lossy().into_owned();

        let payload = b"chunked completion streams staged chunks to object storage";
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );
        let (session_id, staged) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/streamed.bin").await;

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "completion must not need local scratch: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            storage.put_stream_calls(),
            1,
            "the chunks are assembled into the staging object with one native stream"
        );
        assert_eq!(
            storage.copy_calls(),
            1,
            "the staging object is promoted to the content-addressed key by copy"
        );
        assert_eq!(
            storage.put_file_calls(),
            0,
            "no local file write may happen on the streaming path"
        );
        assert_eq!(
            storage.content(&expected_key),
            Some(Bytes::copy_from_slice(payload)),
            "the payload must land at its content-addressed key"
        );
        assert!(
            !storage.contains(&upload_service::staged_assembly_key(session_id)),
            "the staging object must be deleted after promotion"
        );
        assert!(
            !staged.exists().await,
            "completed session must purge its staged chunks"
        );

        // Same bytes, second coordinate: the CAS object already exists, so
        // completion verifies the staged chunks read-only and performs no
        // second write or copy.
        let (second_session, second_staged) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/streamed-second.bin")
                .await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(second_session)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "deduplicated completion must still finalize: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            storage.put_stream_calls(),
            1,
            "existing content must not be assembled or written again"
        );
        assert_eq!(
            storage.copy_calls(),
            1,
            "existing content must not be copied again"
        );
        assert!(
            !second_staged.exists().await,
            "deduplicated completion still purges its staged chunks"
        );

        cleanup_staged_session(&f, session_id, &staged).await;
        cleanup_staged_session(&f, second_session, &second_staged).await;
        std::fs::remove_file(&blocker).ok();
        f.teardown().await;
    }

    /// #3916: a corrupt staged chunk on the streaming path is caught after the
    /// backend assembly, the staging object is deleted, and the session fails
    /// terminally with no content-addressed object left behind — the same
    /// guarantee the local assembly path gives before it writes.
    #[tokio::test]
    async fn complete_streaming_checksum_mismatch_leaves_no_object() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_streamed_assembly(true);
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;

        let payload = b"chunked completion streaming checksum mismatch";
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );
        let (session_id, staged) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/corrupt.bin").await;

        // Same length, different bytes: the size check passes, the digest does
        // not. This models a chunk that was staged corrupted.
        crate::storage::StorageBackend::put(
            storage.as_ref(),
            &staged.key,
            Bytes::from(vec![b'x'; payload.len()]),
        )
        .await
        .expect("corrupt the staged chunk");

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        let (session_status, message): (String, Option<String>) =
            sqlx::query_as("SELECT status, error_message FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("read session");
        let staged_exists = staged.exists().await;

        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(session_status, "failed");
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("checksum mismatch")),
            "the session must explain the checksum failure: {message:?}"
        );
        assert!(
            storage.content(&expected_key).is_none(),
            "a checksum mismatch must not leave bytes at the content-addressed key"
        );
        assert!(
            !storage.contains(&upload_service::staged_assembly_key(session_id)),
            "the failed assembly must delete its staging object"
        );
        assert!(!staged_exists, "the terminal session purges its chunks");

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// #3916: the deduplicated streaming path verifies the staged bytes too.
    /// A corrupt chunk must fail the session even though the existing
    /// content-addressed object is correct, and must leave that object alone.
    #[tokio::test]
    async fn complete_streaming_dedup_checksum_mismatch_keeps_existing_object() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_streamed_assembly(true);
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;

        let payload = b"chunked completion dedup checksum mismatch";
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );
        // The correct object is already present, so completion takes the
        // read-only verification path.
        crate::storage::StorageBackend::put(
            storage.as_ref(),
            &expected_key,
            Bytes::copy_from_slice(payload),
        )
        .await
        .expect("seed the existing object");

        let (session_id, staged) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/dedup-corrupt.bin")
                .await;
        crate::storage::StorageBackend::put(
            storage.as_ref(),
            &staged.key,
            Bytes::from(vec![b'x'; payload.len()]),
        )
        .await
        .expect("corrupt the staged chunk");

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        let (session_status, message): (String, Option<String>) =
            sqlx::query_as("SELECT status, error_message FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("read session");

        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(session_status, "failed");
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("checksum mismatch")),
            "the session must explain the checksum failure: {message:?}"
        );
        assert_eq!(
            storage.content(&expected_key),
            Some(Bytes::copy_from_slice(payload)),
            "verification must not touch the existing content-addressed object"
        );
        assert_eq!(
            storage.put_stream_calls(),
            0,
            "the deduplicated path must not assemble anything"
        );
        assert_eq!(
            storage.copy_calls(),
            0,
            "the deduplicated path must not copy"
        );
        assert!(
            !staged.exists().await,
            "the terminal session purges its chunks"
        );

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// #3916: a byte-count mismatch on the streaming path is retryable, like
    /// the local path: the lease is released, the chunks stay staged, and no
    /// content-addressed object or staging object is left behind.
    #[tokio::test]
    async fn complete_streaming_size_mismatch_releases_lease() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_streamed_assembly(true);
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;

        let payload = b"chunked completion streaming size mismatch";
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );
        let (session_id, staged) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/short.bin").await;
        sqlx::query("UPDATE upload_sessions SET total_size = total_size + 1 WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await
            .expect("inflate the declared size");

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            storage.content(&expected_key).is_none(),
            "a size mismatch must not write the content-addressed key"
        );
        assert!(
            !storage.contains(&upload_service::staged_assembly_key(session_id)),
            "the failed assembly must delete its staging object"
        );
        assert_completion_is_retryable(&f, session_id, &staged).await;

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// #3916: a failed promotion (`copy` from the staging object to the
    /// content-addressed key) is retryable like a failed local `put_file`:
    /// 500, the lease is released, the chunks stay staged, and neither the
    /// staging object nor a final object nor an artifact row is left behind.
    /// The retry then completes from the same chunks.
    #[tokio::test]
    async fn complete_streaming_copy_failure_is_retryable() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_streamed_assembly(true);
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;

        let payload = b"chunked completion streaming copy failure";
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );
        let (session_id, staged) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/copy-fail.bin").await;

        storage.set_fail_copy(true);
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state.clone(), auth);
        let (status, _body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            storage.content(&expected_key).is_none(),
            "a failed promotion must not leave a final object"
        );
        assert!(
            !storage.contains(&upload_service::staged_assembly_key(session_id)),
            "a failed promotion must delete its staging object"
        );
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(f.repo_id)
        .bind("authz/copy-fail.bin")
        .fetch_one(&f.pool)
        .await
        .expect("count rows");
        assert_eq!(rows, 0, "a failed promotion must not publish a row");
        assert_completion_is_retryable(&f, session_id, &staged).await;

        storage.set_fail_copy(false);
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the same session completes once the copy succeeds: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            storage.content(&expected_key),
            Some(Bytes::copy_from_slice(payload))
        );
        assert!(!storage.contains(&upload_service::staged_assembly_key(session_id)));

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// #3916 with #2516: on the streaming path the locked quota admission
    /// still runs in the transaction that inserts the row, so a completion
    /// over the repository quota answers 403, publishes no row, fails the
    /// session and leaves no staging object behind.
    #[tokio::test]
    async fn complete_streaming_quota_denial_publishes_no_row() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_streamed_assembly(true);
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;

        let payload = b"chunked completion streaming over quota";
        let (session_id, staged) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/over-quota.bin")
                .await;
        sqlx::query("UPDATE repositories SET quota_bytes = 1 WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("set a quota the payload exceeds");

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        let rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(f.repo_id)
        .bind("authz/over-quota.bin")
        .fetch_one(&f.pool)
        .await
        .expect("count rows");
        assert_eq!(rows, 0, "a quota denial must not publish a row");
        let session_status: String =
            sqlx::query_scalar("SELECT status FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("read session");
        assert_eq!(session_status, "failed");
        assert!(
            !storage.contains(&upload_service::staged_assembly_key(session_id)),
            "the denied completion must not leave its staging object"
        );
        assert!(
            !staged.exists().await,
            "the terminal session purges its chunks"
        );

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// #3517 on the backend most deployments actually run. The write-counting
    /// test above points the repository at a fake backend, so it cannot tell a
    /// working filesystem dedup from one that never fires. This completes the
    /// same payload twice against the real `FilesystemStorage` and asserts the
    /// CAS object was not rewritten: `put_file` stages and renames, so a
    /// second write would replace the directory entry and change the inode.
    #[tokio::test]
    async fn complete_does_not_rewrite_an_existing_filesystem_object() {
        use std::os::unix::fs::MetadataExt;

        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload = b"chunked completion filesystem deduplication payload";
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );
        let on_disk_path = f.storage_dir.join(&expected_key);

        let (first_session, first_temp_path) = stage_completable_session(&f, payload).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(first_session)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "first completion must write the object: {}",
            String::from_utf8_lossy(&body)
        );
        let first =
            std::fs::metadata(&on_disk_path).expect("first completion wrote the CAS object");
        assert_eq!(
            std::fs::read(&on_disk_path).expect("read the CAS object"),
            payload,
            "first completion must store the payload at its content-addressed key"
        );

        // Own coordinate: the point here is content dedup, not the #3924
        // immutability gate that an occupied path would trip.
        let (second_session, second_temp_path) =
            stage_completable_session_at(&f, payload, "authz/staged-second.bin").await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(second_session)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "second completion must still finalize its artifact row: {}",
            String::from_utf8_lossy(&body)
        );

        let second = std::fs::metadata(&on_disk_path).expect("CAS object still present");
        assert_eq!(
            first.ino(),
            second.ino(),
            "an existing filesystem CAS object must be reused, not rewritten"
        );
        assert_eq!(
            std::fs::read(&on_disk_path).expect("read the CAS object"),
            payload,
            "the deduplicated object must still hold the payload"
        );

        cleanup_staged_session(&f, first_session, &first_temp_path).await;
        cleanup_staged_session(&f, second_session, &second_temp_path).await;
        f.teardown().await;
    }

    /// #3517: a backend in Artifactory migration path mode answers `exists`
    /// from the legacy 1-level-sharded fallback key as well as the canonical
    /// one, so a hit is not proof the canonical key holds the bytes. Skipping
    /// the write there leaves the canonical key permanently unwritten and the
    /// artifact readable only while migration mode stays on.
    #[tokio::test]
    async fn complete_writes_when_an_exists_hit_may_be_a_migration_fallback() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_exists_may_match_fallback_key(true);
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;
        let payload = b"chunked completion migration fallback payload";
        let expected_key =
            crate::services::artifact_service::ArtifactService::storage_key_from_checksum(
                &sha256_hex(payload),
            );

        // Seed the canonical key so the guard sees an `exists` hit; a
        // migration-mode backend would have answered the same way for an
        // object that only exists under the fallback key.
        crate::storage::StorageBackend::put(
            storage.as_ref(),
            &expected_key,
            Bytes::copy_from_slice(payload),
        )
        .await
        .expect("seed the existence hit");

        let (session_id, temp_path) =
            stage_completable_session_in(&f, storage.clone(), payload, "authz/staged.bin").await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "completion must succeed: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            storage.put_file_calls(),
            1,
            "an exists hit that may be a migration fallback must still write the canonical key"
        );
        assert_eq!(
            storage.content(&expected_key),
            Some(Bytes::copy_from_slice(payload)),
            "the canonical key must hold the payload"
        );

        cleanup_staged_session(&f, session_id, &temp_path).await;
        f.teardown().await;
    }

    #[tokio::test]
    async fn complete_exists_failure_releases_lease_and_preserves_temp_file_for_retry() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;
        let (session_id, temp_path) = stage_completable_session_in(
            &f,
            storage.clone(),
            b"chunked exists failure retry payload",
            "authz/staged.bin",
        )
        .await;

        storage.set_fail_exists(true);
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state.clone(), auth);
        let (status, _body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            storage.put_file_calls(),
            0,
            "an exists failure must not fall through to a write"
        );
        assert_completion_is_retryable(&f, session_id, &temp_path).await;

        storage.set_fail_exists(false);
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "same session must complete after an exists failure: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            storage.put_file_calls(),
            1,
            "retry writes the retained payload"
        );
        assert!(
            !temp_path.exists().await,
            "successful retry cleans up staged payload"
        );

        cleanup_staged_session(&f, session_id, &temp_path).await;
        f.teardown().await;
    }

    #[tokio::test]
    async fn complete_put_file_failure_releases_lease_and_preserves_temp_file_for_retry() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;
        let (session_id, temp_path) = stage_completable_session_in(
            &f,
            storage.clone(),
            b"chunked put_file failure retry payload",
            "authz/staged.bin",
        )
        .await;

        storage.set_fail_put_file(true);
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state.clone(), auth);
        let (status, _body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            storage.put_file_calls(),
            1,
            "failed write is still observed"
        );
        assert_completion_is_retryable(&f, session_id, &temp_path).await;

        storage.set_fail_put_file(false);
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(state, auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "same session must complete after a put_file failure: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            storage.put_file_calls(),
            2,
            "retry performs a second write attempt"
        );
        assert!(
            !temp_path.exists().await,
            "successful retry cleans up staged payload"
        );

        cleanup_staged_session(&f, session_id, &temp_path).await;
        f.teardown().await;
    }

    #[test]
    fn legacy_session_is_gone_and_chunk_in_progress_stays_conflict() {
        let gone = map_upload_err(UploadError::LegacySession);
        assert_eq!(gone.status(), StatusCode::GONE);
        assert_eq!(
            map_upload_err(UploadError::ChunkInProgress(3)).status(),
            StatusCode::CONFLICT,
            "409 keeps its retryable chunk-in-progress meaning"
        );
    }

    /// A session created before the upgrade (bytes on one replica's disk)
    /// answers 410 on status, PATCH and complete, which the web UI and CLI
    /// treat as "drop the saved session and start a new one"; a 409 made them
    /// retry the dead session until it expired.
    #[tokio::test]
    async fn legacy_session_answers_gone_on_status_patch_and_complete() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload: &[u8] = b"legacy-session-bytes";
        let (session_id, staged) = stage_completable_session(&f, payload).await;
        sqlx::query("UPDATE upload_sessions SET staged_in_storage = FALSE WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await
            .expect("mark legacy");

        let requests = [
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/{}", session_id))
                .body(axum::body::Body::empty())
                .unwrap(),
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/{}", session_id))
                .header(
                    "content-range",
                    format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
                )
                .body(axum::body::Body::from(payload.to_vec()))
                .unwrap(),
            complete_req(session_id),
        ];
        for req in requests {
            let label = format!("{} {}", req.method(), req.uri());
            let auth = tdh::make_auth(f.user_id, &f.username);
            let app = upload_router_with_auth(f.state.clone(), auth);
            let (status, body) = tdh::send(app, req).await;
            assert_eq!(status, StatusCode::GONE, "{label}");
            assert!(
                String::from_utf8_lossy(&body).contains("earlier server version"),
                "{label}: body must explain why: {}",
                String::from_utf8_lossy(&body)
            );
        }

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// Session state after a completion attempt: (status, token, deadline).
    async fn lease_state(
        f: &tdh::Fixture,
        session_id: Uuid,
    ) -> (String, Option<Uuid>, Option<chrono::DateTime<chrono::Utc>>) {
        sqlx::query_as(
            "SELECT status, state_token, committing_expires_at \
             FROM upload_sessions WHERE id = $1",
        )
        .bind(session_id)
        .fetch_one(&f.pool)
        .await
        .expect("read lease state")
    }

    /// S4 (#3922 review): the shared pre-commit failure branch — used for a
    /// failed `BEGIN`, a quota-ledger error and an upsert error — releases the
    /// lease, keeps the staged chunks, answers 500, and leaves the session
    /// completable.
    #[tokio::test]
    async fn precommit_failure_releases_the_lease_and_keeps_the_staged_chunks() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload: &[u8] = b"precommit-failure-release-payload";
        let (session_id, staged) = stage_completable_session(&f, payload).await;
        let session = UploadService::complete_session(&f.pool, session_id, f.user_id)
            .await
            .expect("claim completion lease");

        let resp =
            release_after_precommit_failure(&f.pool, &session, "simulated BEGIN failure").await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let (status, token, deadline) = lease_state(&f, session_id).await;
        assert_eq!(status, "in_progress", "a pre-commit failure is retryable");
        assert!(
            token.is_none() && deadline.is_none(),
            "the lease is released"
        );
        assert!(
            staged.exists().await,
            "the staged chunks are kept for the retry"
        );

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the retried completion succeeds; body: {}",
            String::from_utf8_lossy(&body)
        );

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// S4 end to end: the artifact upsert fails (a path-scoped trigger
    /// raises), the handler releases the lease and keeps the staged chunks,
    /// and once the fault clears the same session completes.
    #[tokio::test]
    async fn complete_upsert_failure_is_retryable_without_reupload() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let path = format!("s4/upsert-fails-{}.bin", Uuid::new_v4().simple());
        let suffix = Uuid::new_v4().simple().to_string();
        let func = format!("ak_test_s4_fail_{suffix}");
        let trigger = format!("ak_test_s4_trg_{suffix}");
        let create_fn = format!(
            "CREATE FUNCTION {func}() RETURNS trigger AS $$ BEGIN \
               IF NEW.path = '{path}' THEN RAISE EXCEPTION 'injected upsert failure'; END IF; \
               RETURN NEW; END; $$ LANGUAGE plpgsql"
        );
        sqlx::query(sqlx::AssertSqlSafe(&*create_fn))
            .execute(&f.pool)
            .await
            .expect("create failing trigger function");
        let create_trg = format!(
            "CREATE TRIGGER {trigger} BEFORE INSERT ON artifacts \
             FOR EACH ROW EXECUTE FUNCTION {func}()"
        );
        sqlx::query(sqlx::AssertSqlSafe(&*create_trg))
            .execute(&f.pool)
            .await
            .expect("create failing trigger");

        let payload: &[u8] = b"upsert-failure-retry-payload";
        let (session_id, staged) = stage_completable_session_at(&f, payload, &path).await;
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, _body) = tdh::send(app, complete_req(session_id)).await;

        tdh::drop_test_trigger(&f.pool, "artifacts", &trigger, &func).await;

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let (state, token, deadline) = lease_state(&f, session_id).await;
        assert_eq!(
            state, "in_progress",
            "an upsert failure must not fail the session"
        );
        assert!(
            token.is_none() && deadline.is_none(),
            "the lease is released"
        );
        assert!(
            staged.exists().await,
            "the staged chunks survive for the retry"
        );

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the retried completion succeeds without re-uploading; body: {}",
            String::from_utf8_lossy(&body)
        );

        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;
    }

    /// The replication-retry cleanup deletes a stale replication session that
    /// staged its chunks in shared storage, and purges those chunks inline —
    /// the row it deletes was their only record besides the orphan queue.
    #[tokio::test]
    async fn stale_replication_session_cleanup_purges_storage_staged_chunks() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let path = "replication/stale-staged.bin";
        let (session_id, staged) =
            stage_completable_session_at(&f, b"stale replication bytes", path).await;
        sqlx::query("UPDATE upload_sessions SET is_replication = true WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await
            .expect("mark replication session");
        assert!(staged.exists().await);

        cleanup_stale_replication_upload_sessions(&f.state, f.repo_id, path).await;

        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .fetch_one(&f.pool)
            .await
            .expect("count");
        assert_eq!(rows, 0, "the stale replication session is removed");
        assert!(
            !staged.exists().await,
            "its storage-staged chunks are purged inline"
        );

        let _ = sqlx::query("DELETE FROM upload_staging_orphans WHERE session_id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        f.teardown().await;
    }

    /// Access revoked between staging the chunks and finalizing must deny the
    /// commit *and* release the completion lease. Returning while the session
    /// is still `committing` would wedge it for the full 6h lease TTL: retries
    /// get "completion already in progress" and cancel refuses to touch a live
    /// committer.
    #[tokio::test]
    async fn complete_releases_commit_lease_when_authorization_is_revoked() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload: &[u8] = b"authz-revoked-mid-upload";
        let (session_id, temp_path) = stage_completable_session(&f, payload).await;

        // Revoke: drop the fixture's role assignment and leave only a rule
        // that grants a different principal, so the caller is a non-member on
        // a ruled repo (403 under the deny-by-default choke-point).
        let _ = sqlx::query("DELETE FROM role_assignments WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await;
        grant_repo_permission(&f.pool, f.repo_id, Uuid::new_v4(), &["read", "write"]).await;
        f.state.permission_service.invalidate_cache();

        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, _body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a revoked writer must not be able to commit a staged session"
        );

        let (session_status, token): (String, Option<Uuid>) =
            sqlx::query_as("SELECT status, state_token FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("read session state");
        assert_eq!(
            session_status, "in_progress",
            "a denied commit must release the lease, not wedge the session in 'committing'"
        );
        assert!(token.is_none(), "a released lease must clear its token");

        // Not wedged: once access is restored the same session completes.
        grant_repo_permission(&f.pool, f.repo_id, f.user_id, &["read", "write"]).await;
        f.state.permission_service.invalidate_cache();
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = upload_router_with_auth(f.state.clone(), auth);
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the released session must still be completable; body: {}",
            String::from_utf8_lossy(&body)
        );

        drop(temp_path);
        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        delete_repo_permissions(&f.pool, f.repo_id).await;
        f.teardown().await;
    }

    /// #4420: opening a chunked-upload session against a remote repository
    /// answers 405 and against a virtual one 400, exactly as the native
    /// publish routes do, and leaves no session row behind. Hosted
    /// repositories are covered by `create_session_returns_201_for_existing_repo`.
    #[tokio::test]
    async fn create_session_rejects_remote_and_virtual_repositories() {
        for (repo_type, want, text) in [
            (
                "remote",
                StatusCode::METHOD_NOT_ALLOWED,
                "Cannot publish to a remote (proxy) repository",
            ),
            (
                "virtual",
                StatusCode::BAD_REQUEST,
                "Cannot publish to a virtual repository",
            ),
        ] {
            let Some(f) = tdh::Fixture::setup(repo_type, "debian").await else {
                return;
            };
            let app =
                upload_router_with_auth(f.state.clone(), tdh::make_auth(f.user_id, &f.username));
            let req = create_session_req(&serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": "pool/main/h/hello/hello_1.0_amd64.deb",
                "total_size": 16_i64,
                "checksum_sha256": "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
            }));
            let (status, body) = tdh::send(app, req).await;
            let sessions: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM upload_sessions WHERE repository_id = $1")
                    .bind(f.repo_id)
                    .fetch_one(&f.pool)
                    .await
                    .unwrap_or(-1);
            cleanup_created_session(&f.pool, &body).await;
            f.teardown().await;
            assert_eq!(
                status,
                want,
                "{repo_type}: body {}",
                String::from_utf8_lossy(&body)
            );
            assert!(
                String::from_utf8_lossy(&body).contains(text),
                "{repo_type}: the refusal must be the hosted-only gate's, got {}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(sessions, 0, "{repo_type}: no session may be opened");
        }
    }

    /// #4420: a session already staged against a remote repository (opened
    /// before the create-time gate existed) cannot be committed either. The
    /// completion answers 405, fails the session terminally (it can never
    /// become completable) and writes no artifact row.
    #[tokio::test]
    async fn complete_rejects_a_session_staged_in_a_remote_repository() {
        let Some(f) = tdh::Fixture::setup("remote", "generic").await else {
            return;
        };
        let payload: &[u8] = b"remote-shadow";
        let (session_id, staged) = stage_completable_session(&f, payload).await;
        let app = upload_router_with_auth(f.state.clone(), tdh::make_auth(f.user_id, &f.username));
        let (status, body) = tdh::send(app, complete_req(session_id)).await;
        let (session_status, error): (String, Option<String>) =
            sqlx::query_as("SELECT status, error_message FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .fetch_one(&f.pool)
                .await
                .expect("read session");
        let artifacts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifacts WHERE repository_id = $1")
                .bind(f.repo_id)
                .fetch_one(&f.pool)
                .await
                .expect("count artifacts");
        let staged_exists = staged.exists().await;
        cleanup_staged_session(&f, session_id, &staged).await;
        f.teardown().await;

        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert!(
            String::from_utf8_lossy(&body)
                .contains("Cannot publish to a remote (proxy) repository"),
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(session_status, "failed");
        assert_eq!(error.as_deref(), Some(NOT_HOSTED_SESSION_ERROR));
        assert!(
            !staged_exists,
            "the failed session's staged chunk must be reclaimed"
        );
        assert_eq!(
            artifacts, 0,
            "a refused completion must not write an artifact"
        );
    }

    #[tokio::test]
    async fn generic_chunked_upload_matches_ordinary_package_coordinates_6919() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let ordinary = tdh::put(
            format!("/{}/artifacts/widget/v1/assets/small.bin", f.repo_key),
            "ordinary".into(),
        );
        let (status, body) = tdh::send(
            f.router_with_auth(crate::api::handlers::repositories::router()),
            ordinary,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        for (path, fields) in [
            ("widget/v2/assets/large.bin", serde_json::json!({})),
            (
                "widget/ignored/file",
                serde_json::json!({"artifact_version": "v3"}),
            ),
            (
                "ignored/v4/file",
                serde_json::json!({"artifact_name": "widget"}),
            ),
            ("flat/file", serde_json::json!({})),
        ] {
            let (status, body) = f.chunked_upload(path, b"chunked", fields, false).await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        }
        let artifacts: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT name, version FROM artifacts WHERE repository_id = $1 ORDER BY version NULLS LAST",
        )
        .bind(f.repo_id)
        .fetch_all(&f.pool)
        .await
        .unwrap();
        let row = tdh::catalog_row(&f.pool, f.repo_id, "widget").await;
        f.teardown().await;

        let versions = ["v1", "v2", "v3", "v4"];
        let mut expected: Vec<_> = versions
            .iter()
            .map(|v| ("widget".into(), Some(v.to_string())))
            .collect();
        expected.push(("file".into(), None));
        assert_eq!(artifacts, expected);
        assert_eq!(row.unwrap().versions, versions);
    }

    #[tokio::test]
    async fn generic_path_defaults_do_not_override_a_peer_or_custom_format_6919() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        for (path, replication) in [
            ("source/v1/peer.bin", true),
            ("custom/v1/plugin.bin", false),
        ] {
            if !replication {
                sqlx::query("UPDATE repositories SET format_key = 'custom-handler' WHERE id = $1")
                    .bind(f.repo_id)
                    .execute(&f.pool)
                    .await
                    .unwrap();
            }
            let (status, body) = f
                .chunked_upload_as(
                    tdh::admin_auth(f.user_id, &f.username),
                    path,
                    b"data",
                    serde_json::json!({}),
                    replication,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        }
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT name, version FROM artifacts WHERE repository_id = $1 ORDER BY name",
        )
        .bind(f.repo_id)
        .fetch_all(&f.pool)
        .await
        .unwrap();
        f.teardown().await;
        assert_eq!(
            rows,
            [("peer.bin".into(), None), ("plugin.bin".into(), None)]
        );
    }

    #[tokio::test]
    async fn generic_backfill_repairs_only_confirmed_chunked_uploads_6919() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        for (path, fields) in [
            ("legacy/v1/file", serde_json::json!({})),
            (
                "explicit/v1/file",
                serde_json::json!({"artifact_name": "file"}),
            ),
            ("unknown/v1/file", serde_json::json!({})),
            ("held/v1/file", serde_json::json!({})),
        ] {
            let (status, body) = f.chunked_upload(path, b"legacy", fields, false).await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        }
        // Reproduce the pre-fix rows, including one with no surviving session.
        sqlx::query("DELETE FROM packages WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM upload_sessions WHERE repository_id = $1 AND artifact_path = 'unknown/v1/file'")
            .bind(f.repo_id).execute(&f.pool).await.unwrap();
        sqlx::query(
            "UPDATE artifacts SET name = 'file', version = NULL,
             quarantine_status = CASE WHEN path = 'held/v1/file' THEN 'quarantined' END
             WHERE repository_id = $1",
        )
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();

        let service = PackageService::new(f.pool.clone());
        for expected in [1, 0] {
            let report = service.backfill_catalog(Some(f.repo_id)).await.unwrap();
            assert_eq!(report.artifacts_failed, 0);
            assert_eq!(report.packages_registered, expected);
        }
        let repaired: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT path, name, version FROM artifacts WHERE repository_id = $1 AND version IS NOT NULL",
        )
        .bind(f.repo_id).fetch_all(&f.pool).await.unwrap();
        let catalog = tdh::catalog_row(&f.pool, f.repo_id, "legacy").await;
        f.teardown().await;
        assert_eq!(
            repaired,
            [("legacy/v1/file".into(), "legacy".into(), "v1".into())]
        );
        assert_eq!(catalog.unwrap().versions, ["v1"]);
    }

    async fn versioned_generic_fixture() -> Option<tdh::Fixture> {
        let f = tdh::Fixture::setup("local", "generic").await?;
        sqlx::query("UPDATE repositories SET versioning_enabled = true WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .expect("enable versioning");
        Some(f)
    }

    /// `(revision, sha256, storage_key)` of every revision at `path`, oldest
    /// first.
    async fn revisions_at(f: &tdh::Fixture, path: &str) -> Vec<(i32, String, String)> {
        sqlx::query_as(
            "SELECT revision, checksum_sha256::text, storage_key FROM artifact_versions \
             WHERE repository_id = $1 AND path = $2 ORDER BY revision",
        )
        .bind(f.repo_id)
        .bind(path)
        .fetch_all(&f.pool)
        .await
        .expect("read revisions")
    }

    async fn upload_chunked_ok(f: &tdh::Fixture, path: &str, payload: &[u8]) {
        let (status, body) = f
            .chunked_upload(path, payload, serde_json::json!({}), false)
            .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    }

    async fn upload_whole_ok(f: &tdh::Fixture, path: &str, payload: &'static str) {
        let (status, body) = tdh::send(
            f.router_with_auth(crate::api::handlers::repositories::router()),
            tdh::put(
                format!("/{}/artifacts/{}", f.repo_key, path),
                payload.into(),
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    /// The revisions `payloads` must have left, numbered from 1.
    fn expected_revisions(payloads: &[&[u8]]) -> Vec<(i32, String, String)> {
        payloads
            .iter()
            .zip(1..)
            .map(|(payload, revision)| {
                let sha256 = sha256_hex(payload);
                let key = ArtifactService::storage_key_from_checksum(&sha256);
                (revision, sha256, key)
            })
            .collect()
    }

    /// #7653: a chunked completion in a versioned repository records its
    /// revision, alone and after whole-body uploads to the same path. The
    /// same bytes again add none.
    #[tokio::test]
    async fn chunked_uploads_are_recorded_as_revisions_7653() {
        let Some(f) = versioned_generic_fixture().await else {
            return;
        };
        for payload in [&b"big one"[..], b"big two", b"big two"] {
            upload_chunked_ok(&f, "big.bin", payload).await;
        }
        upload_whole_ok(&f, "mix.bin", "small one").await;
        upload_whole_ok(&f, "mix.bin", "small two").await;
        upload_chunked_ok(&f, "mix.bin", b"large three").await;

        let big = revisions_at(&f, "big.bin").await;
        let mix = revisions_at(&f, "mix.bin").await;
        let first_kept = f.storage_dir.join(&expected_revisions(&[b"big one"])[0].2);
        let first_kept = first_kept.exists();
        f.teardown().await;

        assert_eq!(big, expected_revisions(&[b"big one", b"big two"]));
        assert_eq!(
            mix,
            expected_revisions(&[b"small one", b"small two", b"large three"])
        );
        assert!(first_kept, "the replaced revision keeps its bytes");
    }

    /// #7653: a live file that no revision records (it was uploaded in chunks
    /// before those were recorded) is recorded when it is replaced, also on a
    /// path that already has a history, and by either upload route.
    #[tokio::test]
    async fn replacing_an_unrecorded_live_file_records_it_first_7653() {
        let Some(f) = versioned_generic_fixture().await else {
            return;
        };
        for path in ["none.bin", "history.bin", "whole.bin"] {
            if path != "none.bin" {
                upload_chunked_ok(&f, path, b"one").await;
            }
            upload_chunked_ok(&f, path, b"unrecorded").await;
            sqlx::query(
                "DELETE FROM artifact_versions \
                 WHERE repository_id = $1 AND path = $2 AND checksum_sha256 = $3",
            )
            .bind(f.repo_id)
            .bind(path)
            .bind(sha256_hex(b"unrecorded"))
            .execute(&f.pool)
            .await
            .expect("forget the live file's revision");
        }
        upload_chunked_ok(&f, "none.bin", b"next").await;
        upload_chunked_ok(&f, "history.bin", b"next").await;
        upload_whole_ok(&f, "whole.bin", "next").await;

        let none = revisions_at(&f, "none.bin").await;
        let history = revisions_at(&f, "history.bin").await;
        let whole = revisions_at(&f, "whole.bin").await;
        f.teardown().await;

        assert_eq!(none, expected_revisions(&[b"unrecorded", b"next"]));
        let all = expected_revisions(&[b"one", b"unrecorded", b"next"]);
        assert_eq!(history, all);
        assert_eq!(whole, all);
    }

    type Checksums = (String, Option<String>, Option<String>);

    /// `(sha256, sha1, md5)` of `payload`.
    fn checksums_of(payload: &[u8]) -> Checksums {
        let mut hasher = crate::services::artifact_service::MultiHasher::new();
        hasher.update(payload);
        let digests = hasher.finalize();
        (digests.sha256, Some(digests.sha1), Some(digests.md5))
    }

    /// `(sha256, sha1, md5)` of the artifact row at `path`.
    async fn stored_checksums(f: &tdh::Fixture, path: &str) -> Checksums {
        sqlx::query_as(
            "SELECT checksum_sha256::text, checksum_sha1::text, checksum_md5::text \
             FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(f.repo_id)
        .bind(path)
        .fetch_one(&f.pool)
        .await
        .expect("read checksums")
    }

    /// #7684: a chunked completion stores the SHA-1 and MD5 of its own bytes,
    /// for a new file and over one whose digests the row already held.
    #[tokio::test]
    async fn chunked_upload_stores_its_own_sha1_and_md5_7684() {
        let Some(f) = versioned_generic_fixture().await else {
            return;
        };
        upload_chunked_ok(&f, "new.bin", b"chunked and new").await;
        upload_whole_ok(&f, "demo.bin", "small").await;
        upload_chunked_ok(&f, "demo.bin", b"chunked over small").await;

        let new = stored_checksums(&f, "new.bin").await;
        let replaced = stored_checksums(&f, "demo.bin").await;
        let revision: Checksums = sqlx::query_as(
            "SELECT checksum_sha256::text, checksum_sha1::text, checksum_md5::text \
             FROM artifact_versions \
             WHERE repository_id = $1 AND path = 'demo.bin' AND revision = 2",
        )
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .expect("read revision");
        f.teardown().await;

        assert_eq!(new, checksums_of(b"chunked and new"));
        assert_eq!(replaced, checksums_of(b"chunked over small"));
        assert_eq!(revision, replaced);
    }

    /// #7684: the same when the chunks are assembled on an object storage
    /// backend, and when the object already exists and they are only verified.
    #[tokio::test]
    async fn streamed_completion_stores_sha1_and_md5_7684() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let storage = Arc::new(CompleteRecordingStorage::default());
        storage.set_streamed_assembly(true);
        let state = state_with_complete_recording_storage(&f, storage.clone()).await;
        let payload = b"assembled on the backend";

        let mut stored = Vec::new();
        for path in ["authz/first.bin", "authz/second.bin"] {
            let (session_id, staged) =
                stage_completable_session_in(&f, storage.clone(), payload, path).await;
            let app =
                upload_router_with_auth(state.clone(), tdh::make_auth(f.user_id, &f.username));
            let (status, body) = tdh::send(app, complete_req(session_id)).await;
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            stored.push(stored_checksums(&f, path).await);
            cleanup_staged_session(&f, session_id, &staged).await;
        }
        f.teardown().await;

        assert_eq!(
            storage.put_stream_calls(),
            1,
            "the second completion only verifies its chunks"
        );
        assert_eq!(stored, [checksums_of(payload), checksums_of(payload)]);
    }

    /// #4791: a non-replication upload completed through `/api/v1/uploads`
    /// must queue a push sync task for a subscribed push peer. This path writes
    /// its own `artifacts` row instead of calling
    /// `ArtifactService::finalize_upload`, so it inherited none of that path's
    /// peer fan-out. Fails on `main` (nothing queued). A replication session
    /// completing through the same route must not enqueue one, or a peer write
    /// would be fanned back out to the other peers (#4725).
    #[tokio::test]
    async fn complete_queues_push_sync_task_4791() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&f.pool, f.repo_id, "generic-upload").await;

        let client_path = "push/client-4791.bin";
        let (status, body) = f
            .chunked_upload(
                client_path,
                b"client-upload-bytes-4791",
                serde_json::json!({}),
                false,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the client chunked upload must succeed: {}",
            String::from_utf8_lossy(&body)
        );

        let replicated_path = "push/replicated-4791.bin";
        let (status, body) = f
            .chunked_upload(
                replicated_path,
                b"replicated-upload-bytes-4791",
                serde_json::json!({}),
                true,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the replicated chunked upload must succeed: {}",
            String::from_utf8_lossy(&body)
        );

        let queued = tdh::queued_push_paths(&f.pool, peer_id, f.repo_id).await;
        tdh::delete_push_peer(&f.pool, peer_id).await;
        f.teardown().await;
        assert_eq!(
            queued,
            vec![client_path.to_string()],
            "only the client upload queues a push task; the replicated one must not"
        );
    }

    /// #5455: a session a peer opened with the source row's metadata, then
    /// completed by a narrower (non-administrator) token, commits with no
    /// caller-supplied artifact metadata, properties or package fields.
    #[tokio::test]
    async fn non_peer_commit_drops_session_replication_metadata_5455() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload: &[u8] = b"forged-metadata-bytes-5455";
        let artifact_path = "pool/main/f/forged/forged_1_amd64.deb";
        let calls = std::cell::Cell::new(0);
        complete_replication_upload_as(
            &f,
            || {
                calls.set(calls.get() + 1);
                if calls.get() < 3 {
                    tdh::admin_auth(f.user_id, &f.username)
                } else {
                    let mut narrower = tdh::make_auth(f.user_id, &f.username);
                    narrower.is_service_account = true;
                    narrower
                }
            },
            serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": artifact_path,
                "artifact_name": "forged",
                "artifact_version": "1",
                "artifact_metadata_format": "debian",
                "artifact_metadata": {"format": "debian", "architecture": "amd64"},
                "artifact_metadata_properties": {"source": "forged"},
                "package_description": "forged description",
                "package_metadata": {"format": "debian"},
                "total_size": payload.len() as i64,
                "checksum_sha256": sha256_hex(payload),
                "chunk_size": 1024 * 1024_i64,
            }),
            payload,
        )
        .await;
        assert_eq!(
            calls.get(),
            3,
            "create and chunk as the peer, complete as the narrower token"
        );
        let forged: Option<String> = sqlx::query_scalar(
            "SELECT am.format FROM artifact_metadata am JOIN artifacts a ON a.id = am.artifact_id \
             WHERE a.repository_id = $1 AND a.path = $2 AND am.format = 'debian'",
        )
        .bind(f.repo_id)
        .bind(artifact_path)
        .fetch_optional(&f.pool)
        .await
        .unwrap();
        let description: Option<Option<String>> = sqlx::query_scalar(
            "SELECT description FROM packages WHERE repository_id = $1 AND description = 'forged description'",
        )
        .bind(f.repo_id)
        .fetch_optional(&f.pool)
        .await
        .unwrap();
        f.teardown().await;

        assert!(
            forged.is_none(),
            "the session's debian document must not be written"
        );
        assert!(description.is_none(), "nor its package description");
    }

    #[tokio::test]
    async fn complete_materializes_replication_metadata() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };

        let payload: &[u8] = b"replicated-debian-package-bytes";
        let checksum = sha256_hex(payload);

        let artifact_path = "pool/main/a/app/app_1_amd64.deb";
        let session_id = complete_replication_upload(
            &f,
            serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": artifact_path,
                "artifact_name": "app",
                "artifact_version": "1",
                "artifact_metadata_format": "debian",
                "artifact_metadata": {
                    "format": "debian",
                    "architecture": "amd64",
                    "component": "main"
                },
                "artifact_metadata_properties": {"source": "lux"},
                "package_description": "replicated Debian package",
                "package_metadata": {
                    "format": "debian",
                    "component": "main"
                },
                "total_size": payload.len() as i64,
                "checksum_sha256": checksum,
                "chunk_size": 1024 * 1024_i64,
            }),
            payload,
        )
        .await;
        assert_eq!(
            upload_session_row_counts(&f.pool, session_id).await,
            (0, 0),
            "replication upload complete must not leave stale upload session/chunk rows"
        );

        let artifact_id: Uuid =
            sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2")
                .bind(f.repo_id)
                .bind(artifact_path)
                .fetch_one(&f.pool)
                .await
                .expect("query replicated artifact");

        let metadata: (String, serde_json::Value, serde_json::Value) = sqlx::query_as(
            "SELECT format, metadata, properties FROM artifact_metadata WHERE artifact_id = $1",
        )
        .bind(artifact_id)
        .fetch_one(&f.pool)
        .await
        .expect("query replicated artifact metadata");
        assert_eq!(metadata.0, "debian");
        assert_eq!(metadata.1["architecture"], "amd64");
        assert_eq!(metadata.2["source"], "lux");

        let pkg: (String, Option<String>, Option<serde_json::Value>) = sqlx::query_as(
            "SELECT version, description, metadata FROM packages WHERE repository_id = $1 AND name = $2",
        )
        .bind(f.repo_id)
        .bind("app")
        .fetch_one(&f.pool)
        .await
        .expect("query replicated package catalog");
        assert_eq!(pkg.0, "1");
        assert_eq!(pkg.1.as_deref(), Some("replicated Debian package"));
        assert_eq!(pkg.2.expect("package metadata")["component"], "main");

        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        f.teardown().await;
    }

    /// #4792: a trusted peer re-pushing the exact bytes already live at a
    /// path (the source re-sends a package whose metadata changed after the
    /// first push, such as a pacman signature) refreshes the metadata instead
    /// of being refused as an immutable republish. Fails on `main` with 409.
    #[tokio::test]
    async fn complete_replays_identical_trusted_replication_with_new_metadata_4792() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload: &[u8] = b"replicated-package-signed-later";
        let artifact_path = "x86_64/replay-1.0-1-x86_64.pkg.tar.zst";
        let body = |metadata: serde_json::Value| {
            serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": artifact_path,
                "artifact_name": "replay",
                "artifact_version": "1.0-1",
                "artifact_metadata_format": "pacman",
                "artifact_metadata": metadata,
                "total_size": payload.len() as i64,
                "checksum_sha256": sha256_hex(payload),
                "chunk_size": 1024 * 1024_i64,
            })
        };
        // A peer's sync worker authenticates with an admin key: trusted.
        let admin = || tdh::admin_auth(f.user_id, &f.username);
        let first = complete_replication_upload_as(
            &f,
            admin,
            body(serde_json::json!({ "filename": "replay-1.0-1-x86_64.pkg.tar.zst" })),
            payload,
        )
        .await;
        let second = complete_replication_upload_as(
            &f,
            admin,
            body(serde_json::json!({
                "filename": "replay-1.0-1-x86_64.pkg.tar.zst",
                "pgpsig": "AAE="
            })),
            payload,
        )
        .await;

        let rows: Vec<(Uuid, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT a.id, am.metadata FROM artifacts a \
             LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.path = $2",
        )
        .bind(f.repo_id)
        .bind(artifact_path)
        .fetch_all(&f.pool)
        .await
        .expect("query replayed artifact");
        for session_id in [first, second] {
            let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
            let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
        }
        f.teardown().await;
        assert_eq!(rows.len(), 1, "a replay must not add a second row");
        assert_eq!(
            rows[0].1.as_ref().expect("metadata")["pgpsig"],
            "AAE=",
            "the replay must refresh the replicated metadata"
        );
    }

    /// #4889: a protobuf `_labels` index is a mutable pointer, so a trusted
    /// peer must be able to replace it in place when a label moves to a new
    /// commit. On `main` the live-row immutability guard refuses the second
    /// completion with 409 and the peer keeps the stale label map.
    #[tokio::test]
    async fn complete_overwrites_mutable_protobuf_labels_index_4889() {
        let Some(f) = tdh::Fixture::setup("local", "protobuf").await else {
            return;
        };
        let artifact_path = "modules/acme/widgets/_labels";
        let first_bytes = br#"{"labels":{"main":"commit-a"}}"#;
        let second_bytes = br#"{"labels":{"main":"commit-b"}}"#;
        let body = |metadata: serde_json::Value, payload: &[u8]| {
            serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": artifact_path,
                "artifact_name": "acme/widgets",
                "artifact_version": "_labels",
                "artifact_metadata_format": "protobuf",
                "artifact_metadata": metadata,
                "total_size": payload.len() as i64,
                "checksum_sha256": sha256_hex(payload),
                "chunk_size": 1024 * 1024_i64,
            })
        };
        let admin = || tdh::admin_auth(f.user_id, &f.username);
        let first = complete_replication_upload_as(
            &f,
            admin,
            body(
                serde_json::json!({"labels": {"main": "commit-a"}}),
                first_bytes,
            ),
            first_bytes,
        )
        .await;
        let second = complete_replication_upload_as(
            &f,
            admin,
            body(
                serde_json::json!({"labels": {"main": "commit-b"}}),
                second_bytes,
            ),
            second_bytes,
        )
        .await;

        let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT a.checksum_sha256, am.metadata FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.path = $2",
        )
        .bind(f.repo_id)
        .bind(artifact_path)
        .fetch_all(&f.pool)
        .await
        .expect("query label index");
        let label_packages: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM packages \
             WHERE repository_id = $1 AND version = '_labels'",
        )
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .expect("count label packages");
        for session_id in [first, second] {
            let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
            let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
        }
        f.teardown().await;
        assert_eq!(rows.len(), 1, "a label move must update the one index row");
        assert_eq!(
            rows[0].0,
            sha256_hex(second_bytes),
            "the row must point at the new label document"
        );
        assert_eq!(
            rows[0].1["labels"]["main"], "commit-b",
            "the peer must receive the moved label, not the first push's map"
        );
        assert_eq!(
            label_packages, 0,
            "the generated label index must not become a package version"
        );
    }

    /// #4916: a delayed peer move whose revision is older than the index
    /// already stored must be acknowledged (so the source stops retrying) but
    /// must not roll the label back.
    #[tokio::test]
    async fn stale_protobuf_label_replication_is_ignored_4916() {
        let Some(f) = tdh::Fixture::setup("local", "protobuf").await else {
            return;
        };
        let artifact_path = "modules/acme/stale/_labels";
        let newer_bytes = br#"{"labels":{"main":"commit-new"},"revision":2}"#;
        let older_bytes = br#"{"labels":{"main":"commit-old"},"revision":1}"#;
        let body = |metadata: serde_json::Value, payload: &[u8]| {
            serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": artifact_path,
                "artifact_name": "acme/stale",
                "artifact_version": "_labels",
                "artifact_metadata_format": "protobuf",
                "artifact_metadata": metadata,
                "total_size": payload.len() as i64,
                "checksum_sha256": sha256_hex(payload),
                "chunk_size": 1024 * 1024_i64,
            })
        };
        let admin = || tdh::admin_auth(f.user_id, &f.username);
        let newer = complete_replication_upload_as(
            &f,
            admin,
            body(
                serde_json::json!({"labels": {"main": "commit-new"}, "revision": 2}),
                newer_bytes,
            ),
            newer_bytes,
        )
        .await;
        let older = complete_replication_upload_as(
            &f,
            admin,
            body(
                serde_json::json!({"labels": {"main": "commit-old"}, "revision": 1}),
                older_bytes,
            ),
            older_bytes,
        )
        .await;

        let (checksum, metadata): (String, serde_json::Value) = sqlx::query_as(
            "SELECT a.checksum_sha256, am.metadata FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.path = $2",
        )
        .bind(f.repo_id)
        .bind(artifact_path)
        .fetch_one(&f.pool)
        .await
        .expect("label index row");
        for session_id in [newer, older] {
            let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
            let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
        }
        f.teardown().await;

        assert_eq!(
            checksum.trim(),
            sha256_hex(newer_bytes),
            "the stale revision must not replace the newer document"
        );
        assert_eq!(metadata["labels"]["main"], "commit-new");
        assert_eq!(metadata["revision"], 2);
    }

    /// #4916: peers that each moved a label from the same base produce two
    /// documents with the same revision. The checksum tie-break must pick one
    /// winner deterministically, whichever peer delivers first.
    #[tokio::test]
    async fn equal_revision_label_replication_picks_the_same_winner_4916() {
        let Some(f) = tdh::Fixture::setup("local", "protobuf").await else {
            return;
        };
        let artifact_path = "modules/acme/tie/_labels";
        let a = (
            br#"{"labels":{"main":"commit-a"},"revision":2}"#.as_slice(),
            "commit-a",
        );
        let b = (
            br#"{"labels":{"main":"commit-b"},"revision":2}"#.as_slice(),
            "commit-b",
        );
        let (low, high) = if sha256_hex(a.0) < sha256_hex(b.0) {
            (a, b)
        } else {
            (b, a)
        };
        let body = |label: &str, payload: &[u8]| {
            serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": artifact_path,
                "artifact_name": "acme/tie",
                "artifact_version": "_labels",
                "artifact_metadata_format": "protobuf",
                "artifact_metadata": {"labels": {"main": label}, "revision": 2},
                "total_size": payload.len() as i64,
                "checksum_sha256": sha256_hex(payload),
                "chunk_size": 1024 * 1024_i64,
            })
        };
        let admin = || tdh::admin_auth(f.user_id, &f.username);
        let mut sessions = Vec::new();
        for (payload, label) in [low, high, low] {
            sessions.push(
                complete_replication_upload_as(&f, admin, body(label, payload), payload).await,
            );
        }

        let (checksum, metadata): (String, serde_json::Value) = sqlx::query_as(
            "SELECT a.checksum_sha256, am.metadata FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.path = $2",
        )
        .bind(f.repo_id)
        .bind(artifact_path)
        .fetch_one(&f.pool)
        .await
        .expect("label index row");
        for session_id in sessions {
            let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
            let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
                .bind(session_id)
                .execute(&f.pool)
                .await;
        }
        f.teardown().await;

        assert_eq!(
            checksum.trim(),
            sha256_hex(high.0),
            "the larger checksum must win an equal-revision tie"
        );
        assert_eq!(metadata["labels"]["main"], high.1);
        assert_eq!(metadata["revision"], 2);
    }

    #[tokio::test]
    async fn complete_materializes_maven_replication_package_catalog_from_metadata() {
        let Some(f) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };

        let payload: &[u8] = br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example.ak.maven</groupId>
  <artifactId>ak-core</artifactId>
  <version>1.0.0</version>
  <description>Replicated Maven package</description>
</project>"#;
        let checksum = sha256_hex(payload);

        let artifact_path = "org/example/ak/maven/ak-core/1.0.0/ak-core-1.0.0.pom";
        let session_id = complete_replication_upload(
            &f,
            serde_json::json!({
                "repository_key": f.repo_key,
                "artifact_path": artifact_path,
                "artifact_name": "ak-core",
                "artifact_version": "1.0.0",
                "artifact_metadata_format": "maven",
                "artifact_metadata": {
                    "format": "maven",
                    "groupId": "org.example.ak.maven",
                    "artifactId": "ak-core",
                    "version": "1.0.0",
                    "extension": "pom",
                    "description": "Replicated Maven package"
                },
                "total_size": payload.len() as i64,
                "checksum_sha256": checksum,
                "chunk_size": 1024 * 1024_i64,
                "content_type": "text/xml",
            }),
            payload,
        )
        .await;

        let artifact: (String, String) = sqlx::query_as(
            "SELECT name, version FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(f.repo_id)
        .bind(artifact_path)
        .fetch_one(&f.pool)
        .await
        .expect("query replicated Maven artifact");
        assert_eq!(artifact.0, "ak-core");
        assert_eq!(artifact.1, "1.0.0");

        let package: (String, String, Option<String>, Option<serde_json::Value>) = sqlx::query_as(
            "SELECT name, version, description, metadata FROM packages WHERE repository_id = $1",
        )
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .expect("query replicated Maven package catalog");
        assert_eq!(package.0, "org.example.ak.maven:ak-core");
        assert_eq!(package.1, "1.0.0");
        assert_eq!(package.2.as_deref(), Some("Replicated Maven package"));
        let metadata = package.3.expect("Maven package metadata");
        assert_eq!(metadata["format"], "maven");
        assert_eq!(metadata["groupId"], "org.example.ak.maven");
        assert_eq!(metadata["artifactId"], "ak-core");

        let _ = sqlx::query("DELETE FROM upload_chunks WHERE session_id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        let _ = sqlx::query("DELETE FROM upload_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&f.pool)
            .await;
        f.teardown().await;
    }

    /// Create a session for `payload` at `path` in the fixture repository as
    /// `auth`, optionally with the replication header. Returns the status and
    /// the session id (when created).
    async fn create_session_as(
        f: &tdh::Fixture,
        auth: &AuthExtension,
        path: &str,
        payload: &[u8],
        replication: bool,
    ) -> (StatusCode, Option<String>) {
        use sha2::{Digest, Sha256};
        let body = serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": path,
            "total_size": payload.len() as i64,
            "checksum_sha256": hex::encode(Sha256::digest(payload)),
        });
        let mut req = tdh::post(
            "/".to_string(),
            "application/json",
            Bytes::from(serde_json::to_vec(&body).unwrap()),
        );
        if replication {
            req.headers_mut().insert(
                "x-artifact-keeper-replication",
                axum::http::HeaderValue::from_static("true"),
            );
        }
        let (status, resp) =
            tdh::send(upload_router_with_auth(f.state.clone(), auth.clone()), req).await;
        let id = serde_json::from_slice::<serde_json::Value>(&resp)
            .ok()
            .and_then(|v| v["session_id"].as_str().map(str::to_string));
        (status, id)
    }

    /// The replication header alone does not exempt a chunked upload from the
    /// repository quota: only a trusted replication session (an administrator
    /// or service account) keeps that exemption, at session create and at the
    /// locked admission on completion.
    #[tokio::test]
    async fn only_trusted_replication_skips_the_chunked_quota() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let user = tdh::make_auth(f.user_id, &f.username);
        let payload = b"bytes over the repository quota";

        // Completion: the session was created under the quota; the quota then
        // shrinks, and the completion carries the replication header.
        let (status, session) =
            create_session_as(&f, &user, "quota/late.bin", payload, false).await;
        assert_eq!(status, StatusCode::CREATED);
        let session = session.unwrap();
        let chunk = axum::http::Request::builder()
            .method("PATCH")
            .uri(format!("/{session}"))
            .header(
                "content-range",
                format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
            )
            .body(axum::body::Body::from(payload.to_vec()))
            .unwrap();
        let (status, _) = tdh::send(
            upload_router_with_auth(f.state.clone(), user.clone()),
            chunk,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        sqlx::query("UPDATE repositories SET quota_bytes = 1 WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .unwrap();
        let mut complete = complete_req(session.parse().unwrap());
        complete.headers_mut().insert(
            "x-artifact-keeper-replication",
            axum::http::HeaderValue::from_static("true"),
        );
        let (status, body) = tdh::send(
            upload_router_with_auth(f.state.clone(), user.clone()),
            complete,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "an untrusted replication header must not skip the locked quota admission: {}",
            String::from_utf8_lossy(&body)
        );

        // Create: refused for the untrusted caller, admitted for an admin.
        let (status, _) = create_session_as(&f, &user, "quota/early.bin", payload, true).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "an untrusted replication header must not skip the create-time quota check"
        );
        // #5455: nor a service account's.
        let mut service_account = user.clone();
        service_account.is_service_account = true;
        let (status, _) =
            create_session_as(&f, &service_account, "quota/sa.bin", payload, true).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a service account's replication header must not skip the quota"
        );
        let admin = tdh::admin_auth(f.user_id, &f.username);
        let (status, _) = create_session_as(&f, &admin, "quota/peer.bin", payload, true).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "trusted replication keeps its exemption"
        );
        f.teardown().await;
    }

    /// #4990: a chunked completion that wrote its content-addressed object and
    /// was then denied by the quota hands the object to storage GC's
    /// candidate sweep (a waiting candidate, no lease) instead of leaving it
    /// with no record.
    #[tokio::test]
    async fn chunked_quota_denial_hands_the_written_object_to_gc_4990() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let user = tdh::make_auth(f.user_id, &f.username);
        let payload = format!("bytes the quota refuses {}", Uuid::new_v4()).into_bytes();
        let (status, session) =
            create_session_as(&f, &user, "quota/orphan.bin", &payload, false).await;
        assert_eq!(status, StatusCode::CREATED);
        let session = session.unwrap();
        let chunk = axum::http::Request::builder()
            .method("PATCH")
            .uri(format!("/{session}"))
            .header(
                "content-range",
                format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
            )
            .body(axum::body::Body::from(payload.clone()))
            .unwrap();
        let (status, _) = tdh::send(
            upload_router_with_auth(f.state.clone(), user.clone()),
            chunk,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        sqlx::query("UPDATE repositories SET quota_bytes = 1 WHERE id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await
            .unwrap();
        let (status, _) = tdh::send(
            upload_router_with_auth(f.state.clone(), user.clone()),
            complete_req(session.parse().unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let key = crate::services::artifact_service::ArtifactService::storage_key_from_checksum(&{
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&payload))
        });
        let journal: Option<(Option<Uuid>, bool)> = sqlx::query_as(
            "SELECT source_repository_id, leased_at IS NOT NULL FROM oci_gc_candidates \
             WHERE storage_key = $1",
        )
        .bind(&key)
        .fetch_optional(&f.pool)
        .await
        .unwrap();
        let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE storage_key = $1")
            .bind(&key)
            .execute(&f.pool)
            .await;
        f.teardown().await;
        assert_eq!(journal, Some((Some(f.repo_id), false)));
    }

    /// A chunked upload into a repository with the upload quarantine enabled
    /// is held, as an upload through any native route is.
    #[tokio::test]
    async fn chunked_upload_gets_the_upload_quarantine_hold() {
        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        tdh::enable_proxy_quarantine(&f.pool, f.repo_id, 60).await;
        let path = "held/thing-1.0.bin";
        let (status, body) = f
            .chunked_upload(path, b"bytes to hold", serde_json::json!({}), false)
            .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let held: Option<String> = sqlx::query_scalar(
            "SELECT quarantine_status FROM artifacts WHERE repository_id = $1 AND path = $2",
        )
        .bind(f.repo_id)
        .bind(path)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        crate::services::quarantine_service::invalidate_config_cache(f.repo_id);
        f.teardown().await;
        assert_eq!(held.as_deref(), Some("quarantined"));
    }

    // -----------------------------------------------------------------------
    // #5455: the replication header is not a peer identity (chunked path)
    // -----------------------------------------------------------------------

    fn mcp_server_json(name: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"name": name, "version": "1.0.0"})).unwrap()
    }

    async fn repo_row_counts(f: &tdh::Fixture) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM artifacts WHERE repository_id = $1), \
                    (SELECT COUNT(*) FROM upload_sessions WHERE repository_id = $1)",
        )
        .bind(f.repo_id)
        .fetch_one(&f.pool)
        .await
        .unwrap()
    }

    /// A service account with `write` on an MCP registry cannot open a
    /// one-chunk session for a server.json in a namespace it holds no grant
    /// for, with or without the replication header: the same `400` either
    /// way, and no session or artifact row exists afterwards (so nothing can
    /// be served).
    #[tokio::test]
    async fn forged_header_one_chunk_mcp_session_is_refused_5455_db() {
        let Some(f) = tdh::Fixture::setup("local", "mcp").await else {
            return;
        };
        let mut service_account = tdh::make_auth(f.user_id, &f.username);
        service_account.is_service_account = true;
        let doc = mcp_server_json("io.modelcontextprotocol/squat");
        let path = "servers/io.modelcontextprotocol/squat/1.0.0/server.json";
        let mut statuses = Vec::new();
        for replication in [false, true] {
            statuses.push(create_session_as(&f, &service_account, path, &doc, replication).await);
        }
        let counts = repo_row_counts(&f).await;
        f.teardown().await;

        for (status, session) in &statuses {
            assert_eq!(*status, StatusCode::BAD_REQUEST);
            assert!(session.is_none());
        }
        assert_eq!(counts, (0, 0), "nothing stored, nothing to serve");
    }

    /// The peer (an administrator's token with the header) still replicates
    /// a server.json through the chunked flow, and the commit records the
    /// `MCP_SERVER_PUBLISHED` audit row with the peer as its actor.
    #[tokio::test]
    async fn peer_one_chunk_mcp_replication_lands_and_is_audited_5455_db() {
        let Some(f) = tdh::Fixture::setup("local", "mcp").await else {
            return;
        };
        let peer = tdh::admin_auth(f.user_id, &f.username);
        let path = "servers/com.peer/echo/1.0.0/server.json";
        let (status, body) = f
            .chunked_upload_as(
                peer,
                path,
                &mcp_server_json("com.peer/echo"),
                serde_json::json!({}),
                true,
            )
            .await;
        let artifact: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2")
                .bind(f.repo_id)
                .bind(path)
                .fetch_optional(&f.pool)
                .await
                .unwrap();
        let audit = match artifact {
            Some(id) => Some(tdh::audit_row_eventually(&f.pool, id, "MCP_SERVER_PUBLISHED").await),
            None => None,
        };
        let _ = sqlx::query("DELETE FROM mcp_version_tombstones WHERE repository_id = $1")
            .bind(f.repo_id)
            .execute(&f.pool)
            .await;
        let user_id = f.user_id;
        f.teardown().await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let audit = audit.expect("the replicated server.json row");
        assert_eq!(
            audit.user_id,
            Some(user_id),
            "a non-null authenticated actor"
        );
        assert_eq!(audit.details["server"], "com.peer/echo");
        assert_eq!(audit.details["version"], "1.0.0");
    }

    /// The commit re-decides peer identity for the committing principal: a
    /// session a peer opened (marked `is_replication`) and that a non-peer
    /// completes, even with the header, is refused for an MCP registry and
    /// stores nothing.
    #[tokio::test]
    async fn commit_rechecks_peer_identity_for_mcp_5455_db() {
        let Some(f) = tdh::Fixture::setup("local", "mcp").await else {
            return;
        };
        let peer = tdh::admin_auth(f.user_id, &f.username);
        let doc = mcp_server_json("com.peer/late");
        let path = "servers/com.peer/late/1.0.0/server.json";
        let (status, session) = create_session_as(&f, &peer, path, &doc, true).await;
        assert_eq!(status, StatusCode::CREATED);
        let session: Uuid = session.unwrap().parse().unwrap();
        let chunk = axum::http::Request::builder()
            .method("PATCH")
            .uri(format!("/{session}"))
            .header(
                "content-range",
                format!("bytes 0-{}/{}", doc.len() - 1, doc.len()),
            )
            .body(axum::body::Body::from(doc.clone()))
            .unwrap();
        let (status, _) = tdh::send(
            upload_router_with_auth(f.state.clone(), peer.clone()),
            chunk,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut service_account = tdh::make_auth(f.user_id, &f.username);
        service_account.is_service_account = true;
        let mut complete = complete_req(session);
        complete.headers_mut().insert(
            "x-artifact-keeper-replication",
            axum::http::HeaderValue::from_static("true"),
        );
        let (status, body) = tdh::send(
            upload_router_with_auth(f.state.clone(), service_account),
            complete,
        )
        .await;
        let (artifacts, _) = repo_row_counts(&f).await;
        let error: Option<String> =
            sqlx::query_scalar("SELECT error_message FROM upload_sessions WHERE id = $1")
                .bind(session)
                .fetch_optional(&f.pool)
                .await
                .unwrap()
                .flatten();
        f.teardown().await;

        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(artifacts, 0, "the refused commit stored nothing");
        assert_eq!(error.as_deref(), Some(MCP_SESSION_ERROR));
    }

    /// A repository made promotion-only while a session is open takes neither
    /// another chunk nor the completion. The session stays completable, so
    /// clearing the flag lets the same upload finish.
    #[tokio::test]
    async fn open_session_follows_the_promotion_only_flag() {
        use sha2::{Digest, Sha256};

        let Some(f) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let payload = b"promotion-only while open".to_vec();
        let auth = tdh::make_auth(f.user_id, &f.username);
        let app = || upload_router_with_auth(f.state.clone(), auth.clone());
        let create = serde_json::json!({
            "repository_key": f.repo_key,
            "artifact_path": "app/1.0/app.bin",
            "total_size": payload.len() as i64,
            "checksum_sha256": hex::encode(Sha256::digest(&payload)),
            "chunk_size": 1024 * 1024_i64,
        });
        let (created, body) = tdh::send(
            app(),
            tdh::post(
                "/".to_string(),
                "application/json",
                Bytes::from(serde_json::to_vec(&create).unwrap()),
            ),
        )
        .await;
        assert_eq!(
            created,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let session: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let session: Uuid = session["session_id"].as_str().unwrap().parse().unwrap();
        let chunk = || {
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/{session}"))
                .header(
                    "content-range",
                    format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
                )
                .body(axum::body::Body::from(payload.clone()))
                .unwrap()
        };

        f.set_promotion_only(true).await;
        let (chunk_refused, _) = tdh::send(app(), chunk()).await;
        f.set_promotion_only(false).await;
        let (chunk_taken, _) = tdh::send(app(), chunk()).await;
        f.set_promotion_only(true).await;
        let (complete_refused, _) = tdh::send(app(), complete_req(session)).await;
        let (artifacts_refused, _) = repo_row_counts(&f).await;
        f.set_promotion_only(false).await;
        let (completed, body) = tdh::send(app(), complete_req(session)).await;
        let (artifacts_completed, _) = repo_row_counts(&f).await;
        f.teardown().await;

        assert_eq!(chunk_refused, StatusCode::FORBIDDEN);
        assert_eq!(chunk_taken, StatusCode::OK);
        assert_eq!(complete_refused, StatusCode::FORBIDDEN);
        assert_eq!(
            artifacts_refused, 0,
            "the refused completion stored nothing"
        );
        assert_eq!(
            completed,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(artifacts_completed, 1);
    }
}
