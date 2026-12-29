//! Quarantine period management handlers.
//!
//! Provides endpoints to query and manage artifact quarantine status:
//! - GET  /quarantine/:artifact_id            - get quarantine status
//! - POST /quarantine/:artifact_id/quarantine - admin: quarantine now
//! - POST /quarantine/:artifact_id/release    - admin: release from quarantine
//! - POST /quarantine/:artifact_id/reject     - admin: reject quarantined artifact

use axum::{
    body::Bytes,
    extract::{Extension, Path, State},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::services::audit_service::{
    audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
};
use crate::services::quarantine_service;

/// Create quarantine routes.
pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/:artifact_id", get(get_quarantine_status))
        .route("/:artifact_id/quarantine", post(quarantine_artifact))
        .route("/:artifact_id/release", post(release_artifact))
        .route("/:artifact_id/reject", post(reject_artifact))
        // #3912: held PROXIED content has no `artifacts` row, so the
        // artifact-keyed routes above cannot release it. This one is keyed on
        // the proxy-cache catalog's (repository, path) identity instead.
        .route(
            "/proxy-cache/:repo_key/release",
            post(release_proxy_cache_entry),
        )
}

/// Parse an optional JSON body: empty (or `null`) is the default request, a body that was
/// sent and is malformed is a 400. `Option<Json<T>>` cannot express that on
/// axum 0.7 (its `FromRequest` maps every rejection, including a wrong
/// content-type and invalid JSON, to `None`), so the raw bytes are parsed
/// instead (#2912).
fn parse_optional_body<T: serde::de::DeserializeOwned + Default>(body: &[u8]) -> Result<T> {
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() || trimmed == b"null" {
        return Ok(T::default());
    }
    serde_json::from_slice(trimmed)
        .map_err(|e| AppError::Validation(format!("Invalid request body: {e}")))
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct QuarantineStatusResponse {
    pub artifact_id: Uuid,
    pub quarantine_status: Option<String>,
    pub quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
    /// Why the artifact is held, when one was recorded by a scan policy or an
    /// admin. This is the only surface that discloses the reason: blocked
    /// downloads return a generic message because they are reachable
    /// anonymously on public repositories (#2912).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
    pub is_blocked: bool,
    /// The digest (`sha256:<hex>`) of the content the artifact holds now.
    pub digest: String,
    /// The digest (`sha256:<hex>`) of the content the artifact held when it
    /// last entered quarantine. A hold renewed over new content without
    /// leaving quarantine (an overwrite while the upload hold was running)
    /// keeps it, so it can differ from `digest` while the artifact is held.
    /// `None` when the artifact is not held, or the hold was placed before it
    /// was recorded. A release with no `expected_digest` frees the artifact
    /// only while `digest` still equals it. A client that shows the held
    /// content for review captures the digest of what it showed at that time
    /// and sends that as the release's `expected_digest`; it never re-reads
    /// this endpoint at release time and sends the answer, which would bind the
    /// release to whatever the artifact holds by then (GHSA-qj5p-g25j-f7cx).
    /// Not the same as `QuarantineActionResponse::held_digest`, the OCI
    /// manifest a hold landed on after its tag moved.
    pub quarantined_digest: Option<String>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct QuarantineNowRequest {
    /// Reason shown to developers whose downloads are blocked.
    pub reason: Option<String>,
    /// OCI images (#5646): the manifest digest (`sha256:<hex>`) the hold is
    /// meant for. When the tag row now names another image, that digest is
    /// held instead and the response names both. Defaults to the digest the
    /// row names when the request is handled.
    #[serde(default)]
    pub expected_digest: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RejectRequest {
    /// Optional reason for rejection.
    pub reason: Option<String>,
    /// OCI images (#5646): the manifest digest (`sha256:<hex>`) the hold is
    /// meant for. When the tag row now names another image, that digest is
    /// held instead and the response names both. Defaults to the digest the
    /// row names when the request is handled.
    #[serde(default)]
    pub expected_digest: Option<String>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct ReleaseRequest {
    /// The digest (`sha256:<hex>`) of the content the release was decided
    /// for, as `GET /api/v1/quarantine/{id}` reports it. The release lands
    /// only while the artifact holds that content (GHSA-qj5p-g25j-f7cx).
    /// OCI images (#5766): when the tag row now names another image, that
    /// digest's held row is released instead and the response names both;
    /// the new image's hold is left in place. Defaults to the digest an OCI
    /// manifest row names when the request is handled, and for any other
    /// artifact to the content the hold was placed on, so a release without
    /// a digest is refused once other content was written under the artifact.
    #[serde(default)]
    pub expected_digest: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ReleaseProxyCacheRequest {
    /// Logical path of the cached object within the repository (the proxy
    /// cache's canonical path, e.g. `simple/click/click-8.0.0-py3-none-any.whl`).
    pub path: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProxyCacheReleaseResponse {
    pub repository: String,
    pub path: String,
    pub released: bool,
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct QuarantineActionResponse {
    pub artifact_id: Uuid,
    pub new_status: String,
    pub message: String,
    /// Set when an OCI tag moved to another image before the hold landed
    /// (#5646): the row of the old digest that took the hold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_artifact_id: Option<Uuid>,
    /// The digest the hold was applied to (the one the tag named when read).
    /// Not the same as `QuarantineStatusResponse::quarantined_digest`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_digest: Option<String>,
    /// The digest the tag names now. It is not held by this action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moved_to_digest: Option<String>,
    /// Maven and Gradle: the other files of the same version (`.pom`,
    /// `-sources.jar`, checksums) the action also changed. Empty when it
    /// changed the named file alone; absent for other formats.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_files_changed: Option<Vec<Uuid>>,
    /// Those of `release_files_changed` that a release left on a hold: back in
    /// their upload period, or held because a scan found problems while the
    /// version was held.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_files_still_held: Option<Vec<Uuid>>,
    /// Maven and Gradle: the files of the version the action left as they
    /// were: one that a scan policy or another administrator hold blocks, or,
    /// on a release or a rejection, one that is not under the same hold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_files_unchanged: Option<Vec<Uuid>>,
}

impl QuarantineActionResponse {
    /// The answer for an action on `artifact_id` that wrote `new_status`;
    /// `message` is replaced when the hold followed a moved tag (#5646).
    fn new(artifact_id: Uuid, outcome: quarantine_service::HoldOutcome, message: String) -> Self {
        let moved = outcome.moved;
        let files = outcome.release_files;
        // Clients that do not know the fields below show the message.
        let message = match &files {
            Some(f) if !f.still_held.is_empty() => format!(
                "{message}. Other files of this version changed: {}, of which {} are on hold",
                f.changed.len(),
                f.still_held.len()
            ),
            Some(f) if !f.changed.is_empty() => format!(
                "{message}. Other files of this version changed: {}",
                f.changed.len()
            ),
            _ => message,
        };
        Self {
            release_files_changed: files.as_ref().map(|f| f.changed.clone()),
            release_files_still_held: files.as_ref().map(|f| f.still_held.clone()),
            release_files_unchanged: files.map(|f| f.unchanged),
            artifact_id,
            new_status: outcome.status.to_string(),
            message: match &moved {
                Some(m) => format!(
                    "The tag moved to {} before the action landed; {} (the image it named \
                     when read) is now {}. The new image was not changed",
                    m.moved_to, m.held_digest, outcome.status
                ),
                None => message,
            },
            held_artifact_id: moved.as_ref().map(|m| m.artifact_id),
            held_digest: moved.as_ref().map(|m| m.held_digest.clone()),
            moved_to_digest: moved.map(|m| m.moved_to),
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Get quarantine status for an artifact
#[utoipa::path(
    get,
    path = "/{artifact_id}",
    context_path = "/api/v1/quarantine",
    tag = "quarantine",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact ID"),
    ),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Quarantine status", body = QuarantineStatusResponse),
        (status = 401, description = "Authentication required"),
        (status = 404, description = "Artifact not found"),
    )
)]
pub async fn get_quarantine_status(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<QuarantineStatusResponse>> {
    let auth_ext =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;

    // Fetch quarantine status along with the artifact's repository to check visibility
    let row = quarantine_service::get_status_with_repo(&state.db, artifact_id).await?;

    // EXISTENCE gate: the caller must be able to SEE the artifact's repository.
    //
    // This used to be `!repo.is_public && !auth_ext.can_access_repo(...)`.
    // `can_access_repo` is the caller's TOKEN SCOPE — it resolves to
    // `access_scope().grants(repo_id)`, and `AccessScope::Admin` grants
    // unconditionally — so for every browser JWT session and every unscoped API
    // token it returned `true` for EVERY repository in the instance. As a
    // visibility gate it was inert for the most common caller, and any
    // authenticated user holding an artifact UUID could confirm the existence
    // of another tenant's private artifact (#3174).
    //
    // `require_repo_id_visible` is the canonical predicate,
    // `is_public OR (in_scope AND (is_admin OR grants))`, and it collapses
    // "repository row is gone" into the same existence-hiding 404 rather than
    // surfacing a "Repository '<key>' not found" message that would name it.
    crate::api::handlers::repositories::require_repo_id_visible(
        &state.db,
        &auth_ext,
        row.repository_id,
        "Artifact not found",
    )
    .await?;
    // #5253: an MCP server version readers are not served is missing for a
    // caller who does not hold the registry. A holder (the reason gate below)
    // passes, as on the registry surface.
    let caller = Some(auth_ext.clone());
    crate::api::handlers::artifacts::require_mcp_servable(&state, &caller, artifact_id).await?;

    let now = chrono::Utc::now();
    let is_blocked = quarantine_service::check_download_allowed(
        row.quarantine_status.as_deref(),
        row.quarantine_until,
        now,
    )
    .is_err();

    // REASON gate, deliberately STRICTER than the existence gate above.
    //
    // The reason is per-artifact security detail — the policy name, finding
    // counts and free-text admin incident notes behind the hold. #2912 keeps it
    // off the blocked-download 403 for exactly that reason, because that path is
    // reachable anonymously on a public repository. So it goes ONLY to callers
    // who genuinely HOLD the repository: the `is_public` arm of the visibility
    // predicate is dropped, leaving `in_scope AND (is_admin OR grants)`. A
    // caller who can see the artifact only because its repository happens to be
    // public does not get the finding text.
    //
    // That is precisely what the comment here claimed before #3174 — "excludes
    // an authenticated caller who merely happens to be able to read a public
    // one". The code did not implement it. Testing `can_access_repo` alone
    // tested TOKEN SCOPE, which is unconditionally `true` for `AccessScope::
    // Admin` — every browser JWT session, every unscoped API token — so the
    // field was handed to any authenticated caller on any repository. The
    // comment is why the gate survived review; the predicate is now spelled out
    // instead of delegated to a name that means something else.
    let holds_repository =
        caller_passes_reason_gate(&state.db, &auth_ext, row.repository_id).await?;
    let quarantine_reason = if holds_repository {
        row.quarantine_reason
    } else {
        None
    };

    Ok(Json(QuarantineStatusResponse {
        artifact_id,
        quarantine_status: row.quarantine_status,
        quarantine_until: row.quarantine_until,
        quarantine_reason,
        is_blocked,
        digest: format!("sha256:{}", row.checksum_sha256),
        quarantined_digest: row
            .quarantined_checksum_sha256
            .map(|h| format!("sha256:{h}")),
    }))
}

/// The REASON gate: whether `auth_ext` genuinely HOLDS repository
/// `repo_id` (`in_scope AND (is_admin OR grants)`), the `is_public` arm of the
/// visibility predicate deliberately dropped. Shared by the quarantine status
/// endpoint (the hold reason) and the MCP registry surface (#5253: why a
/// server version is held), so both disclose to exactly the same callers.
pub(crate) async fn caller_passes_reason_gate(
    db: &sqlx::PgPool,
    auth_ext: &AuthExtension,
    repo_id: Uuid,
) -> Result<bool> {
    // GHSA-cq62-w9h8-9q63: a credential whose scopes allow no artifact read
    // holds no repository here, whatever its owner holds.
    let Some(auth_ext) = crate::api::middleware::auth::read_principal(Some(auth_ext)) else {
        return Ok(false);
    };
    if !auth_ext.can_access_repo(repo_id) {
        return Ok(false);
    }
    if auth_ext.is_admin {
        return Ok(true);
    }
    crate::services::repository_service::RepositoryService::new(db.clone())
        .user_can_access_repo(
            repo_id,
            auth_ext.user_id,
            // CONTENT (#3331): the reason is the policy name, finding counts
            // and admin incident notes behind the hold — private security
            // detail, so `read` and not merely a grant.
            crate::services::repository_service::RepoAccess::READ,
        )
        .await
}

/// Quarantine an artifact immediately (admin only)
///
/// Maven and Gradle: the hold covers every file of the version (for a
/// SNAPSHOT, of the build) that exists now. A file uploaded to the version
/// later is not held: repeat the action to cover it. A file that a scan policy
/// or another administrator hold already blocks keeps that hold and is listed
/// in `release_files_unchanged`: when a rescan clears the policy hold, the
/// file downloads again although this hold stands.
#[utoipa::path(
    post,
    path = "/{artifact_id}/quarantine",
    context_path = "/api/v1/quarantine",
    operation_id = "quarantine_artifact_now",
    tag = "quarantine",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact ID"),
    ),
    request_body(content = QuarantineNowRequest, description = "Optional; empty body uses the default reason"),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Artifact quarantined", body = QuarantineActionResponse),
        (status = 400, description = "Malformed request body"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin access required"),
        (status = 404, description = "Artifact not found"),
        (status = 409, description = "Artifact was rejected during security review"),
    )
)]
pub async fn quarantine_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(artifact_id): Path<Uuid>,
    body: Bytes,
) -> Result<Json<QuarantineActionResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    auth.require_unscoped_admin("quarantine actions")?;

    // The body is optional, but a body that was *sent* and is malformed must be a
    // 400 rather than silently defaulting the reason. `Option<Json<T>>` cannot
    // express that on axum 0.7 — its `FromRequest` impl maps every rejection,
    // including a wrong content-type and invalid JSON, to `None` — so parse the
    // raw bytes instead (#2912).
    let QuarantineNowRequest {
        reason,
        expected_digest,
    } = parse_optional_body(&body)?;
    let outcome = quarantine_service::quarantine_now_bound(
        &state.db,
        artifact_id,
        reason,
        expected_digest.as_deref(),
    )
    .await?;

    tracing::info!(
        artifact_id = %artifact_id,
        admin = %auth.username,
        "Artifact quarantined by admin"
    );

    refresh_package_indexes(&state, artifact_id).await;
    state.event_bus.emit(
        "artifact.quarantine.quarantined",
        artifact_id,
        Some(auth.username),
    );

    Ok(Json(QuarantineActionResponse::new(
        artifact_id,
        outcome,
        "Artifact quarantined".to_string(),
    )))
}

/// Release an artifact from quarantine (admin only)
///
/// Maven and Gradle: also releases the other files of the version that carry
/// the same administrator hold. A file whose upload period is not over goes
/// back to it, a file whose scan found problems while it was held stays held
/// until a release names it, and so does a file held for a reason of its own.
#[utoipa::path(
    post,
    path = "/{artifact_id}/release",
    context_path = "/api/v1/quarantine",
    tag = "quarantine",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact ID"),
    ),
    request_body(content = Option<ReleaseRequest>, description = "Optional; an empty body releases the row as it reads now"),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Artifact released", body = QuarantineActionResponse),
        (status = 400, description = "Malformed request body or expected_digest"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin access required"),
        (status = 404, description = "Artifact not found"),
        (status = 409, description = "Artifact is not in quarantined state"),
    )
)]
pub async fn release_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(artifact_id): Path<Uuid>,
    body: Bytes,
) -> Result<Json<QuarantineActionResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    auth.require_unscoped_admin("quarantine actions")?;

    // The body is optional (the route took none before #5766), so an empty
    // one keeps the old call working; a body that was sent and is malformed
    // is a 400, as for quarantine-now.
    let req = parse_optional_body::<ReleaseRequest>(&body)?;

    // Verify artifact exists
    let previous_status = quarantine_service::releasable_status(&state.db, artifact_id).await?;

    // #5766: bound to the digest the release was decided for, so a release
    // that lands after the tag moved cannot clear the new image's hold.
    let outcome =
        quarantine_service::release_bound(&state.db, artifact_id, req.expected_digest.as_deref())
            .await?;

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(
            AuditAction::QuarantineReleased,
            ResourceType::Artifact,
            &auth,
        )
        .resource(artifact_id)
        .details(serde_json::json!({
            "artifact_id": artifact_id,
            "previous_status": previous_status,
            // GHSA-qj5p-g25j-f7cx: the content the release freed.
            "released_digest": outcome.released_digest.as_ref().map(|h| format!("sha256:{h}")),
            // #5766: the tag moved before the release landed; the old
            // image's row was released instead.
            "held_artifact_id": outcome.moved.as_ref().map(|m| m.artifact_id),
            "held_digest": outcome.moved.as_ref().map(|m| m.held_digest.clone()),
            "moved_to_digest": outcome.moved.as_ref().map(|m| m.moved_to.clone()),
            "release_files_changed": outcome.release_files.as_ref().map(|f| &f.changed),
            "release_files_still_held": outcome.release_files.as_ref().map(|f| &f.still_held),
            "release_files_unchanged": outcome.release_files.as_ref().map(|f| &f.unchanged),
        })),
    )
    .await;

    tracing::info!(
        artifact_id = %artifact_id,
        admin = %auth.username,
        "Artifact released from quarantine by admin"
    );

    refresh_package_indexes(&state, artifact_id).await;
    state.event_bus.emit(
        "artifact.quarantine.released",
        artifact_id,
        Some(auth.username),
    );

    Ok(Json(QuarantineActionResponse::new(
        artifact_id,
        outcome,
        "Artifact released from quarantine".to_string(),
    )))
}

/// Release a held proxied (proxy-cache) artifact from quarantine (admin only)
///
/// Proxied content has no `artifacts` row (#1278), so the artifact-keyed
/// release endpoint cannot act on it. This endpoint is keyed on the
/// proxy-cache catalog's `(repository, path)` identity (#3912): it clears
/// the cache sidecar's hold and stamps the catalog row's release.
#[utoipa::path(
    post,
    path = "/proxy-cache/{repo_key}/release",
    context_path = "/api/v1/quarantine",
    operation_id = "release_proxy_cache_entry",
    tag = "quarantine",
    params(
        ("repo_key" = String, Path, description = "Remote (proxy) repository key"),
    ),
    request_body = ReleaseProxyCacheRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Cached artifact released", body = ProxyCacheReleaseResponse),
        (status = 400, description = "Validation error", body = crate::api::openapi::ErrorResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin access required"),
        (status = 404, description = "Repository or cached path not found"),
        (status = 409, description = "Cached artifact is not currently held"),
    )
)]
pub async fn release_proxy_cache_entry(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    Json(req): Json<ReleaseProxyCacheRequest>,
) -> Result<Json<ProxyCacheReleaseResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    auth.require_unscoped_admin("quarantine actions")?;

    if req.path.trim().is_empty() {
        return Err(AppError::Validation("path must not be empty".to_string()));
    }

    let repo = crate::services::repository_service::RepositoryService::new(state.db.clone())
        .get_by_key(&repo_key)
        .await?;
    let proxy = state.proxy_service.as_deref().ok_or_else(|| {
        AppError::Validation("Proxy service is not enabled on this instance".to_string())
    })?;

    proxy
        .release_quarantined_cache_entry(repo.id, req.path.trim())
        .await?;

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(
            AuditAction::QuarantineReleased,
            ResourceType::Repository,
            &auth,
        )
        .resource(repo.id)
        .resource_name(repo_key.clone())
        .details(serde_json::json!({
            "repository": repo_key,
            "path": req.path.trim(),
            "proxy_cache": true,
        })),
    )
    .await;

    tracing::info!(
        repository = %repo_key,
        path = %req.path,
        admin = %auth.username,
        "Proxy-cache entry released from quarantine by admin"
    );

    Ok(Json(ProxyCacheReleaseResponse {
        repository: repo_key,
        path: req.path,
        released: true,
        message: "Cached artifact released from quarantine".to_string(),
    }))
}

/// Reject a quarantined artifact (admin only)
///
/// Maven and Gradle: also rejects the other files of the version that carry
/// the same administrator hold. Every other file stays as it is and is listed
/// in `release_files_unchanged`. To reject the whole version, quarantine one
/// of its files first, which holds them all, and then reject it. A file
/// uploaded to the version later is not rejected.
#[utoipa::path(
    post,
    path = "/{artifact_id}/reject",
    context_path = "/api/v1/quarantine",
    operation_id = "reject_quarantined_artifact",
    tag = "quarantine",
    params(
        ("artifact_id" = Uuid, Path, description = "Artifact ID"),
    ),
    request_body = RejectRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Artifact rejected", body = QuarantineActionResponse),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin access required"),
        (status = 404, description = "Artifact not found"),
        (status = 409, description = "Artifact is not in quarantined state"),
    )
)]
pub async fn reject_artifact(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(artifact_id): Path<Uuid>,
    Json(req): Json<RejectRequest>,
) -> Result<Json<QuarantineActionResponse>> {
    let auth =
        auth.ok_or_else(|| AppError::Authentication("Authentication required".to_string()))?;
    auth.require_unscoped_admin("quarantine actions")?;

    // Verify artifact exists
    let (previous_status, _) = quarantine_service::get_status(&state.db, artifact_id).await?;

    // Persist the admin's rejection reason rather than only logging it, so the
    // stored reason describes the rejection instead of whatever the preceding
    // quarantine recorded (#2912).
    let outcome = quarantine_service::reject_bound(
        &state.db,
        artifact_id,
        req.reason.as_deref(),
        req.expected_digest.as_deref(),
    )
    .await?;

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(
            AuditAction::QuarantineRejected,
            ResourceType::Artifact,
            &auth,
        )
        .resource(artifact_id)
        .details(serde_json::json!({
            "artifact_id": artifact_id,
            "previous_status": previous_status,
            "reason": req.reason,
            // #5646: the tag moved before the rejection landed; the old
            // image's row was rejected instead.
            "held_artifact_id": outcome.moved.as_ref().map(|m| m.artifact_id),
            "held_digest": outcome.moved.as_ref().map(|m| m.held_digest.clone()),
            "moved_to_digest": outcome.moved.as_ref().map(|m| m.moved_to.clone()),
            "release_files_changed": outcome.release_files.as_ref().map(|f| &f.changed),
            "release_files_still_held": outcome.release_files.as_ref().map(|f| &f.still_held),
            "release_files_unchanged": outcome.release_files.as_ref().map(|f| &f.unchanged),
        })),
    )
    .await;

    let reason = req.reason.as_deref().unwrap_or("No reason provided");
    tracing::info!(
        artifact_id = %artifact_id,
        admin = %auth.username,
        reason = %reason,
        "Artifact rejected by admin"
    );

    refresh_package_indexes(&state, artifact_id).await;
    state.event_bus.emit(
        "artifact.quarantine.rejected",
        artifact_id,
        Some(auth.username),
    );

    Ok(Json(QuarantineActionResponse::new(
        artifact_id,
        outcome,
        format!("Artifact rejected: {}", reason),
    )))
}

/// Drop the cached package indexes that list `artifact_id`, after an action
/// that decides whether it is listed: the Cargo sparse index, the npm
/// packument and the generated Maven metadata, each with the virtual
/// repositories above it. The other indexes are generated per request or
/// expire within a minute. Best-effort: the download gate is authoritative.
async fn refresh_package_indexes(state: &SharedState, artifact_id: Uuid) {
    let row: Option<(Uuid, String, String, String)> = match sqlx::query_as(
        "SELECT a.repository_id, r.format::text, a.name, a.path FROM artifacts a \
         JOIN repositories r ON r.id = a.repository_id WHERE a.id = $1",
    )
    .bind(artifact_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(row) => row,
        Err(e) => {
            tracing::warn!(%artifact_id, error = %e, "cached package indexes not refreshed");
            return;
        }
    };
    let Some((repo_id, format, name, path)) = row else {
        return;
    };
    if format == "cargo" {
        super::cargo::invalidate_crate_index_caches(
            &state.db,
            &state.index_cache,
            repo_id,
            &[name],
        )
        .await;
    } else if matches!(format.as_str(), "maven" | "gradle") {
        if let Ok(coords) = crate::formats::maven::MavenHandler::parse_coordinates(&path) {
            super::maven::invalidate_maven_caches_after_delete(
                &state.db,
                repo_id,
                &[(coords.group_id, coords.artifact_id)],
            )
            .await;
        }
    } else if super::npm::is_npm_family_format_key(&format) {
        super::npm::invalidate_packument_caches(state, repo_id, &name).await;
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;
    use bytes::Bytes;
    use chrono::{DateTime, Duration, Utc};

    /// Insert an artifact in a given quarantine state and return its id.
    async fn seed_artifact(
        fx: &tdh::Fixture,
        status: Option<&str>,
        until: Option<DateTime<Utc>>,
        reason: Option<&str>,
    ) -> Uuid {
        let artifact_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, name, path, size_bytes, checksum_sha256,
                content_type, storage_key, is_deleted,
                quarantine_status, quarantine_until, quarantine_reason
            )
            VALUES ($1, $2, $8, $8, 4, $3,
                    'application/octet-stream', $4, false, $5, $6, $7)
            "#,
        )
        .bind(artifact_id)
        .bind(fx.repo_id)
        .bind(format!("{:064x}", artifact_id.as_u128()))
        .bind(format!("q-test/{artifact_id}.bin"))
        .bind(status)
        .bind(until)
        .bind(reason)
        // Unique per artifact: several tests seed more than one row in the same
        // fixture repository, and (repository_id, path) is unique.
        .bind(format!("pkg-{artifact_id}.bin"))
        .execute(&fx.pool)
        .await
        .expect("insert artifact");
        artifact_id
    }

    async fn read_state(
        fx: &tdh::Fixture,
        artifact_id: Uuid,
    ) -> (Option<String>, Option<DateTime<Utc>>, Option<String>) {
        sqlx::query_as(
            "SELECT quarantine_status, quarantine_until, quarantine_reason \
             FROM artifacts WHERE id = $1",
        )
        .bind(artifact_id)
        .fetch_one(&fx.pool)
        .await
        .expect("read quarantine state")
    }

    fn admin_router(fx: &tdh::Fixture) -> axum::Router {
        let auth = tdh::admin_auth(fx.user_id, &fx.username);
        crate::api::handlers::test_db_helpers::router_with_auth(router(), fx.state.clone(), auth)
    }

    fn quarantine_req(
        artifact_id: Uuid,
        body: &'static str,
    ) -> axum::http::Request<axum::body::Body> {
        tdh::post(
            format!("/{artifact_id}/quarantine"),
            "application/json",
            Bytes::from_static(body.as_bytes()),
        )
    }

    /// The endpoint must be admin-only. Nothing tested this, so dropping
    /// `require_admin` would have left it world-writable with a green suite (#2912).
    #[tokio::test]
    async fn test_quarantine_now_requires_admin() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact(&fx, Some("clean"), None, None).await;

        // `router_with_auth` injects the fixture's ordinary (non-admin) principal.
        let app = fx.router_with_auth(router());
        let (status, _) = tdh::send(app, quarantine_req(artifact_id, "{}")).await;
        let (db_status, _, _) = read_state(&fx, artifact_id).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            db_status.as_deref(),
            Some("clean"),
            "a rejected request must not change state"
        );
    }

    #[tokio::test]
    async fn test_quarantine_now_admin_sets_permanent_block_and_reason() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact(&fx, Some("clean"), None, None).await;

        let (status, _) = tdh::send(
            admin_router(&fx),
            quarantine_req(artifact_id, r#"{"reason":"CVE-2026-9999 exploited"}"#),
        )
        .await;
        let (db_status, until, reason) = read_state(&fx, artifact_id).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(db_status.as_deref(), Some("quarantined"));
        assert!(until.is_none(), "an admin quarantine must have no expiry");
        assert_eq!(reason.as_deref(), Some("CVE-2026-9999 exploited"));
    }

    /// The blocker this endpoint shipped with: `quarantined` covers both an
    /// expiring upload hold and a permanent block, and the handler returned 200
    /// without writing when the status already read `quarantined`. The admin's block
    /// then lapsed with the hold — or, for an already-expired hold, never applied at
    /// all, since the download gate treats `('quarantined', past)` as downloadable.
    #[tokio::test]
    async fn test_quarantine_now_converts_timed_hold_to_permanent() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let future_hold = Utc::now() + Duration::minutes(30);
        let live = seed_artifact(&fx, Some("quarantined"), Some(future_hold), None).await;
        // An expired hold is the worse case: downloadable right now.
        let expired = seed_artifact(
            &fx,
            Some("quarantined"),
            Some(Utc::now() - Duration::minutes(30)),
            None,
        )
        .await;

        let (live_status, _) = tdh::send(
            admin_router(&fx),
            quarantine_req(live, r#"{"reason":"malware confirmed"}"#),
        )
        .await;
        let (expired_status, _) = tdh::send(
            admin_router(&fx),
            quarantine_req(expired, r#"{"reason":"malware confirmed"}"#),
        )
        .await;

        let (live_db, live_until, live_reason) = read_state(&fx, live).await;
        let (expired_db, expired_until, expired_reason) = read_state(&fx, expired).await;
        fx.teardown().await;

        assert_eq!(live_status, StatusCode::OK);
        assert_eq!(expired_status, StatusCode::OK);

        assert_eq!(live_db.as_deref(), Some("quarantined"));
        assert!(
            live_until.is_none(),
            "the hold's expiry must be cleared, or the admin block lapses with it"
        );
        assert_eq!(live_reason.as_deref(), Some("malware confirmed"));

        assert_eq!(expired_db.as_deref(), Some("quarantined"));
        assert!(
            expired_until.is_none(),
            "an expired hold must become a permanent block, not stay downloadable"
        );
        assert_eq!(expired_reason.as_deref(), Some("malware confirmed"));
    }

    #[tokio::test]
    async fn test_quarantine_now_is_idempotent_and_refreshes_reason() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact(&fx, Some("quarantined"), None, Some("first reason")).await;

        let (status, _) = tdh::send(
            admin_router(&fx),
            quarantine_req(artifact_id, r#"{"reason":"second reason"}"#),
        )
        .await;
        let (db_status, until, reason) = read_state(&fx, artifact_id).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "re-quarantining must not conflict");
        assert_eq!(db_status.as_deref(), Some("quarantined"));
        assert!(until.is_none());
        assert_eq!(
            reason.as_deref(),
            Some("second reason"),
            "an admin correcting the reason must not be silently ignored"
        );
    }

    #[tokio::test]
    async fn test_quarantine_now_conflicts_on_rejected() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact(&fx, Some("rejected"), None, Some("terminal")).await;

        let (status, _) = tdh::send(admin_router(&fx), quarantine_req(artifact_id, "{}")).await;
        let (db_status, _, reason) = read_state(&fx, artifact_id).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            db_status.as_deref(),
            Some("rejected"),
            "a terminal rejection must be preserved"
        );
        assert_eq!(reason.as_deref(), Some("terminal"));
    }

    #[tokio::test]
    async fn test_quarantine_now_unknown_artifact_is_404() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let (status, _) = tdh::send(admin_router(&fx), quarantine_req(Uuid::new_v4(), "{}")).await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// An empty body is allowed (default reason), but a body that was *sent* and is
    /// malformed must be a 400. `Option<Json<T>>` mapped every rejection to `None`
    /// on axum 0.7, so a wrong content-type or invalid JSON returned 200 with the
    /// reason silently defaulted (#2912).
    #[tokio::test]
    async fn test_quarantine_now_body_handling() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let empty_body = seed_artifact(&fx, Some("clean"), None, None).await;
        let bad_json = seed_artifact(&fx, Some("clean"), None, None).await;
        let wrong_type = seed_artifact(&fx, Some("clean"), None, None).await;

        let (empty_status, _) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{empty_body}/quarantine"),
                "application/json",
                Bytes::new(),
            ),
        )
        .await;
        let (bad_status, _) = tdh::send(
            admin_router(&fx),
            quarantine_req(bad_json, r#"{"reason": 42}"#),
        )
        .await;
        let (wrong_status, _) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{wrong_type}/quarantine"),
                "text/plain",
                Bytes::from_static(b"reason=whatever"),
            ),
        )
        .await;

        let (empty_db, _, empty_reason) = read_state(&fx, empty_body).await;
        let (bad_db, _, _) = read_state(&fx, bad_json).await;
        let (wrong_db, _, _) = read_state(&fx, wrong_type).await;
        fx.teardown().await;

        assert_eq!(
            empty_status,
            StatusCode::OK,
            "an omitted body is valid and uses the default reason"
        );
        assert_eq!(empty_db.as_deref(), Some("quarantined"));
        assert_eq!(
            empty_reason.as_deref(),
            Some("Quarantined by administrator")
        );

        assert_eq!(
            bad_status,
            StatusCode::BAD_REQUEST,
            "a malformed JSON body must not be silently defaulted"
        );
        assert_eq!(
            bad_db.as_deref(),
            Some("clean"),
            "a rejected body must not change state"
        );

        assert_eq!(
            wrong_status,
            StatusCode::BAD_REQUEST,
            "a non-JSON body must not be silently defaulted"
        );
        assert_eq!(wrong_db.as_deref(), Some("clean"));
    }

    /// The reason is disclosed here — the authenticated, visibility-checked read
    /// path — and not in blocked-download errors, which are reachable anonymously
    /// on public repositories (#2912).
    #[tokio::test]
    async fn test_status_endpoint_exposes_reason_to_authorized_caller() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id = seed_artifact(
            &fx,
            Some("quarantined"),
            None,
            Some("Policy 'cve-gate': 2 findings at or above high"),
        )
        .await;

        let app = fx.router_with_auth(router());
        let (status, body) = tdh::send(app, tdh::get(format!("/{artifact_id}"))).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&body).expect("status response must be JSON");
        assert_eq!(json["quarantine_status"], "quarantined");
        assert_eq!(json["is_blocked"], true);
        assert_eq!(
            json["quarantine_reason"],
            "Policy 'cve-gate': 2 findings at or above high"
        );
    }

    /// Rejecting must persist the admin's stated reason, not merely log it.
    #[tokio::test]
    async fn test_reject_persists_admin_reason() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let artifact_id =
            seed_artifact(&fx, Some("quarantined"), None, Some("earlier hold reason")).await;

        let (status, _) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{artifact_id}/reject"),
                "application/json",
                Bytes::from_static(br#"{"reason":"malicious maintainer takeover"}"#),
            ),
        )
        .await;
        let (db_status, _, reason) = read_state(&fx, artifact_id).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(db_status.as_deref(), Some("rejected"));
        assert_eq!(
            reason.as_deref(),
            Some("malicious maintainer takeover"),
            "the rejection reason must replace the earlier quarantine reason"
        );
    }

    /// #4710: releasing and rejecting a held artifact each write one audit
    /// row naming the admin, the artifact and the state it left.
    #[tokio::test]
    async fn test_release_and_reject_are_audited() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let released = seed_artifact(&fx, Some("quarantined"), None, Some("held")).await;
        let rejected = seed_artifact(&fx, Some("quarantined"), None, Some("held")).await;

        let (release_status, _) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{released}/release"),
                "application/json",
                Bytes::new(),
            ),
        )
        .await;
        let (reject_status, _) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{rejected}/reject"),
                "application/json",
                Bytes::from_static(br#"{"reason":"typosquat"}"#),
            ),
        )
        .await;
        let release_row =
            tdh::audit_row_eventually(&fx.pool, released, "QUARANTINE_RELEASED").await;
        let reject_row = tdh::audit_row_eventually(&fx.pool, rejected, "QUARANTINE_REJECTED").await;
        fx.teardown().await;

        assert_eq!(release_status, StatusCode::OK);
        assert_eq!(reject_status, StatusCode::OK);
        assert_eq!(release_row.user_id, Some(fx.user_id));
        assert_eq!(release_row.resource_type, "artifact");
        assert_eq!(release_row.details["previous_status"], "quarantined");
        assert_eq!(reject_row.user_id, Some(fx.user_id));
        assert_eq!(reject_row.details["reason"], "typosquat");
        assert_eq!(reject_row.details["previous_status"], "quarantined");
    }

    /// Seed one row per `(path, status, source, reason)` in the fixture
    /// repository, with stored bytes, and return the ids in order.
    #[allow(clippy::type_complexity)]
    async fn seed_release_files(
        fx: &tdh::Fixture,
        files: &[(&str, Option<&str>, Option<&str>, Option<&str>)],
    ) -> Vec<Uuid> {
        use sha2::Digest;
        let mut ids = Vec::new();
        for (path, status, source, reason) in files {
            let content = format!("content of {path}");
            let checksum = format!("{:x}", sha2::Sha256::digest(content.as_bytes()));
            let id = tdh::seed_artifact_with_checksum(
                &fx.state,
                &fx.pool,
                &fx.repo_info("local", None),
                &format!("maven/{path}"),
                path,
                "lib",
                "1.0",
                "application/octet-stream",
                Bytes::from(content),
                fx.user_id,
                &checksum,
            )
            .await;
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = $2, quarantine_source = $3, \
                 quarantine_reason = $4 WHERE id = $1",
            )
            .bind(id)
            .bind(status)
            .bind(source)
            .bind(reason)
            .execute(&fx.pool)
            .await
            .expect("set the seeded hold");
            ids.push(id);
        }
        ids
    }

    async fn statuses(fx: &tdh::Fixture, ids: &[Uuid]) -> Vec<Option<String>> {
        let mut out = Vec::new();
        for id in ids {
            out.push(read_state(fx, *id).await.0);
        }
        out
    }

    /// A Maven version is several rows. Holding its `.jar` holds the `.pom`,
    /// the sources and the javadoc too, and releasing it releases them.
    /// Another version stays downloadable throughout.
    #[tokio::test]
    async fn maven_hold_and_release_cover_every_file_of_the_version() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let paths = [
            "com/example/lib/1.0/lib-1.0.jar",
            "com/example/lib/1.0/lib-1.0.pom",
            "com/example/lib/1.0/lib-1.0-sources.jar",
            "com/example/lib/1.0/lib-1.0-javadoc.jar",
            "com/example/lib/1.0.1/lib-1.0.1.jar",
        ];
        let seeds = paths.map(|p| (p, None, None, None));
        let ids = seed_release_files(&fx, &seeds).await;

        let mut seen = Vec::new();
        let (held, held_body) = tdh::send(
            admin_router(&fx),
            quarantine_req(ids[0], r#"{"reason":"incident"}"#),
        )
        .await;
        for path in paths {
            let app = fx.router_with_auth(crate::api::handlers::maven::router());
            let uri = format!("/{}/{path}", fx.repo_key);
            seen.push(tdh::send(app, tdh::get(uri)).await.0);
        }
        // Released through another file of the version than the one held.
        let (released, _) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{}/release", ids[1]),
                "application/json",
                Bytes::from_static(b"{}"),
            ),
        )
        .await;
        let after = statuses(&fx, &ids).await;
        fx.teardown().await;

        assert_eq!(held, StatusCode::OK);
        let held_body: serde_json::Value = serde_json::from_slice(&held_body).expect("json");
        let changed = held_body["release_files_changed"].as_array();
        assert_eq!(changed.map(Vec::len), Some(3), "{held_body}");
        assert_eq!(
            seen,
            [
                StatusCode::CONFLICT,
                StatusCode::CONFLICT,
                StatusCode::CONFLICT,
                StatusCode::CONFLICT,
                StatusCode::OK,
            ],
            "jar, pom, sources, javadoc, another version"
        );
        assert_eq!(released, StatusCode::OK);
        let released = Some("released".to_string());
        assert_eq!(
            after,
            [
                released.clone(),
                released.clone(),
                released.clone(),
                released,
                None
            ]
        );
    }

    /// A release of a version frees only the bytes that were held: a `.pom`
    /// overwritten under the hold stays held when the `.jar` is released, and
    /// the answer names it. The file nobody touched is released.
    #[tokio::test]
    async fn maven_release_keeps_a_file_whose_bytes_changed_under_the_hold() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let seeds = [
            "com/example/lib/1.0/lib-1.0.jar",
            "com/example/lib/1.0/lib-1.0.pom",
            "com/example/lib/1.0/lib-1.0-sources.jar",
        ]
        .map(|p| (p, None, None, None));
        let ids = seed_release_files(&fx, &seeds).await;

        let (held, _) = tdh::send(
            admin_router(&fx),
            quarantine_req(ids[0], r#"{"reason":"incident"}"#),
        )
        .await;
        let while_held = statuses(&fx, &ids).await;
        sqlx::query("UPDATE artifacts SET checksum_sha256 = $2 WHERE id = $1")
            .bind(ids[1])
            .bind("b".repeat(64))
            .execute(&fx.pool)
            .await
            .expect("overwrite the held pom");
        let (released, body) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{}/release", ids[0]),
                "application/json",
                Bytes::from_static(b"{}"),
            ),
        )
        .await;
        let after = statuses(&fx, &ids).await;
        fx.teardown().await;

        let state = |s: &str| Some(s.to_string());
        assert_eq!(held, StatusCode::OK);
        assert_eq!(while_held, vec![state("quarantined"); 3]);
        assert_eq!(released, StatusCode::OK);
        assert_eq!(
            after,
            [state("released"), state("quarantined"), state("released")],
            "jar, overwritten pom, sources"
        );
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            body["release_files_unchanged"],
            serde_json::json!([ids[1]]),
            "{body}"
        );
    }

    /// A release clears only the hold it was asked to clear: a file the scan
    /// policy holds, one held for another reason and a rejected one keep
    /// their state, whether the other hold came before or after. A file still
    /// in its upload period goes back to it.
    #[tokio::test]
    async fn maven_release_keeps_the_holds_other_files_carry_on_their_own() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let held = Some("quarantined");
        let ids = seed_release_files(
            &fx,
            &[
                ("com/example/lib/1.0/lib-1.0.jar", None, None, None),
                (
                    "com/example/lib/1.0/lib-1.0-sources.jar",
                    held,
                    Some("admin"),
                    Some("licence review"),
                ),
                (
                    "com/example/lib/1.0/lib-1.0-javadoc.jar",
                    Some("rejected"),
                    None,
                    Some("malware"),
                ),
                (
                    "com/example/lib/1.0/lib-1.0-tests.jar",
                    held,
                    Some("scan_policy"),
                    Some("incident"),
                ),
                (
                    "com/example/lib/1.0/lib-1.0-all.jar",
                    held,
                    Some("upload"),
                    None,
                ),
            ],
        )
        .await;
        sqlx::query(
            "UPDATE artifacts SET quarantine_until = NOW() + INTERVAL '1 hour' WHERE id = $1",
        )
        .bind(ids[4])
        .execute(&fx.pool)
        .await
        .expect("time the upload hold");
        let upload_state = || {
            sqlx::query_as::<_, (Option<String>, Option<chrono::DateTime<chrono::Utc>>)>(
                "SELECT quarantine_source, quarantine_until FROM artifacts WHERE id = $1",
            )
            .bind(ids[4])
            .fetch_one(&fx.pool)
        };
        let upload_before = upload_state().await.expect("upload hold");
        let (quarantined, _) = tdh::send(
            admin_router(&fx),
            quarantine_req(ids[0], r#"{"reason":"incident"}"#),
        )
        .await;
        // Held by the scan policy after the administrator's hold.
        let policy = seed_release_files(
            &fx,
            &[(
                "com/example/lib/1.0/lib-1.0.pom",
                held,
                Some("scan_policy"),
                Some("incident"),
            )],
        )
        .await;
        let (_, _, sources_reason) = read_state(&fx, ids[1]).await;
        let upload_during = upload_state().await.expect("administrator hold");
        let (released, released_body) = tdh::send(
            admin_router(&fx),
            tdh::post(
                format!("/{}/release", ids[0]),
                "application/json",
                Bytes::from_static(b"{}"),
            ),
        )
        .await;
        let after = statuses(&fx, &[ids[0], ids[1], ids[2], policy[0], ids[3], ids[4]]).await;
        let upload_after = upload_state().await.expect("upload hold");
        fx.teardown().await;

        assert_eq!((quarantined, released), (StatusCode::OK, StatusCode::OK));
        assert_eq!(sources_reason.as_deref(), Some("licence review"));
        let body: serde_json::Value = serde_json::from_slice(&released_body).expect("json");
        let mut unchanged = vec![ids[1], ids[2], ids[3], policy[0]];
        unchanged.sort();
        assert_eq!(
            body["release_files_unchanged"],
            serde_json::json!(unchanged),
            "{body}"
        );
        assert_eq!(
            body["release_files_still_held"],
            serde_json::json!([ids[4]])
        );
        let after: Vec<_> = after.iter().map(Option::as_deref).collect();
        assert_eq!(
            after,
            [
                Some("released"),
                Some("quarantined"),
                Some("rejected"),
                Some("quarantined"),
                Some("quarantined"),
                Some("quarantined"),
            ],
            "jar, sources, javadoc, pom, tests, all"
        );
        assert_eq!(upload_during, (Some("admin".to_string()), None));
        assert_eq!(upload_after, upload_before);
    }

    /// A file in its upload period is rejected when its scan finds something.
    /// Under an administrator's hold on another file of the version the scan
    /// cannot write that, so releasing the version keeps the file held. Two files
    /// are kept that way, and releasing one of them by name leaves the other
    /// held, also after a new hold on that other file and a release of the
    /// version. The sources, scanned clean, are the control.
    #[tokio::test]
    async fn maven_release_keeps_a_file_whose_scan_found_something_meanwhile() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let upload = (Some("quarantined"), Some("upload"), None);
        let paths = [
            "com/example/lib/1.0/lib-1.0.pom",
            "com/example/lib/1.0/lib-1.0.jar",
            "com/example/lib/1.0/lib-1.0-sources.jar",
            "com/example/lib/1.0/lib-1.0-all.jar",
        ];
        let ids = seed_release_files(
            &fx,
            &[
                (paths[0], None, None, None),
                (paths[1], upload.0, upload.1, upload.2),
                (paths[2], upload.0, upload.1, upload.2),
                (paths[3], upload.0, upload.1, upload.2),
            ],
        )
        .await;
        // The period ends while the version is held, so nothing but the scan
        // result can keep a file from being released.
        sqlx::query(
            "UPDATE artifacts SET quarantine_until = NOW() - INTERVAL '1 minute' \
             WHERE id = ANY($1)",
        )
        .bind(&ids[1..])
        .execute(&fx.pool)
        .await
        .expect("time the upload holds");
        let act = |id: Uuid, action: &str| {
            tdh::send(
                admin_router(&fx),
                tdh::post(
                    format!("/{id}/{action}"),
                    "application/json",
                    Bytes::from_static(b"{}"),
                ),
            )
        };
        let (held, _) = act(ids[0], "quarantine").await;
        for (id, findings) in [(ids[1], 1), (ids[2], 0), (ids[3], 1)] {
            sqlx::query(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                    findings_count, completed_at) \
                 VALUES ($1, $2, 'dependency', 'completed', $3, NOW())",
            )
            .bind(id)
            .bind(fx.repo_id)
            .bind(findings)
            .execute(&fx.pool)
            .await
            .expect("record the scan");
        }
        let (released, body) = act(ids[0], "release").await;
        let fetch = |path: &str| {
            let app = fx.router_with_auth(crate::api::handlers::maven::router());
            tdh::send(app, tdh::get(format!("/{}/{path}", fx.repo_key)))
        };
        let mut seen = Vec::new();
        for path in paths {
            seen.push(fetch(path).await.0);
        }
        // Naming the file is the administrator's decision about it alone.
        let (named, _) = act(ids[1], "release").await;
        let mut after = Vec::new();
        for path in [paths[1], paths[3]] {
            after.push(fetch(path).await.0);
        }
        // This hold names the kept file and covers the version. The release
        // names the pom, so it decides nothing about the kept file.
        let (held_again, _) = act(ids[3], "quarantine").await;
        let (released_again, _) = act(ids[0], "release").await;
        let mut last = Vec::new();
        for path in [paths[0], paths[1], paths[3]] {
            last.push(fetch(path).await.0);
        }
        fx.teardown().await;

        assert_eq!([held, released, named], [StatusCode::OK; 3]);
        assert_eq!([held_again, released_again], [StatusCode::OK; 2]);
        assert_eq!(
            seen,
            [
                StatusCode::OK,
                StatusCode::CONFLICT,
                StatusCode::OK,
                StatusCode::CONFLICT
            ],
            "pom, jar, sources, all"
        );
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        // The files are listed in id order.
        let mut kept = [ids[1], ids[3]];
        kept.sort();
        assert_eq!(
            body["release_files_still_held"],
            serde_json::json!(kept),
            "{body}"
        );
        assert_eq!(after, [StatusCode::OK, StatusCode::CONFLICT], "jar, all");
        assert_eq!(
            last,
            [StatusCode::OK, StatusCode::OK, StatusCode::CONFLICT],
            "pom, jar, all"
        );
    }

    /// Rejecting one held file rejects the files under the same hold and leaves
    /// the others as they are. A format that stores a release as one row keeps
    /// the action on that row, even where paths share a directory.
    #[tokio::test]
    async fn rejection_covers_one_maven_hold_and_one_generic_file() {
        for (format, same) in [("maven", "rejected"), ("generic", "quarantined")] {
            let Some(fx) = tdh::Fixture::setup("local", format).await else {
                return;
            };
            let incident = (Some("quarantined"), Some("admin"), Some("incident"));
            let ids = seed_release_files(
                &fx,
                &[
                    (
                        "com/example/lib/1.0/lib-1.0.jar",
                        incident.0,
                        incident.1,
                        incident.2,
                    ),
                    (
                        "com/example/lib/1.0/lib-1.0.pom",
                        incident.0,
                        incident.1,
                        incident.2,
                    ),
                    ("com/example/lib/1.0/lib-1.0-sources.jar", None, None, None),
                ],
            )
            .await;
            let (status, body) = tdh::send(
                admin_router(&fx),
                tdh::post(
                    format!("/{}/reject", ids[0]),
                    "application/json",
                    Bytes::from_static(b"{}"),
                ),
            )
            .await;
            let after = statuses(&fx, &ids).await;
            fx.teardown().await;

            assert_eq!(status, StatusCode::OK, "{format}");
            let after: Vec<_> = after.iter().map(Option::as_deref).collect();
            assert_eq!(after, [Some("rejected"), Some(same), None], "{format}");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
            let (changed, unchanged) = match format {
                "maven" => (serde_json::json!([ids[1]]), serde_json::json!([ids[2]])),
                _ => (serde_json::Value::Null, serde_json::Value::Null),
            };
            assert_eq!(body["release_files_changed"], changed, "{body}");
            assert_eq!(body["release_files_unchanged"], unchanged, "{body}");
        }
    }

    /// `com.example:lib:1` is a directory above `com.example.lib.1:foo:2.0`,
    /// which is another release.
    #[tokio::test]
    async fn actions_do_not_reach_a_release_in_a_deeper_group() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let ids = seed_release_files(
            &fx,
            &[
                ("com/example/lib/1/lib-1.jar", None, None, None),
                ("com/example/lib/1/lib-1.pom", None, None, None),
                ("com/example/lib/1/foo/2.0/foo-2.0.jar", None, None, None),
            ],
        )
        .await;
        let mut seen = Vec::new();
        for action in ["quarantine", "reject"] {
            let request = tdh::post(
                format!("/{}/{action}", ids[0]),
                "application/json",
                Bytes::from_static(b"{}"),
            );
            let (status, _) = tdh::send(admin_router(&fx), request).await;
            seen.push((status, statuses(&fx, &ids).await));
        }
        fx.teardown().await;

        for ((status, after), want) in seen.iter().zip(["quarantined", "rejected"]) {
            assert_eq!(*status, StatusCode::OK, "{want}");
            let after: Vec<_> = after.iter().map(Option::as_deref).collect();
            assert_eq!(after, [Some(want), Some(want), None]);
        }
    }

    // -----------------------------------------------------------------------
    // #3174: `can_access_repo` is TOKEN SCOPE, not repository visibility.
    // -----------------------------------------------------------------------

    /// Flip the fixture repository's `is_public` flag.
    async fn set_repo_public(fx: &tdh::Fixture, public: bool) {
        sqlx::query("UPDATE repositories SET is_public = $1 WHERE id = $2")
            .bind(public)
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set is_public");
    }

    /// `GET /{artifact_id}` as `auth`, decoded.
    async fn status_as(
        fx: &tdh::Fixture,
        auth: crate::api::middleware::auth::AuthExtension,
        artifact_id: Uuid,
    ) -> (StatusCode, serde_json::Value) {
        let app = tdh::router_with_auth(router(), fx.state.clone(), auth);
        let (status, body) = tdh::send(app, tdh::get(format!("/{artifact_id}"))).await;
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// A private repository's quarantine status must not be readable by an
    /// authenticated caller who holds no grant on it (#3174).
    ///
    /// The caller shape that matters is [`tdh::make_auth`]: a non-admin with
    /// `allowed_repo_ids = AccessScope::Admin`, i.e. unrestricted token scope.
    /// That is exactly a browser JWT session, and it is the shape for which the
    /// pre-fix `can_access_repo` gate returned `true` for every repository in
    /// the instance — so the endpoint disclosed existence, hold status, and the
    /// free-text `quarantine_reason` (the malware / CVE finding) cross-tenant.
    ///
    /// Both positive controls run against the SAME fixture and the SAME
    /// artifact, so a "fix" that denied everyone would fail here.
    #[tokio::test]
    async fn test_status_private_repo_denies_non_member_but_not_holders() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let reason = "Policy 'cve-gate': 2 findings at or above high";
        let artifact_id = seed_artifact(&fx, Some("quarantined"), None, Some(reason)).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        // NEGATIVE: authenticated, unrestricted scope, no grant on the repo.
        let (out_status, out_json) =
            status_as(&fx, tdh::make_auth(outsider, &outname), artifact_id).await;
        // POSITIVE CONTROL 1: the fixture user holds a developer grant.
        let (member_status, member_json) =
            status_as(&fx, tdh::make_auth(fx.user_id, &fx.username), artifact_id).await;
        // POSITIVE CONTROL 2: a global admin.
        let (admin_status, admin_json) =
            status_as(&fx, tdh::admin_auth(fx.user_id, &fx.username), artifact_id).await;

        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        assert_eq!(
            out_status,
            StatusCode::NOT_FOUND,
            "a non-member must not learn that a private repo's artifact exists; got {out_json}"
        );
        assert!(
            out_json.get("quarantine_reason").is_none(),
            "the security finding must not be disclosed to a non-member: {out_json}"
        );

        assert_eq!(
            member_status,
            StatusCode::OK,
            "member must still read status"
        );
        assert_eq!(member_json["quarantine_status"], "quarantined");
        assert_eq!(member_json["quarantine_reason"], reason);

        assert_eq!(admin_status, StatusCode::OK, "admin must still read status");
        assert_eq!(admin_json["quarantine_reason"], reason);
    }

    /// On a PUBLIC repository the existence gate opens — anyone may see that
    /// the artifact is held — but `quarantine_reason` is per-artifact security
    /// detail and stays with callers who actually HOLD the repository (#3174).
    ///
    /// This is the behavior the pre-fix comment claimed ("excludes an
    /// authenticated caller who merely happens to be able to read a public
    /// one") and did not implement: `can_access_repo` is `true` for every
    /// unscoped principal, so the reason went to everyone.
    ///
    /// The member and admin controls are in the same fixture, so hiding the
    /// reason unconditionally would fail.
    #[tokio::test]
    async fn test_status_public_repo_reason_only_to_repo_holders() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        set_repo_public(&fx, true).await;
        let reason = "Policy 'malware-gate': eicar signature match";
        let artifact_id = seed_artifact(&fx, Some("quarantined"), None, Some(reason)).await;
        let (outsider, outname) = tdh::create_user(&fx.pool).await;

        // NEGATIVE: reads the public repo fine, but holds no grant on it.
        let (out_status, out_json) =
            status_as(&fx, tdh::make_auth(outsider, &outname), artifact_id).await;
        // POSITIVE CONTROL 1: grant holder.
        let (member_status, member_json) =
            status_as(&fx, tdh::make_auth(fx.user_id, &fx.username), artifact_id).await;
        // POSITIVE CONTROL 2: admin.
        let (admin_status, admin_json) =
            status_as(&fx, tdh::admin_auth(fx.user_id, &fx.username), artifact_id).await;

        tdh::cleanup_user(&fx.pool, outsider).await;
        fx.teardown().await;

        assert_eq!(
            out_status,
            StatusCode::OK,
            "a public repo's hold STATUS stays readable: {out_json}"
        );
        assert_eq!(out_json["quarantine_status"], "quarantined");
        assert_eq!(out_json["is_blocked"], true);
        assert!(
            out_json.get("quarantine_reason").is_none(),
            "the finding text must not reach a caller who merely reads a public \
             repo: {out_json}"
        );

        assert_eq!(member_status, StatusCode::OK);
        assert_eq!(
            member_json["quarantine_reason"], reason,
            "a grant holder must still receive the reason"
        );
        assert_eq!(admin_status, StatusCode::OK);
        assert_eq!(
            admin_json["quarantine_reason"], reason,
            "an admin must still receive the reason"
        );
    }

    // -----------------------------------------------------------------------
    // #3912: release of HELD PROXY-CACHE entries, keyed on (repo, path)
    // -----------------------------------------------------------------------

    /// Seed a held proxy-cache entry for the fixture repo: the content object
    /// and its held sidecar in the proxy fs storage, plus the catalog row
    /// mirroring the hold. Returns the entry's logical path.
    async fn seed_held_proxy_entry(fx: &tdh::Fixture, cache_root: &std::path::Path) -> String {
        let path = format!("pkg/held-{}.bin", &Uuid::new_v4().to_string()[..8]);
        let storage_key = format!("proxy-cache/{}/{path}/__content__", fx.repo_key);
        let metadata_key = format!("proxy-cache/{}/{path}/__cache_meta__.json", fx.repo_key);
        let body = b"held-proxied-body";
        let checksum = {
            use sha2::{Digest, Sha256};
            format!("{:x}", Sha256::digest(body.as_slice()))
        };
        let until = Utc::now() + Duration::minutes(45);

        let content_path = cache_root.join(&storage_key);
        std::fs::create_dir_all(content_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&content_path, body).expect("write content");
        let metadata = crate::services::proxy_service::CacheMetadata {
            cached_at: Utc::now(),
            upstream_etag: None,
            storage_etag: None,
            last_modified: None,
            negative_cached_until: None,
            quarantine_until: Some(until),
            expires_at: Utc::now() + Duration::hours(24),
            content_type: Some("application/octet-stream".to_string()),
            content_encoding: None,
            upstream_commit_sha: None,
            size_bytes: body.len() as i64,
            checksum_sha256: checksum.clone(),
            revalidate: false,
        };
        std::fs::write(
            cache_root.join(&metadata_key),
            serde_json::to_vec(&metadata).expect("sidecar json"),
        )
        .expect("write sidecar");

        sqlx::query(
            "INSERT INTO proxy_cache_artifacts (repository_id, path, storage_key, \
             metadata_key, size_bytes, checksum_sha256, quarantine_until) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(fx.repo_id)
        .bind(&path)
        .bind(&storage_key)
        .bind(&metadata_key)
        .bind(body.len() as i64)
        .bind(&checksum)
        .bind(until)
        .execute(&fx.pool)
        .await
        .expect("insert held catalog row");

        path
    }

    /// The release endpoint clears the sidecar hold AND stamps the catalog
    /// row, so the read path serves the entry immediately after the release.
    #[tokio::test]
    async fn test_release_proxy_cache_entry_releases_held_entry() {
        let Some(fx) = tdh::Fixture::setup("remote", "generic").await else {
            return;
        };
        let tmp = std::env::temp_dir().join(format!("q3912-rel-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), tmp.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), tmp.to_str().unwrap(), proxy.clone());
        let path = seed_held_proxy_entry(&fx, &tmp).await;

        // Control: the read path refuses the held entry before the release.
        let held = proxy.cache_quarantine_gate(&fx.repo_key, &path).await;
        assert!(
            matches!(held, Err(AppError::Conflict(_))),
            "a held entry must 409 before release, got {held:?}"
        );

        let Json(resp) = release_proxy_cache_entry(
            State(state.clone()),
            Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
            Path(fx.repo_key.clone()),
            Json(ReleaseProxyCacheRequest { path: path.clone() }),
        )
        .await
        .expect("admin release must succeed");
        assert!(resp.released);
        assert_eq!(resp.path, path);

        // The catalog row is stamped: hold cleared, release recorded.
        let (db_until, db_released): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) =
            sqlx::query_as(
                "SELECT quarantine_until, quarantine_released_at FROM proxy_cache_artifacts \
                 WHERE repository_id = $1 AND path = $2",
            )
            .bind(fx.repo_id)
            .bind(&path)
            .fetch_one(&fx.pool)
            .await
            .expect("read catalog row");
        assert!(db_until.is_none(), "release clears the hold");
        assert!(db_released.is_some(), "release is stamped");

        // The read path serves the released entry immediately.
        proxy
            .cache_quarantine_gate(&fx.repo_key, &path)
            .await
            .expect("a released entry must no longer 409");

        // A second release is a 409, exactly like the hosted endpoint's
        // not-quarantined refusal.
        let err = release_proxy_cache_entry(
            State(state.clone()),
            Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
            Path(fx.repo_key.clone()),
            Json(ReleaseProxyCacheRequest { path: path.clone() }),
        )
        .await
        .expect_err("a double release must be refused");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");

        // #4710: the release is audited against the repository, with the path.
        let row = tdh::audit_row_eventually(&fx.pool, fx.repo_id, "QUARANTINE_RELEASED").await;

        fx.teardown().await;
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(row.user_id, Some(fx.user_id));
        assert_eq!(row.resource_type, "repository");
        assert_eq!(row.details["path"], path.as_str());
        assert_eq!(row.details["proxy_cache"], true);
    }

    /// Authz and lookup failures: admin-only (403), unauthenticated (401),
    /// unknown path/repo (404), empty path (400).
    #[tokio::test]
    async fn test_release_proxy_cache_entry_authz_and_lookup_failures() {
        let Some(fx) = tdh::Fixture::setup("remote", "generic").await else {
            return;
        };
        let tmp = std::env::temp_dir().join(format!("q3912-authz-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), tmp.to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), tmp.to_str().unwrap(), proxy.clone());
        let path = seed_held_proxy_entry(&fx, &tmp).await;

        // Anonymous: 401.
        let err = release_proxy_cache_entry(
            State(state.clone()),
            Extension(None),
            Path(fx.repo_key.clone()),
            Json(ReleaseProxyCacheRequest { path: path.clone() }),
        )
        .await
        .expect_err("anonymous release must be refused");
        assert!(matches!(err, AppError::Authentication(_)), "got {err:?}");

        // Non-admin: 403, and the hold must still be in place afterwards.
        let err = release_proxy_cache_entry(
            State(state.clone()),
            Extension(Some(tdh::make_auth(fx.user_id, &fx.username))),
            Path(fx.repo_key.clone()),
            Json(ReleaseProxyCacheRequest { path: path.clone() }),
        )
        .await
        .expect_err("a non-admin release must be refused");
        assert!(matches!(err, AppError::Authorization(_)), "got {err:?}");
        let held = proxy.cache_quarantine_gate(&fx.repo_key, &path).await;
        assert!(
            matches!(held, Err(AppError::Conflict(_))),
            "a refused release must leave the hold in place, got {held:?}"
        );

        // Unknown path: 404 (no existence oracle — same answer for a path in
        // another repository).
        let err = release_proxy_cache_entry(
            State(state.clone()),
            Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
            Path(fx.repo_key.clone()),
            Json(ReleaseProxyCacheRequest {
                path: "pkg/never-cached.bin".to_string(),
            }),
        )
        .await
        .expect_err("unknown cached path must 404");
        assert!(matches!(err, AppError::NotFound(_)), "got {err:?}");

        // Unknown repository: 404.
        let err = release_proxy_cache_entry(
            State(state.clone()),
            Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
            Path(format!("no-such-{}", &Uuid::new_v4().to_string()[..8])),
            Json(ReleaseProxyCacheRequest { path: path.clone() }),
        )
        .await
        .expect_err("unknown repository must 404");
        assert!(matches!(err, AppError::NotFound(_)), "got {err:?}");

        // Empty path: 400.
        let err = release_proxy_cache_entry(
            State(state.clone()),
            Extension(Some(tdh::admin_auth(fx.user_id, &fx.username))),
            Path(fx.repo_key.clone()),
            Json(ReleaseProxyCacheRequest {
                path: "   ".to_string(),
            }),
        )
        .await
        .expect_err("an empty path must be a validation error");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");

        fx.teardown().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// #5253: the reason-gate predicate the quarantine status endpoint and
    /// the MCP registry surface share: admin and grant holder pass, a caller
    /// who can see the repository only because it is public does not, and a
    /// token scoped to another repository does not.
    #[tokio::test]
    async fn reason_gate_predicate_admits_only_repository_holders_5253() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let member = tdh::make_auth(fx.user_id, &fx.username);
        assert!(caller_passes_reason_gate(&fx.pool, &member, fx.repo_id)
            .await
            .unwrap());
        let (other, other_name) = tdh::create_user(&fx.pool).await;
        assert!(caller_passes_reason_gate(
            &fx.pool,
            &tdh::admin_auth(other, &other_name),
            fx.repo_id
        )
        .await
        .unwrap());
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        assert!(!caller_passes_reason_gate(
            &fx.pool,
            &tdh::make_auth(other, &other_name),
            fx.repo_id
        )
        .await
        .unwrap());
        let scoped = AuthExtension {
            allowed_repo_ids: crate::models::access_scope::AccessScope::Restricted(vec![
                Uuid::new_v4(),
            ]),
            ..member
        };
        assert!(!caller_passes_reason_gate(&fx.pool, &scoped, fx.repo_id)
            .await
            .unwrap());
        tdh::cleanup_user(&fx.pool, other).await;
        fx.teardown().await;
    }

    /// #5766: the release body is optional (the route took none before), so
    /// the OpenAPI document must not mark it required; generated clients
    /// would otherwise force one.
    #[test]
    fn release_request_body_is_optional_in_openapi() {
        let doc = serde_json::to_value(QuarantineApiDoc::openapi()).unwrap();
        let body = doc["paths"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(p, _)| p.ends_with("/{artifact_id}/release"))
            .map(|(_, v)| v["post"]["requestBody"].clone())
            .expect("the release path is documented");
        assert!(
            body.get("content").is_some(),
            "the body is documented: {body}"
        );
        assert_ne!(
            body.get("required"),
            Some(&serde_json::Value::Bool(true)),
            "the release body must not be required: {body}"
        );
    }

    /// One format's generated index: where a version is stored and how a
    /// client reads the list of versions.
    struct IndexCase {
        format: &'static str,
        router: fn() -> axum::Router<crate::api::SharedState>,
        name: &'static str,
        /// `{v}` is the version.
        path: &'static str,
        metadata: serde_json::Value,
        /// Below `/{repo_key}/`.
        index: String,
        /// The index is read with this POST body, not a GET.
        post: Option<&'static str>,
        /// The index names only the newest version that is not held.
        newest_only: bool,
    }

    fn index_cases() -> Vec<IndexCase> {
        use crate::api::handlers as h;
        let none = serde_json::json!({});
        let case = |format: &'static str,
                    router: fn() -> axum::Router<crate::api::SharedState>,
                    name: &'static str,
                    path: &'static str,
                    index: &str| IndexCase {
            format,
            router,
            name,
            path,
            metadata: none.clone(),
            index: index.to_string(),
            post: None,
            newest_only: false,
        };
        vec![
            case(
                "cargo",
                h::cargo::router,
                "heldpkg",
                "heldpkg/{v}/heldpkg-{v}.crate",
                "index/he/ld/heldpkg",
            ),
            case(
                "rubygems",
                h::rubygems::router,
                "heldpkg",
                "heldpkg-{v}/heldpkg-{v}.gem",
                "specs.4.8.gz",
            ),
            case(
                "hex",
                h::hex::router,
                "heldpkg",
                "heldpkg/{v}/heldpkg-{v}.tar",
                "versions",
            ),
            case(
                "nuget",
                h::nuget::router,
                "heldpkg",
                "heldpkg/{v}/heldpkg.{v}.nupkg",
                "v3/flatcontainer/heldpkg/index.json",
            ),
            case(
                "composer",
                h::composer::router,
                "acme/heldpkg",
                "acme/heldpkg/{v}/heldpkg-{v}.zip",
                "p2/acme/heldpkg.json",
            ),
            case(
                "npm",
                h::npm::router,
                "heldpkg",
                "heldpkg/{v}/heldpkg-{v}.tgz",
                "heldpkg",
            ),
            case(
                "cocoapods",
                h::cocoapods::router,
                "heldpkg",
                "heldpkg/{v}/heldpkg-{v}.tar.gz",
                &crate::formats::cocoapods::cdn_index_file_name("heldpkg"),
            ),
            case(
                "cocoapods",
                h::cocoapods::router,
                "heldpkg",
                "heldpkg/{v}/heldpkg-{v}.tar.gz",
                "all_specs",
            ),
            case(
                "puppet",
                h::puppet::router,
                "acme-heldpkg",
                "acme-heldpkg/{v}/acme-heldpkg-{v}.tar.gz",
                "v3/releases?module=acme-heldpkg",
            ),
            IndexCase {
                newest_only: true,
                ..case(
                    "vscode",
                    h::vscode::router,
                    "acme.heldpkg",
                    "acme/heldpkg/acme.heldpkg-{v}.vsix",
                    "api/extensions/acme/heldpkg/latest",
                )
            },
            IndexCase {
                metadata: serde_json::json!({"groupId": "com.acme", "artifactId": "heldpkg"}),
                ..case(
                    "maven",
                    h::maven::router,
                    "heldpkg",
                    "com/acme/heldpkg/{v}/heldpkg-{v}.jar",
                    "com/acme/heldpkg/maven-metadata.xml",
                )
            },
            IndexCase {
                metadata: serde_json::json!({
                    "publisher": "acme",
                    "extension_name": "heldpkg",
                    "engine": "^1.75.0",
                }),
                post: Some(
                    r#"{"filters":[{"criteria":[],"pageNumber":1,"pageSize":50}],"flags":1}"#,
                ),
                ..case(
                    "vscode",
                    h::vscode::router,
                    "acme.heldpkg",
                    "acme/heldpkg/acme.heldpkg-{v}.vsix",
                    "gallery/extensionquery",
                )
            },
        ]
    }

    /// Which of `versions` the index lists. The body is searched as bytes, and
    /// inflated first when it is a gzip document (RubyGems, Hex). A yanked
    /// line of a Cargo index does not count.
    async fn listed(fx: &tdh::Fixture, case: &IndexCase, versions: &[&str]) -> Vec<bool> {
        use std::io::Read as _;
        let uri = format!("/{}/{}", fx.repo_key, case.index);
        let request = match case.post {
            Some(body) => tdh::post(uri, "application/json", Bytes::from_static(body.as_bytes())),
            None => tdh::get(uri),
        };
        let (_, body) = tdh::send(fx.router_with_auth((case.router)()), request).await;
        let mut text = Vec::new();
        if body.starts_with(&[0x1f, 0x8b]) {
            flate2::read::GzDecoder::new(&body[..])
                .read_to_end(&mut text)
                .expect("gzip index");
        } else {
            text.extend_from_slice(&body);
        }
        let text = String::from_utf8_lossy(&text);
        let text: Vec<&str> = text
            .lines()
            .filter(|line| !line.contains(r#""yanked":true"#))
            .collect();
        let text = text.join("\n");
        versions.iter().map(|v| text.contains(v)).collect()
    }

    /// Every generated index of a hosted repository leaves out a held version
    /// (Cargo lists it as yanked) and lists it again after the release. The
    /// index of a virtual repository keeps listing it, also when every version
    /// is held, so that no other member's version is chosen in its place.
    /// The versions are unusual so that no other text in an index matches.
    #[tokio::test]
    async fn generated_indexes_leave_out_held_versions() {
        use sha2::Digest;
        const VERSIONS: [&str; 2] = ["41.7.3", "42.8.5"];
        let mut wrong = Vec::new();
        let runs = index_cases()
            .into_iter()
            .map(|case| (case, "local"))
            // The CocoaPods index is refused for a virtual repository. The
            // virtual VS Code gallery leaves held versions out, but no other
            // member's extension takes their place (tested in `vscode.rs`).
            .chain(
                index_cases()
                    .into_iter()
                    .filter(|case| !["cocoapods", "vscode"].contains(&case.format))
                    .map(|case| (case, "virtual")),
            );
        for (case, repo_type) in runs {
            let Some(fx) = tdh::Fixture::setup(repo_type, case.format).await else {
                return;
            };
            // The VS Code gallery answers for public repositories only.
            tdh::publish_repo(&fx.pool, fx.repo_id).await;
            let member = if repo_type == "virtual" {
                let member = tdh::create_repo(&fx.pool, "local", case.format).await;
                tdh::publish_repo(&fx.pool, member.0).await;
                tdh::link_virtual_member(&fx.pool, fx.repo_id, member.0, 1).await;
                Some(member)
            } else {
                None
            };
            let hosted = match &member {
                Some((id, key, dir)) => tdh::make_repo_info(*id, key, dir, "local", None),
                None => fx.repo_info("local", None),
            };
            let mut ids = Vec::new();
            for version in VERSIONS {
                let path = case.path.replace("{v}", version);
                let content = format!("content of {path}");
                let id = tdh::seed_artifact_with_checksum(
                    &fx.state,
                    &fx.pool,
                    &hosted,
                    &format!("held-index/{path}"),
                    &path,
                    case.name,
                    version,
                    "application/octet-stream",
                    Bytes::from(content.clone()),
                    fx.user_id,
                    &format!("{:x}", sha2::Sha256::digest(content.as_bytes())),
                )
                .await;
                let mut metadata = case.metadata.clone();
                metadata["version"] = serde_json::json!(version);
                sqlx::query(
                    "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
                     VALUES ($1, $2, $3)",
                )
                .bind(id)
                .bind(case.format)
                .bind(metadata)
                .execute(&fx.pool)
                .await
                .expect("seed artifact_metadata");
                ids.push(id);
            }

            let to_hold = if member.is_some() {
                &ids[..]
            } else {
                &ids[1..]
            };
            let before = listed(&fx, &case, &VERSIONS).await;
            let mut statuses = Vec::new();
            for id in to_hold {
                let request = quarantine_req(*id, "{}");
                statuses.push(tdh::send(admin_router(&fx), request).await.0);
            }
            let held = listed(&fx, &case, &VERSIONS).await;
            // Maven clients read these two instead of the list.
            let newest = ["<latest>42.8.5</latest>", "<release>42.8.5</release>"];
            let newest_held = listed(&fx, &case, &newest).await;
            for id in to_hold {
                let request = tdh::post(
                    format!("/{id}/release"),
                    "application/json",
                    Bytes::from_static(b"{}"),
                );
                statuses.push(tdh::send(admin_router(&fx), request).await.0);
            }
            let released = listed(&fx, &case, &VERSIONS).await;

            if let Some((id, _, dir)) = &member {
                tdh::cleanup_member_repo(&fx.pool, *id, dir).await;
            }
            fx.teardown().await;

            assert!(
                statuses.iter().all(|status| *status == StatusCode::OK),
                "{} {repo_type}: {statuses:?}",
                case.format
            );
            let while_held = match (repo_type, case.format) {
                ("local", _) => [true, false],
                // Composer reads one package from the first member that has it,
                // so a version left out there cannot come from another one.
                (_, "composer") => [false, false],
                _ => [true, true],
            };
            let seen = [before, held, released];
            let not_held = if case.newest_only {
                [false, true]
            } else {
                [true, true]
            };
            if seen != [not_held, while_held, not_held] {
                wrong.push((case.format, repo_type, seen));
            }
            if case.format == "maven" {
                assert_eq!(newest_held, [repo_type == "virtual"; 2], "{repo_type}");
            }
        }
        assert!(wrong.is_empty(), "listed before, held, released: {wrong:?}");
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        get_quarantine_status,
        quarantine_artifact,
        release_artifact,
        reject_artifact,
        release_proxy_cache_entry,
    ),
    components(schemas(
        QuarantineStatusResponse,
        QuarantineNowRequest,
        ReleaseRequest,
        QuarantineActionResponse,
        RejectRequest,
        ReleaseProxyCacheRequest,
        ProxyCacheReleaseResponse,
    )),
    tags(
        (name = "quarantine", description = "Artifact quarantine period management"),
    )
)]
pub struct QuarantineApiDoc;

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod scoped_admin_gate_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    /// An admin principal whose credential is restricted to another
    /// repository (as if `with_scope_gated_admin` had kept `is_admin`): the
    /// handler gate must refuse it on its own (#3901, GHSA-8jr5-m466-gr96).
    fn scoped_admin() -> crate::api::middleware::auth::AuthExtension {
        let mut a =
            crate::api::handlers::test_db_helpers::admin_auth(uuid::Uuid::new_v4(), "scoped-admin");
        a.is_api_token = true;
        a.scopes = Some(vec!["admin".to_string()]);
        a.allowed_repo_ids =
            crate::models::access_scope::AccessScope::Restricted(vec![uuid::Uuid::new_v4()]);
        a
    }

    fn forbidden<T: std::fmt::Debug>(r: &crate::error::Result<T>) -> bool {
        matches!(r, Err(crate::error::AppError::Authorization(_)))
    }

    #[tokio::test]
    async fn scoped_admin_cannot_quarantine_release_or_reject() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let state = tdh::build_state(pool, "/tmp");
        let id = Uuid::new_v4();
        let q = quarantine_artifact(
            State(state.clone()),
            Extension(Some(scoped_admin())),
            Path(id),
            Bytes::new(),
        )
        .await
        .map(|_| ());
        let r = release_artifact(
            State(state.clone()),
            Extension(Some(scoped_admin())),
            Path(id),
            Bytes::new(),
        )
        .await
        .map(|_| ());
        assert!(forbidden(&q), "quarantine: {q:?}");
        assert!(forbidden(&r), "release: {r:?}");
    }
}

/// GHSA-qj5p-g25j-f7cx: an admin quarantine release of a non-OCI artifact is
/// bound to the bytes the admin reviewed. Router-level: the upload, the overwrite,
/// the release and the download all go through `create_router`, so the
/// generic upload upsert, the upload hold (`apply_upload_hold`), the release
/// handler (`release_artifact` -> `release_bound` -> `hold_binding`) and the
/// download gate are the production ones.
///
/// An administrator who reviewed B1 and then releases the row the way the web
/// UI does for every non-OCI artifact (no body, the UI sends
/// `expected_digest` only for OCI manifests) must not release B2, bytes that
/// replaced B1 under the same row after review. Controls: a release naming
/// B1's digest is refused; a release naming B2's digest, as reported by the
/// status endpoint, releases B2; a release without a body still releases
/// bytes that did not change.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod release_binding_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    const B1: &[u8] = b"release-binding B1: the bytes the admin reviewed";
    const B2: &[u8] = b"release-binding B2: bytes swapped in after review";
    const PATH: &str = "bound/held.bin";
    /// An ordinary file whose path has the shape of an OCI manifest row. It is
    /// bound like any other file, also in an OCI repository: the generic
    /// upload route writes there too, and no tag push writes this path.
    const MANIFEST_SHAPED_PATH: &str = "app/manifest.json";

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    async fn bearer(fx: &tdh::Fixture, user_id: Uuid) -> String {
        let user =
            sqlx::query_as::<_, crate::models::user::User>("SELECT * FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&fx.pool)
                .await
                .unwrap();
        crate::services::auth_service::AuthService::new(
            fx.pool.clone(),
            std::sync::Arc::new(fx.state.config.clone()),
        )
        .generate_tokens(&user)
        .unwrap()
        .access_token
    }

    async fn send(
        fx: &tdh::Fixture,
        bearer: &str,
        method: &str,
        uri: String,
        body: Option<Vec<u8>>,
        headers: &[(&str, String)],
    ) -> (StatusCode, Bytes) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"));
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        let body = match body {
            Some(b) => Body::from(b),
            None => Body::empty(),
        };
        tdh::send(
            crate::api::routes::create_router(fx.state.clone()),
            req.body(body).unwrap(),
        )
        .await
    }

    async fn row(fx: &tdh::Fixture, path: &str) -> (Uuid, String, Option<String>) {
        sqlx::query_as(
            "SELECT id, checksum_sha256::text, quarantine_status FROM artifacts \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(fx.repo_id)
        .bind(path)
        .fetch_one(&fx.pool)
        .await
        .expect("artifact row")
    }

    fn text(b: &Bytes) -> String {
        String::from_utf8_lossy(b).chars().take(240).collect()
    }

    #[tokio::test]
    async fn release_without_digest_does_not_release_bytes_swapped_after_review() {
        for (format, path) in [
            ("generic", PATH),
            ("generic", MANIFEST_SHAPED_PATH),
            ("docker", MANIFEST_SHAPED_PATH),
        ] {
            swapped_bytes_stay_held(format, path).await;
        }
    }

    async fn swapped_bytes_stay_held(format: &str, path: &str) {
        let Some(fx) = tdh::Fixture::setup("local", format).await else {
            return;
        };
        // The publisher is the fixture user: an ordinary `developer` of the
        // repository, not an admin.
        let publisher = bearer(&fx, fx.user_id).await;
        // The reviewing administrator: a separate instance admin.
        let (admin_id, _) = tdh::create_user(&fx.pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        let admin = bearer(&fx, admin_id).await;
        // Upload quarantine on, 60 minutes, as the repository setting stores it.
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'quarantine_enabled', 'true'), ($1, 'quarantine_duration_minutes', '60')",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("enable quarantine");
        crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);

        let put_uri = format!("/api/v1/repositories/{}/artifacts/{path}", fx.repo_key);
        let dl_uri = format!("/api/v1/repositories/{}/download/{path}", fx.repo_key);
        let octet = ("content-type", "application/octet-stream".to_string());

        // 1. Publisher uploads B1; it is held.
        let (s, b) = send(
            &fx,
            &publisher,
            "PUT",
            put_uri.clone(),
            Some(B1.to_vec()),
            std::slice::from_ref(&octet),
        )
        .await;
        eprintln!("[publisher] PUT B1 -> {s} {}", text(&b));
        assert!(s.is_success(), "upload B1: {s}");
        let (id1, sum1, q1) = row(&fx, path).await;
        eprintln!(
            "after B1: id={id1} checksum={} quarantine_status={q1:?}",
            sum1.trim()
        );
        assert_eq!(sum1.trim(), sha(B1));
        assert_eq!(
            q1.as_deref(),
            Some("quarantined"),
            "B1 must be held on upload"
        );
        // CONTROL: the hold is live for this row.
        let (s, _) = send(&fx, &publisher, "GET", dl_uri.clone(), None, &[]).await;
        eprintln!("control: download of held B1 -> {s}");
        assert!(
            !s.is_success(),
            "control: held B1 must not be served, got {s}"
        );

        // 2. The administrator reviews the held artifact: reads its status
        // and the checksum of the bytes under review.
        let (s, b) = send(
            &fx,
            &admin,
            "GET",
            format!("/api/v1/quarantine/{id1}"),
            None,
            &[],
        )
        .await;
        eprintln!("[admin] GET /api/v1/quarantine/{id1} -> {s} {}", text(&b));
        let reviewed = sum1.trim().to_string();
        let status_body: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        eprintln!("[admin] reviewed checksum: {reviewed} (sha256(B1))");

        // 3. Before the release lands, the publisher replaces B1 with B2 under
        // the same row (`If-Match` compare-and-swap, #4186).
        let (s, b) = send(
            &fx,
            &publisher,
            "PUT",
            put_uri.clone(),
            Some(B2.to_vec()),
            &[octet.clone(), ("if-match", format!("\"{}\"", sha(B1)))],
        )
        .await;
        eprintln!(
            "[publisher] PUT B2 with If-Match sha256(B1) -> {s} {}",
            text(&b)
        );
        assert!(s.is_success(), "overwrite with B2: {s}");
        let (id2, sum2, q2) = row(&fx, path).await;
        eprintln!(
            "after B2: same row id = {}, checksum = sha256(B2): {}, quarantine_status={q2:?}",
            id1 == id2,
            sum2.trim() == sha(B2)
        );
        assert_eq!(id1, id2, "the overwrite keeps the row id");
        assert_eq!(sum2.trim(), sha(B2), "the row now holds B2");
        assert_eq!(q2.as_deref(), Some("quarantined"), "B2 is still held");
        let (_, b) = send(
            &fx,
            &admin,
            "GET",
            format!("/api/v1/quarantine/{id1}"),
            None,
            &[],
        )
        .await;
        let after_swap: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();

        // CONTROL: a release that names the reviewed digest is refused.
        let release_uri = format!("/api/v1/quarantine/{id1}/release");
        let (s_bound, b) = send(
            &fx,
            &admin,
            "POST",
            release_uri.clone(),
            Some(
                serde_json::to_vec(
                    &serde_json::json!({"expected_digest": format!("sha256:{reviewed}")}),
                )
                .unwrap(),
            ),
            &[("content-type", "application/json".to_string())],
        )
        .await;
        let (_, _, q_after_bound) = row(&fx, path).await;
        eprintln!(
            "control: [admin] POST release with expected_digest=sha256(B1) -> {s_bound} {} ; status now {q_after_bound:?}",
            text(&b)
        );
        assert_eq!(
            s_bound,
            StatusCode::CONFLICT,
            "control: the bound release must be refused"
        );
        assert_eq!(q_after_bound.as_deref(), Some("quarantined"));

        // 4. The finding: the administrator releases as the web UI does for a
        // non-OCI artifact, with no body.
        let (s_rel, b_rel) = send(&fx, &admin, "POST", release_uri.clone(), None, &[]).await;
        let (_, sum_after, q_after) = row(&fx, path).await;
        eprintln!(
            "[admin] POST release, no body (the UI path for non-OCI) -> {s_rel} {} ; \
             row status now {q_after:?}, row checksum = sha256(B2): {}",
            text(&b_rel),
            sum_after.trim() == sha(B2)
        );
        let (s_dl, body) = send(&fx, &publisher, "GET", dl_uri.clone(), None, &[]).await;
        let served_b2 = body.as_ref() == B2;
        eprintln!(
            "[anyone with read] download after release -> {s_dl}, served B2 bytes: {served_b2}"
        );

        // CONTROL: the administrator reviews B2 and releases it by its digest.
        let (_, b) = send(
            &fx,
            &admin,
            "GET",
            format!("/api/v1/quarantine/{id1}"),
            None,
            &[],
        )
        .await;
        let digest_now =
            serde_json::from_slice::<serde_json::Value>(&b).unwrap_or_default()["digest"].clone();
        let (s_b2, b) = send(
            &fx,
            &admin,
            "POST",
            release_uri.clone(),
            Some(
                serde_json::to_vec(&serde_json::json!({ "expected_digest": digest_now })).unwrap(),
            ),
            &[("content-type", "application/json".to_string())],
        )
        .await;
        eprintln!(
            "control: [admin] release B2 by its digest -> {s_b2} {}",
            text(&b)
        );
        let (s_dl_b2, body_b2) = send(&fx, &publisher, "GET", dl_uri.clone(), None, &[]).await;

        let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);
        tdh::cleanup_user(&fx.pool, admin_id).await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        let mut failures = Vec::new();
        if s_rel != StatusCode::CONFLICT {
            failures.push(format!(
                "release without expected_digest answered {s_rel} for bytes changed since review, \
                 expected 409"
            ));
        }
        let refusal = String::from_utf8_lossy(&b_rel).to_string();
        if s_rel == StatusCode::CONFLICT && !refusal.contains(&format!("sha256:{}", sha(B2))) {
            failures.push(format!(
                "the refusal names the current digest sha256:{}: {refusal}",
                sha(B2)
            ));
        }
        if q_after.as_deref() != Some("quarantined") {
            failures.push(format!(
                "unreviewed B2 left quarantine: status {q_after:?} (reviewed sha256(B1) {reviewed}, row holds sha256(B2) {})",
                sha(B2)
            ));
        }
        if s_dl.is_success() || served_b2 {
            failures.push(format!(
                "unreviewed B2 served with {s_dl} (B2 bytes: {served_b2})"
            ));
        }
        assert!(
            failures.is_empty(),
            "{format} {path}: quarantine release not bound to the reviewed bytes:\n{}",
            failures.join("\n")
        );
        assert_eq!(
            status_body["digest"],
            serde_json::json!(format!("sha256:{reviewed}")),
            "the status endpoint reports the digest under review"
        );
        assert_eq!(
            status_body["quarantined_digest"],
            serde_json::json!(format!("sha256:{reviewed}")),
            "the status endpoint reports the quarantined digest"
        );
        assert_eq!(
            (&after_swap["digest"], &after_swap["quarantined_digest"]),
            (
                &serde_json::json!(format!("sha256:{}", sha(B2))),
                &serde_json::json!(format!("sha256:{reviewed}"))
            ),
            "after the overwrite the status endpoint shows the content changed under the hold"
        );
        assert_eq!(
            digest_now,
            serde_json::json!(format!("sha256:{}", sha(B2))),
            "control: the status endpoint reports B2's digest"
        );
        assert!(
            s_b2.is_success() && s_dl_b2.is_success() && body_b2.as_ref() == B2,
            "control: B2 released by its digest is served ({s_b2}, {s_dl_b2})"
        );
    }

    /// Control for the binding: the web UI's release (no body) of bytes that
    /// did not change since they were held releases them.
    #[tokio::test]
    async fn release_without_digest_releases_the_held_bytes() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let publisher = bearer(&fx, fx.user_id).await;
        let (admin_id, _) = tdh::create_user(&fx.pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        let admin = bearer(&fx, admin_id).await;
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'quarantine_enabled', 'true'), ($1, 'quarantine_duration_minutes', '60')",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("enable quarantine");
        crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);
        let put_uri = format!("/api/v1/repositories/{}/artifacts/{PATH}", fx.repo_key);
        let (s, _) = send(
            &fx,
            &publisher,
            "PUT",
            put_uri,
            Some(B1.to_vec()),
            &[("content-type", "application/octet-stream".to_string())],
        )
        .await;
        assert!(s.is_success(), "upload B1: {s}");
        let (id, _, held) = row(&fx, PATH).await;
        let (s_rel, b) = send(
            &fx,
            &admin,
            "POST",
            format!("/api/v1/quarantine/{id}/release"),
            None,
            &[],
        )
        .await;
        let (_, _, after) = row(&fx, PATH).await;
        let (s_dl, served) = send(
            &fx,
            &publisher,
            "GET",
            format!("/api/v1/repositories/{}/download/{PATH}", fx.repo_key),
            None,
            &[],
        )
        .await;
        let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);
        tdh::cleanup_user(&fx.pool, admin_id).await;
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;

        assert_eq!(held.as_deref(), Some("quarantined"), "B1 held on upload");
        assert!(
            s_rel.is_success(),
            "release of unchanged held bytes: {s_rel} {}",
            text(&b)
        );
        assert_eq!(after.as_deref(), Some("released"));
        assert!(
            s_dl.is_success() && served.as_ref() == B1,
            "the released B1 is served: {s_dl}"
        );
    }

    /// Insert a row of the fixture's repository at `path` holding `bytes`,
    /// with the given status; returns its id.
    async fn insert_row(fx: &tdh::Fixture, path: &str, bytes: &[u8], status: Option<&str>) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             content_type, storage_key, quarantine_status, quarantine_until) \
             VALUES ($1, $2, $2, $3, $4, 'application/octet-stream', $2, $5, \
                     CASE WHEN $5 = 'quarantined' THEN NOW() + INTERVAL '1 hour' END) \
             RETURNING id",
        )
        .bind(fx.repo_id)
        .bind(path)
        .bind(bytes.len() as i64)
        .bind(sha(bytes))
        .bind(status)
        .fetch_one(&fx.pool)
        .await
        .expect("insert row")
    }

    async fn stamp(fx: &tdh::Fixture, id: Uuid) -> Option<String> {
        sqlx::query_scalar(
            "SELECT LOWER(TRIM(quarantine_checksum_sha256)) FROM artifacts WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&fx.pool)
        .await
        .expect("stamp")
    }

    /// The stamp trigger's contract, which the release binding rests on:
    /// a row inserted held is stamped; a release clears the stamp; a hold
    /// renewed over new bytes without leaving `quarantined` (as the upload
    /// hold reset does) keeps the stamp on the first bytes, so a release with
    /// no digest is refused; a row that leaves `quarantined` and is held again
    /// is stamped with the bytes it holds then; and a hold with no stamp (placed
    /// before the column existed) refuses a release without a digest but
    /// releases with the reviewed one.
    #[tokio::test]
    async fn the_hold_stamp_follows_status_changes_not_byte_changes() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        use crate::services::quarantine_service::release_bound;
        let mut failures = Vec::new();

        // Inserted held: stamped.
        let id = insert_row(&fx, "stamp/a.bin", B1, Some("quarantined")).await;
        if stamp(&fx, id).await != Some(sha(B1)) {
            failures.push("a row inserted held is stamped with its bytes".to_string());
        }

        // Renewed over new bytes without leaving `quarantined`: the stamp stays.
        sqlx::query(
            "UPDATE artifacts SET checksum_sha256 = $2, quarantine_until = NOW() WHERE id = $1",
        )
        .bind(id)
        .bind(sha(B2))
        .execute(&fx.pool)
        .await
        .expect("lapse in place over B2");
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', \
             quarantine_until = NOW() + INTERVAL '1 hour', quarantine_source = 'upload' \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&fx.pool)
        .await
        .expect("fresh hold");
        if stamp(&fx, id).await != Some(sha(B1)) {
            failures.push("a hold renewed in place keeps the stamp on B1".to_string());
        }
        match release_bound(&fx.pool, id, None).await {
            Err(crate::error::AppError::Conflict(msg)) if msg.contains(&sha(B2)) => {}
            other => failures.push(format!(
                "a release with no digest of a renewed hold is a 409 naming B2, got {other:?}"
            )),
        }

        // Released: the stamp clears. Held again over B2: stamped B2, and a
        // release with no digest frees B2 (a new hold, for a new review).
        let released = release_bound(&fx.pool, id, Some(&format!("sha256:{}", sha(B2)))).await;
        if released.as_ref().map(|o| o.released_digest.clone()).ok() != Some(Some(sha(B2))) {
            failures.push(format!(
                "a release by digest frees B2 and reports it: {released:?}"
            ));
        }
        if stamp(&fx, id).await.is_some() {
            failures.push("a release clears the stamp".to_string());
        }
        sqlx::query(
            "UPDATE artifacts SET quarantine_status = 'quarantined', \
             quarantine_until = NOW() + INTERVAL '1 hour' WHERE id = $1",
        )
        .bind(id)
        .execute(&fx.pool)
        .await
        .expect("hold again");
        if stamp(&fx, id).await != Some(sha(B2)) {
            failures.push("a row held again is stamped with its bytes then".to_string());
        }
        if release_bound(&fx.pool, id, None).await.is_err() {
            failures.push("a release with no digest of unchanged held bytes lands".to_string());
        }

        // A hold with no stamp (from before the column) fails closed.
        let old = insert_row(&fx, "stamp/b.bin", B1, Some("quarantined")).await;
        sqlx::query("UPDATE artifacts SET quarantine_checksum_sha256 = NULL WHERE id = $1")
            .bind(old)
            .execute(&fx.pool)
            .await
            .expect("an unstamped hold");
        if !matches!(
            release_bound(&fx.pool, old, None).await,
            Err(crate::error::AppError::Conflict(_))
        ) {
            failures.push("an unstamped hold refuses a release with no digest".to_string());
        }
        if release_bound(&fx.pool, old, Some(&format!("sha256:{}", sha(B1))))
            .await
            .is_err()
        {
            failures.push("an unstamped hold releases with the reviewed digest".to_string());
        }

        // The compare ignores case (rv2-hold-b): the same bytes stored with
        // other hex casing than the stamp release with no digest, and with a
        // lowercase digest, and are reported lowercase.
        for (n, digest) in [(0, None), (1, Some(format!("sha256:{}", sha(B1))))] {
            let path = format!("stamp/case-{n}.bin");
            let id = insert_row(&fx, &path, B1, Some("quarantined")).await;
            sqlx::query(
                "UPDATE artifacts SET checksum_sha256 = UPPER(checksum_sha256) WHERE id = $1",
            )
            .bind(id)
            .execute(&fx.pool)
            .await
            .expect("store the checksum uppercase");
            let released = release_bound(&fx.pool, id, digest.as_deref()).await;
            if released.as_ref().map(|o| o.released_digest.clone()).ok() != Some(Some(sha(B1))) {
                failures.push(format!(
                    "an uppercase-stored checksum releases ({digest:?}): {released:?}"
                ));
            }
        }

        fx.teardown().await;
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
