//! Promotion approval workflow handlers.
//!
//! Provides endpoints for requesting, reviewing (approve/reject), and querying
//! promotion approvals. When a staging repository has `require_approval = true`,
//! the normal promote endpoint redirects users here instead of promoting
//! immediately.

use axum::{
    extract::{Extension, Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::api::dto::Pagination;
use crate::api::handlers::promotion::validate_promotion_repos;
use crate::api::handlers::repositories::{
    require_repo_admin, require_repo_id_visible, require_visible, require_visible_for_action,
};
use crate::api::middleware::auth::{AuthExtension, WRITE_ARTIFACTS_SCOPE};
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::artifact::Artifact;
use crate::models::repository::RepositoryVisibility;
use crate::services::audit_service::{
    audit_fire_and_forget, AuditAction, AuditEntry, ResourceType,
};
use crate::services::promotion_policy_service::PromotionPolicyService;
use crate::services::repository_service::RepositoryService;

/// The scope of a CI token that promotes; it also files approval requests.
const PROMOTE_ARTIFACTS_SCOPE: &str = "promote:artifacts";

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/request", post(request_approval))
        .route("/pending", get(list_pending_approvals))
        .route("/:id", get(get_approval))
        .route("/:id/approve", post(approve_promotion))
        .route("/:id/reject", post(reject_promotion))
        .route("/history", get(list_approval_history))
}

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct ApprovalRequest {
    /// Source staging repository key
    pub source_repository: String,
    /// Target release repository key
    pub target_repository: String,
    /// Artifact ID to promote
    pub artifact_id: Uuid,
    /// Skip policy evaluation
    #[serde(default)]
    pub skip_policy_check: bool,
    /// Free-text justification
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApprovalResponse {
    pub id: Uuid,
    pub artifact_id: Uuid,
    pub source_repository: String,
    pub target_repository: String,
    pub status: String,
    pub requested_by: Uuid,
    /// Usernames of the principals on either side of the request (#4238).
    /// `requested_by` / `reviewed_by` alone are bare ids, so a promotion
    /// approval could not say who asked for it or who granted it without a
    /// lookup per row — and a service account, which is what a CI-driven
    /// promotion uses, was indistinguishable from a person. `promotion_history`
    /// already hydrates `promoted_by_username` the same way. Both are `None`
    /// when the account has since been deleted; the audit log keeps the record.
    pub requested_by_username: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub reviewed_by: Option<Uuid>,
    pub reviewed_by_username: Option<String>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub review_notes: Option<String>,
    #[schema(value_type = Option<Object>)]
    pub policy_result: Option<serde_json::Value>,
    pub notes: Option<String>,
    /// The sha256 of the artifact bytes this request was filed for. Approving
    /// it promotes those bytes and no others: if the artifact has been
    /// overwritten since, it can be neither approved nor consumed. `None` for
    /// a request filed before requests recorded it; such a request cannot be
    /// approved and must be filed again.
    pub artifact_checksum_sha256: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApprovalListResponse {
    pub items: Vec<ApprovalResponse>,
    pub pagination: Pagination,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ReviewRequest {
    /// Optional reviewer notes
    pub notes: Option<String>,
    /// Admin break-glass override: skip promotion_rules enforcement at approve
    /// time. Mirrors `skip_policy_check` on the single/bulk promote endpoints so
    /// the approval-execute path has the same documented escape hatch.
    #[serde(default)]
    pub skip_policy_check: bool,
    /// The sha256 of the bytes the reviewer inspected (`<hex>` or
    /// `sha256:<hex>`): the request's `artifact_checksum_sha256` as shown at
    /// review time. When given, the approval lands only if the request is for
    /// exactly these bytes, so bytes the requester restored after the review
    /// started are not approved in their place. A client sends the value it
    /// displayed, never one read again at approve time.
    #[serde(default)]
    pub expected_checksum_sha256: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ApprovalHistoryQuery {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    /// `pending`, `approved` or `rejected`. Omitted: every decided request.
    pub status: Option<String>,
    pub source_repository: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PendingQuery {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub source_repository: Option<String>,
}

// ---------------------------------------------------------------------------
// Internal row type for SQL mapping
// ---------------------------------------------------------------------------

#[derive(Debug, sqlx::FromRow)]
#[allow(dead_code)]
struct ApprovalRow {
    id: Uuid,
    artifact_id: Uuid,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
    requested_by: Uuid,
    requested_at: DateTime<Utc>,
    status: String,
    reviewed_by: Option<Uuid>,
    reviewed_at: Option<DateTime<Utc>>,
    review_notes: Option<String>,
    policy_result: Option<serde_json::Value>,
    notes: Option<String>,
    artifact_checksum_sha256: Option<String>,
    // Joined columns
    source_repo_key: Option<String>,
    target_repo_key: Option<String>,
    target_visibility: Option<RepositoryVisibility>,
    requested_by_username: Option<String>,
    reviewed_by_username: Option<String>,
}

impl ApprovalRow {
    /// [`Self::into_response`] as a reader of the source repository may see
    /// it. Without `target_readable` the target's key is blank, as in the
    /// promotion history (#4418), and the policy result is left out: it was
    /// evaluated for that target and counts the findings still open there.
    /// Without `names_visible` (see [`actor_names_visible`]) the actor
    /// usernames are left out.
    fn into_response_for(self, names_visible: bool, target_readable: bool) -> ApprovalResponse {
        let mut response = self.into_response();
        if !target_readable {
            response.target_repository = String::new();
            response.policy_result = None;
        }
        if !names_visible {
            response.requested_by_username = None;
            response.reviewed_by_username = None;
        }
        response
    }

    fn into_response(self) -> ApprovalResponse {
        ApprovalResponse {
            id: self.id,
            artifact_id: self.artifact_id,
            source_repository: self.source_repo_key.unwrap_or_default(),
            target_repository: self.target_repo_key.unwrap_or_default(),
            status: self.status,
            requested_by: self.requested_by,
            requested_by_username: self.requested_by_username,
            requested_at: self.requested_at,
            reviewed_by: self.reviewed_by,
            reviewed_by_username: self.reviewed_by_username,
            reviewed_at: self.reviewed_at,
            review_notes: self.review_notes,
            policy_result: self.policy_result,
            notes: self.notes,
            artifact_checksum_sha256: self.artifact_checksum_sha256,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Separation-of-duties (four-eyes) decision: may `approver` approve a promotion
/// that was requested by `requester`?
///
/// The promotion approval workflow is a control gate: the principal who requests
/// a promotion must not be the principal who approves it. Without this, a single
/// admin-capable principal can both `POST /approval/request` and
/// `POST /approval/{id}/approve` on their own request, collapsing the four-eyes
/// control into one (the SoD-bypass finding from the 1.2.2 validation campaign).
///
/// There is intentionally NO self-approve override: the whole point of the
/// control is that a second principal signs off, so a break-glass that lets the
/// requester approve their own request would defeat it. A genuine emergency
/// promotion path already exists outside the approval workflow (the admin
/// `skip_policy_check` direct-promote), so this gate stays absolute.
///
/// Pure boolean so it is unit-testable without a database.
fn approval_separation_of_duties_ok(requester: Uuid, approver: Uuid) -> bool {
    requester != approver
}

/// Check whether a repository requires approval for promotions.
pub async fn check_approval_required(db: &sqlx::PgPool, repo_id: Uuid) -> Result<bool> {
    let row: Option<(bool,)> =
        sqlx::query_as("SELECT COALESCE(require_approval, false) FROM repositories WHERE id = $1")
            .bind(repo_id)
            .fetch_optional(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(row.map(|(v,)| v).unwrap_or(false))
}

/// Outcome of looking for an approved, unconsumed approval that authorizes a
/// promotion of `(artifact, source, target)`.
///
/// Split out as a pure enum so the classify decision (which 409 message to
/// produce) is unit-testable without a DB.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ApprovalConsumeOutcome {
    /// An approved + unconsumed row exists and is ready to be consumed.
    Ready,
    /// No approved row exists for the artifact's current bytes, but an
    /// approved, unconsumed one exists for other bytes: the artifact was
    /// overwritten after that request was filed.
    OtherBytes,
    /// No approved row exists, but a pending request is outstanding.
    Pending,
    /// No approved (or pending) row exists for this exact pair.
    Absent,
}

/// Classify the lookup result for an approval-required promotion into the
/// outcome used to build the 409 response. Pure so it is unit-testable.
///
/// `approved_unconsumed` is the count of APPROVED + not-yet-consumed rows for the
/// exact `(artifact, source, target)` pair and the artifact's current bytes;
/// `approved_other_bytes` the APPROVED + unconsumed rows for the pair that
/// were filed for other bytes; `pending` is the count of still outstanding
/// (pending) requests for the same pair.
pub(crate) fn classify_approval_consume(
    approved_unconsumed: i64,
    approved_other_bytes: i64,
    pending: i64,
) -> ApprovalConsumeOutcome {
    if approved_unconsumed > 0 {
        ApprovalConsumeOutcome::Ready
    } else if approved_other_bytes > 0 {
        ApprovalConsumeOutcome::OtherBytes
    } else if pending > 0 {
        ApprovalConsumeOutcome::Pending
    } else {
        ApprovalConsumeOutcome::Absent
    }
}

/// Build the 409 error for an approval-required promotion that has no consumable
/// approved row. Pure so the message wording is unit-testable.
pub(crate) fn approval_required_conflict(outcome: &ApprovalConsumeOutcome) -> AppError {
    let msg = match outcome {
        ApprovalConsumeOutcome::Ready => {
            // Caller should have consumed the row; this branch is only reached on
            // a concurrent double-spend (the claim UPDATE lost the race).
            "This approved promotion request has already been used. \
             Submit a new approval request via POST /api/v1/approval/request."
                .to_string()
        }
        ApprovalConsumeOutcome::OtherBytes => {
            "Approval required: no approved request for this artifact and target is for \
             the bytes it holds now (overwritten since, or filed before the upgrade). \
             Submit a new request via POST /api/v1/approval/request."
                .to_string()
        }
        ApprovalConsumeOutcome::Pending => {
            "This repository requires approval for promotions and a request for this \
             artifact and target is still pending review. It must be approved via \
             POST /api/v1/approval/{id}/approve before the artifact can be promoted."
                .to_string()
        }
        ApprovalConsumeOutcome::Absent => {
            "This repository requires approval for promotions. Submit a request via \
             POST /api/v1/approval/request and have it approved before promoting."
                .to_string()
        }
    };
    AppError::Conflict(msg)
}

/// Atomically claim (consume) an APPROVED + unconsumed approval row for the exact
/// `(artifact, source, target)` pair and the bytes `checksum_sha256` being
/// promoted, stamping `consumed_at = NOW()`.
///
/// Returns the number of rows claimed. The single-row UPDATE with the
/// `consumed_at IS NULL` guard is the concurrency boundary: at most one
/// concurrent promotion can win the claim, so an approved request is spent
/// exactly once and cannot be replayed. Callers MUST treat a return of `0` as
/// "no consumable approval" (deny) and `1` as "claimed" (proceed).
///
/// An approval authorizes the bytes it was filed for
/// (`artifact_checksum_sha256`), not the artifact id: once the artifact is
/// overwritten in place (same id, new bytes) its approval no longer matches,
/// and a request recorded without a checksum matches nothing.
pub(crate) async fn try_consume_approval(
    db: impl sqlx::PgExecutor<'_>,
    artifact_id: Uuid,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
    checksum_sha256: &str,
) -> Result<u64> {
    let result = sqlx::query(
        r#"
        UPDATE promotion_approvals
        SET consumed_at = NOW()
        WHERE id = (
            SELECT id FROM promotion_approvals
            WHERE artifact_id = $1
              AND source_repo_id = $2
              AND target_repo_id = $3
              AND artifact_checksum_sha256 = $4::bpchar
              AND status = 'approved'
              AND consumed_at IS NULL
            ORDER BY reviewed_at DESC NULLS LAST
            LIMIT 1
            FOR UPDATE SKIP LOCKED
        )
        "#,
    )
    .bind(artifact_id)
    .bind(source_repo_id)
    .bind(target_repo_id)
    .bind(checksum_sha256.trim())
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(result.rows_affected())
}

/// The approval rows for one `(artifact, source, target)` pair, counted
/// against the bytes `checksum_sha256` a promotion would copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
struct ApprovalCounts {
    /// APPROVED + unconsumed, for these bytes: consumable.
    ready: i64,
    /// APPROVED for these bytes, consumed or not.
    approved: i64,
    /// APPROVED + unconsumed, for other bytes (or none recorded).
    other_bytes: i64,
    /// PENDING, for any bytes.
    pending: i64,
}

async fn approval_counts(
    db: impl sqlx::PgExecutor<'_>,
    artifact_id: Uuid,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
    checksum_sha256: &str,
) -> Result<ApprovalCounts> {
    sqlx::query_as(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE status = 'approved' AND consumed_at IS NULL
                               AND artifact_checksum_sha256 = $4::bpchar)::BIGINT AS ready,
            COUNT(*) FILTER (WHERE status = 'approved'
                               AND artifact_checksum_sha256 = $4::bpchar)::BIGINT AS approved,
            COUNT(*) FILTER (WHERE status = 'approved' AND consumed_at IS NULL
                               AND artifact_checksum_sha256 IS DISTINCT FROM $4::bpchar)::BIGINT
                AS other_bytes,
            COUNT(*) FILTER (WHERE status = 'pending')::BIGINT AS pending
        FROM promotion_approvals
        WHERE artifact_id = $1
          AND source_repo_id = $2
          AND target_repo_id = $3
        "#,
    )
    .bind(artifact_id)
    .bind(source_repo_id)
    .bind(target_repo_id)
    .bind(checksum_sha256.trim())
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// Require and consume an approved approval for an approval-required promotion.
///
/// Called from the /promote routes (single + bulk) only inside the
/// `check_approval_required == true` branch. Atomically consumes one APPROVED +
/// unconsumed row for the exact `(artifact, source, target)` pair and the
/// bytes `checksum_sha256` being promoted; on a miss (no approval, one for
/// other bytes, only a pending request, or a concurrent double-spend) returns
/// a 409 whose wording says which. On success the row is spent and cannot be
/// replayed.
///
/// `conn` runs the claim and the reads behind its refusal: the promotion's
/// own insert transaction, so a promotion refused or failed after its copy
/// rolls the claim back and does not spend the approval.
/// [`require_consumable_approval`] checks the same row exists, without
/// spending it, before anything is copied.
pub(crate) async fn require_and_consume_approval(
    conn: &mut sqlx::PgConnection,
    artifact_id: Uuid,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
    checksum_sha256: &str,
) -> Result<()> {
    let claimed = try_consume_approval(
        &mut *conn,
        artifact_id,
        source_repo_id,
        target_repo_id,
        checksum_sha256,
    )
    .await?;
    if claimed == 1 {
        return Ok(());
    }
    // Nothing claimed. An approved row for the pair and these bytes that
    // could not be claimed was spent, or is being spent by a promotion still
    // in flight (its row lock is skipped): that approval has been used.
    // Otherwise say whether the approval was for other bytes, or is pending.
    let counts = approval_counts(
        &mut *conn,
        artifact_id,
        source_repo_id,
        target_repo_id,
        checksum_sha256,
    )
    .await?;
    Err(approval_required_conflict(&classify_approval_consume(
        counts.approved,
        counts.other_bytes,
        counts.pending,
    )))
}

/// Refuse, with [`require_and_consume_approval`]'s 409, an approval-required
/// promotion that has no APPROVED + unconsumed approval row for its exact
/// pair and the bytes `checksum_sha256` it would copy, without spending one.
/// Run before the copy, so a promotion that could not consume an approval
/// writes nothing; the claim itself is made by
/// [`require_and_consume_approval`] where the copy is recorded.
pub(crate) async fn require_consumable_approval(
    db: &sqlx::PgPool,
    artifact_id: Uuid,
    source_repo_id: Uuid,
    target_repo_id: Uuid,
    checksum_sha256: &str,
) -> Result<()> {
    let counts = approval_counts(
        db,
        artifact_id,
        source_repo_id,
        target_repo_id,
        checksum_sha256,
    )
    .await?;
    if counts.ready > 0 {
        return Ok(());
    }
    Err(approval_required_conflict(&classify_approval_consume(
        0,
        counts.other_bytes,
        counts.pending,
    )))
}

/// The 409 for approving a request that does not record the bytes it was
/// filed for, or was filed for other bytes than the artifact holds now;
/// `None` when the request is for exactly `current`. Pure so it is
/// unit-testable.
///
/// An approval is a reviewer's decision about specific bytes. Re-uploading to
/// the same path keeps the artifact id, so without this an approval granted
/// on reviewed bytes would promote whatever was uploaded there afterwards.
fn approval_bytes_refusal(requested: Option<&str>, current: &str) -> Option<AppError> {
    let current = current.trim();
    match requested.map(str::trim) {
        None => Some(AppError::Conflict(
            "This request does not record which bytes it was filed for, so it cannot \
             be approved. Reject it and submit a new request."
                .to_string(),
        )),
        Some(requested) if requested != current => Some(AppError::Conflict(format!(
            "The artifact was overwritten after this request (requested sha256:{}..., \
             now sha256:{}...). Reject it and submit a new request.",
            short_digest(requested),
            short_digest(current)
        ))),
        Some(_) => None,
    }
}

/// The first 12 hex digits of a sha256, for a refusal message: the web UI
/// shows a toast cut at 240 characters, so a message names digests short.
pub(crate) fn short_digest(hex: &str) -> &str {
    let hex = hex.trim();
    hex.get(..12).unwrap_or(hex)
}

/// The refusal for an approval whose reviewer inspected other bytes than the
/// request is for (`expected` is the `expected_checksum_sha256` the reviewer
/// sent, `requested` the request's recorded checksum); `Ok(None)` when no
/// digest was sent, or it matches, or the request records none (that case is
/// [`approval_bytes_refusal`]'s). A malformed digest is a 400.
fn reviewed_bytes_refusal(
    expected: Option<&str>,
    requested: Option<&str>,
) -> Result<Option<AppError>> {
    let Some(expected) = expected else {
        return Ok(None);
    };
    let hex = expected.trim();
    let hex = hex.strip_prefix("sha256:").unwrap_or(hex);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::Validation(
            "expected_checksum_sha256 must be a sha256 (64 hex digits, optionally \
             prefixed sha256:)"
                .to_string(),
        ));
    }
    Ok(match requested.map(str::trim) {
        Some(requested) if !requested.eq_ignore_ascii_case(hex) => {
            Some(AppError::Conflict(format!(
                "This request is for sha256:{}..., not the sha256:{}... you reviewed. \
                 Nothing was approved; review the request again.",
                short_digest(requested),
                short_digest(hex)
            )))
        }
        _ => None,
    })
}

/// Whether this caller may see WHO requested and reviewed approvals whose
/// source is `source_repo_id` (#4238).
///
/// Only an instance administrator or an administrator of that repository. The
/// read paths are gated by the source repository's visibility alone, so on a
/// public or `internal` source repository any signed-in user can read its approvals; showing
/// them usernames would let them enumerate the instance's admin and CI
/// accounts, where they previously saw only ids. Everyone else still gets the
/// ids, exactly as before. `None` is the unfiltered listing, which is already
/// instance-admin-only. Fails CLOSED: a permission-lookup error hides the
/// names rather than failing an otherwise-authorized read.
async fn actor_names_visible(
    state: &SharedState,
    auth: &AuthExtension,
    source_repo_id: Option<Uuid>,
) -> bool {
    match source_repo_id {
        None => auth.is_admin,
        Some(repo_id) => require_repo_admin(auth, repo_id, &state.permission_service)
            .await
            .is_ok(),
    }
}

/// The approvals in `rows` as this caller may see them. Every read route goes
/// through here. `source_repo_id` is the source the caller was checked
/// against, `None` for the unfiltered listing of an instance administrator.
async fn approval_responses_for(
    state: &SharedState,
    auth: &AuthExtension,
    source_repo_id: Option<Uuid>,
    rows: Vec<ApprovalRow>,
) -> Vec<ApprovalResponse> {
    let names_visible = actor_names_visible(state, auth, source_repo_id).await;
    let targets: Vec<(Uuid, RepositoryVisibility)> = rows
        .iter()
        .filter_map(|r| Some((r.target_repo_id, r.target_visibility?)))
        .collect();
    let readable = super::last_promotion::readable_repo_ids(&state.db, targets, Some(auth)).await;
    rows.into_iter()
        .map(|r| {
            let target_readable = readable.contains(&r.target_repo_id);
            r.into_response_for(names_visible, target_readable)
        })
        .collect()
}

const SELECT_APPROVAL: &str = r#"
    SELECT
        pa.id,
        pa.artifact_id,
        pa.source_repo_id,
        pa.target_repo_id,
        pa.requested_by,
        pa.requested_at,
        pa.status,
        pa.reviewed_by,
        pa.reviewed_at,
        pa.review_notes,
        pa.policy_result,
        pa.notes,
        pa.artifact_checksum_sha256,
        sr.key AS source_repo_key,
        tr.key AS target_repo_key,
        tr.visibility AS target_visibility,
        requester.username AS requested_by_username,
        reviewer.username AS reviewed_by_username
    FROM promotion_approvals pa
    LEFT JOIN repositories sr ON sr.id = pa.source_repo_id
    LEFT JOIN repositories tr ON tr.id = pa.target_repo_id
    LEFT JOIN users requester ON requester.id = pa.requested_by
    LEFT JOIN users reviewer ON reviewer.id = pa.reviewed_by
"#;

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// The grant bar for filing an approval request against `source`.
///
/// A public source keeps its long-standing behaviour (any signed-in caller that
/// passed `require_visible`). Any other source -- `private` or `internal` --
/// requires an admin or a grant carrying `read` on the repository. For a
/// `private` source this repeats what `require_visible` already decided; for an
/// `internal` one it is the whole point, because `require_visible` admits every
/// authenticated principal there and filing a request is a write.
async fn require_source_grant_for_request(
    source: &crate::models::repository::Repository,
    auth: &AuthExtension,
    repo_service: &RepositoryService,
) -> Result<()> {
    if source.visibility.allows_anonymous_read() || auth.is_admin {
        return Ok(());
    }
    if repo_service
        .user_can_access_repo(
            source.id,
            auth.user_id,
            crate::services::repository_service::RepoAccess::READ,
        )
        .await?
    {
        return Ok(());
    }
    // The same words a missing key gets, so the two cannot be told apart.
    Err(AppError::NotFound(
        crate::api::handlers::repositories::REPOSITORY_NOT_FOUND.to_string(),
    ))
}

/// Request approval for promoting an artifact from staging to release.
#[utoipa::path(
    post,
    path = "/request",
    context_path = "/api/v1/approval",
    tag = "approval",
    request_body = ApprovalRequest,
    responses(
        (status = 201, description = "Approval request created", body = ApprovalResponse),
        (status = 403, description = "The token has neither `write:artifacts` nor `promote:artifacts`", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Artifact not found, or the source or target repository does not exist or is not visible to the caller", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Pending approval already exists", body = crate::api::openapi::ErrorResponse),
        (status = 422, description = "Validation error", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn request_approval(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Json(req): Json<ApprovalRequest>,
) -> Result<(axum::http::StatusCode, Json<ApprovalResponse>)> {
    let repo_service = RepositoryService::new(state.db.clone());
    let source_repo = repo_service.get_by_key(&req.source_repository).await?;
    // A restricted token naming a repository outside its allowlist gets the
    // missing-key 404 before any other answer about it (GHSA-v5vh-rj82-h9p9).
    crate::api::handlers::promotion::require_repo_in_scope_or_missing(&auth, source_repo.id)?;

    // Close the cross-tenant existence oracle. The /approval surface resolves the
    // source repository by key with NO caller visibility filter and then probes
    // it for the artifact below; without this gate a non-member could use that
    // probe as an existence oracle against another tenant's private repo and
    // write a promotion_approvals row referencing it. require_visible derives the
    // gate from is_public + per-repo role-assignment membership (NotFound on a
    // private repo the caller cannot see), so the denial happens BEFORE the probe.
    //
    // GHSA-gj2p-hv3v-g2cr: and before the shape check below, which used to
    // run first: its 400 told a caller with no access to a private source
    // that the key exists and how the repository is shaped.
    //
    // GHSA-cq62-w9h8-9q63: filing a request is the first half of a promotion,
    // so `promote:artifacts` stands in for `read:artifacts` here, as it does
    // for promoting and rejecting: a CI token that promotes into an
    // approval-required repository holds that scope alone.
    require_visible_for_action(
        &source_repo,
        &Some(auth.clone()),
        &repo_service,
        PROMOTE_ARTIFACTS_SCOPE,
    )
    .await?;

    // GHSA-gj2p-hv3v-g2cr: filing a request writes a `promotion_approvals`
    // row and holds the single pending slot for the artifact, so a token
    // needs a scope that writes. A `read:artifacts` token of a member used to
    // pass. `promote:artifacts` is the scope of the CI token that promotes
    // into an approval-required repository. Checked once the caller has been
    // shown to read the source, so a token with no reading scope keeps the
    // missing-key answer above (GHSA-cq62-w9h8-9q63) and this 403 says
    // nothing about a repository its holder cannot see.
    if !(auth.has_scope(WRITE_ARTIFACTS_SCOPE) || auth.has_scope(PROMOTE_ARTIFACTS_SCOPE)) {
        return Err(AppError::Authorization(format!(
            "Token does not have required scope: {WRITE_ARTIFACTS_SCOPE} or {PROMOTE_ARTIFACTS_SCOPE}"
        )));
    }

    // Filing a request WRITES a promotion_approvals row (and holds the single
    // pending slot for this artifact/source/target), so the read baseline that
    // `require_visible` honours is not enough on its own: an `internal`
    // repository is readable by every signed-in principal, but `internal`
    // never satisfies a mutation (#3812). Unless the source is anonymously
    // readable -- the long-standing public case -- the caller needs an explicit
    // READ grant on it, exactly as for a `private` source. Same
    // existence-hiding 404 as the visibility gate.
    require_source_grant_for_request(&source_repo, &auth, &repo_service).await?;

    let target_repo = repo_service.get_by_key(&req.target_repository).await?;
    crate::api::handlers::promotion::require_repo_in_scope_or_missing(&auth, target_repo.id)?;
    // GHSA-gj2p-hv3v-g2cr: the target as well. A session or an unrestricted
    // token passed straight to the shape check, whose 400 told any signed-in
    // caller that a private target exists and how it is shaped, and a request
    // naming a real artifact was filed against a target its author cannot see.
    // The answer is the missing-key 404. `promote:artifacts` stands in for
    // `read:artifacts`, as for the source above.
    require_visible_for_action(
        &target_repo,
        &Some(auth.clone()),
        &repo_service,
        PROMOTE_ARTIFACTS_SCOPE,
    )
    .await?;
    validate_promotion_repos(&source_repo, &target_repo)?;

    // Verify the artifact exists in the source repo, and read the bytes the
    // request is for: the request records them, and only those bytes can be
    // approved and promoted under it.
    let (checksum_sha256,): (String,) = sqlx::query_as(
        "SELECT checksum_sha256 FROM artifacts \
         WHERE id = $1 AND repository_id = $2 AND is_deleted = false",
    )
    .bind(req.artifact_id)
    .bind(source_repo.id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Artifact not found in source repository".to_string()))?;
    let checksum_sha256 = checksum_sha256.trim().to_string();

    // Check for an existing pending approval for the same artifact + repos
    // and the same bytes. A pending request for bytes the artifact no longer
    // holds cannot be approved, so it does not stand in the way of a request
    // for the current ones.
    let existing: Option<(Uuid,)> = sqlx::query_as(
        r#"
        SELECT id FROM promotion_approvals
        WHERE artifact_id = $1
          AND source_repo_id = $2
          AND target_repo_id = $3
          AND artifact_checksum_sha256 = $4::bpchar
          AND status = 'pending'
        "#,
    )
    .bind(req.artifact_id)
    .bind(source_repo.id)
    .bind(target_repo.id)
    .bind(&checksum_sha256)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if existing.is_some() {
        return Err(AppError::Conflict(
            "A pending approval request already exists for this artifact and repository pair"
                .to_string(),
        ));
    }

    // Optionally evaluate promotion policies
    let policy_result = if !req.skip_policy_check {
        let policy_service = PromotionPolicyService::new(state.db.clone());
        match policy_service
            .evaluate_promotion(
                req.artifact_id,
                source_repo.id,
                Some(
                    crate::services::promotion_policy_service::PromotionGateContext {
                        target_repository_id: target_repo.id,
                        promoter_may_acknowledge: super::promotion::promoter_may_acknowledge(
                            &state.db,
                            &auth,
                            target_repo.id,
                        )
                        .await,
                    },
                ),
            )
            .await
        {
            Ok(eval) => Some(build_policy_result_json(
                eval.passed,
                &format!("{:?}", eval.action).to_lowercase(),
                &eval.violations,
                &eval.cve_summary,
                &eval.license_summary,
            )),
            Err(e) => {
                tracing::warn!("Policy evaluation failed during approval request: {}", e);
                None
            }
        }
    } else {
        None
    };

    let id = Uuid::new_v4();
    let now = Utc::now();

    sqlx::query(
        r#"
        INSERT INTO promotion_approvals (
            id, artifact_id, source_repo_id, target_repo_id,
            requested_by, requested_at, status, policy_result,
            skip_policy_check, notes, artifact_checksum_sha256
        )
        VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9, $10)
        "#,
    )
    .bind(id)
    .bind(req.artifact_id)
    .bind(source_repo.id)
    .bind(target_repo.id)
    .bind(auth.user_id)
    .bind(now)
    .bind(&policy_result)
    .bind(req.skip_policy_check)
    .bind(&req.notes)
    .bind(&checksum_sha256)
    .execute(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    tracing::info!(
        approval_id = %id,
        artifact = %req.artifact_id,
        checksum_sha256 = %checksum_sha256,
        source = %req.source_repository,
        target = %req.target_repository,
        requested_by = %auth.user_id,
        "Promotion approval requested"
    );

    Ok((
        axum::http::StatusCode::CREATED,
        Json(ApprovalResponse {
            id,
            artifact_id: req.artifact_id,
            source_repository: req.source_repository,
            target_repository: req.target_repository,
            status: "pending".to_string(),
            requested_by: auth.user_id,
            requested_by_username: Some(auth.username.clone()),
            requested_at: now,
            reviewed_by: None,
            reviewed_by_username: None,
            reviewed_at: None,
            review_notes: None,
            policy_result,
            notes: req.notes,
            artifact_checksum_sha256: Some(checksum_sha256),
        }),
    ))
}

/// List pending approval requests. Optionally filter by source repository.
#[utoipa::path(
    get,
    path = "/pending",
    context_path = "/api/v1/approval",
    tag = "approval",
    params(
        ("page" = Option<u32>, Query, description = "Page number (1-indexed)"),
        ("per_page" = Option<u32>, Query, description = "Items per page (max 100)"),
        ("source_repository" = Option<String>, Query, description = "Filter by source repository key"),
    ),
    responses(
        (status = 200, description = "Pending approval requests. The key of a target repository the caller cannot read is an empty string.", body = ApprovalListResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_pending_approvals(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<PendingQuery>,
) -> Result<Json<ApprovalListResponse>> {
    let (page, per_page, offset) = normalize_approval_pagination(query.page, query.per_page);

    // Cross-repo authorization (#2443): when filtered by source repository, gate
    // on that repo's visibility. The unfiltered form spans every repo, so it is
    // admin-only (mirrors the health dashboard aggregate), and refuses a
    // repository-scoped token (#4273, GHSA-v5vh-rj82-h9p9).
    if query.source_repository.is_none() {
        auth.require_unscoped_admin("approvals across all repositories")?;
    }

    let (rows, total, source_repo_id): (Vec<ApprovalRow>, i64, Option<Uuid>) = if let Some(
        ref source_key,
    ) =
        query.source_repository
    {
        let repo_service = RepositoryService::new(state.db.clone());
        let source = repo_service.get_by_key(source_key).await?;
        require_visible(&source, &Some(auth.clone()), &repo_service).await?;

        let rows: Vec<ApprovalRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
                "{} WHERE pa.status = 'pending' AND pa.source_repo_id = $1 ORDER BY pa.requested_at DESC LIMIT $2 OFFSET $3",
                SELECT_APPROVAL
            )))
            .bind(source.id)
            .bind(per_page as i64)
            .bind(offset)
            .fetch_all(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let total: (i64,) = sqlx::query_as(
                "SELECT COUNT(*)::BIGINT FROM promotion_approvals WHERE status = 'pending' AND source_repo_id = $1",
            )
            .bind(source.id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        (rows, total.0, Some(source.id))
    } else {
        let rows: Vec<ApprovalRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
            "{} WHERE pa.status = 'pending' ORDER BY pa.requested_at DESC LIMIT $1 OFFSET $2",
            SELECT_APPROVAL
        )))
        .bind(per_page as i64)
        .bind(offset)
        .fetch_all(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let total: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::BIGINT FROM promotion_approvals WHERE status = 'pending'",
        )
        .fetch_one(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        (rows, total.0, None)
    };

    let total_pages = compute_approval_total_pages(total, per_page);

    Ok(Json(ApprovalListResponse {
        items: approval_responses_for(&state, &auth, source_repo_id, rows).await,
        pagination: Pagination {
            page,
            per_page,
            total,
            total_pages,
        },
    }))
}

/// Get a single approval request by ID.
#[utoipa::path(
    get,
    path = "/{id}",
    context_path = "/api/v1/approval",
    tag = "approval",
    params(
        ("id" = Uuid, Path, description = "Approval request ID"),
    ),
    responses(
        (status = 200, description = "Approval request details. When the caller cannot read the target repository, its key is an empty string and `policy_result` is null.", body = ApprovalResponse),
        (status = 404, description = "Approval request not found", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_approval(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(approval_id): Path<Uuid>,
) -> Result<Json<ApprovalResponse>> {
    let row: ApprovalRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "{} WHERE pa.id = $1",
        SELECT_APPROVAL
    )))
    .bind(approval_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Approval request not found".to_string()))?;

    // Cross-repo authorization (#2443): an approval discloses the artifact +
    // source/target repo pairing. Resolve the source repo (the promotion origin
    // the write path `request_approval` already gates on) and apply the same
    // visibility check. A caller who cannot see the source repo gets the SAME
    // 404 as a missing approval so the id is not a cross-tenant existence oracle.
    require_repo_id_visible(
        &state.db,
        &auth,
        row.source_repo_id,
        "Approval request not found",
    )
    .await?;

    let source_repo_id = Some(row.source_repo_id);
    approval_responses_for(&state, &auth, source_repo_id, vec![row])
        .await
        .pop()
        .map(Json)
        .ok_or_else(|| AppError::NotFound("Approval request not found".to_string()))
}

/// Approve a pending promotion request. Admin-only.
///
/// This copies the artifact from the staging repo to the release repo,
/// inserts the new artifact record, records promotion history, and
/// updates the approval status to "approved".
#[utoipa::path(
    post,
    path = "/{id}/approve",
    context_path = "/api/v1/approval",
    tag = "approval",
    params(
        ("id" = Uuid, Path, description = "Approval request ID"),
    ),
    request_body = ReviewRequest,
    responses(
        (status = 200, description = "Promotion approved and executed", body = ApprovalResponse),
        (status = 403, description = "Admin access required", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Approval request not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Approval already reviewed", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn approve_promotion(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(approval_id): Path<Uuid>,
    Json(req): Json<ReviewRequest>,
) -> Result<Json<ApprovalResponse>> {
    if !auth.is_admin {
        return Err(AppError::Authorization(
            "Only admins can approve promotions".to_string(),
        ));
    }

    #[derive(sqlx::FromRow)]
    #[allow(dead_code)]
    struct SimpleRow {
        id: Uuid,
        artifact_id: Uuid,
        source_repo_id: Uuid,
        target_repo_id: Uuid,
        requested_by: Uuid,
        status: String,
        artifact_checksum_sha256: Option<String>,
    }

    let approval: SimpleRow = sqlx::query_as(
        "SELECT id, artifact_id, source_repo_id, target_repo_id, requested_by, status, \
         artifact_checksum_sha256 FROM promotion_approvals WHERE id = $1",
    )
    .bind(approval_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Approval request not found".to_string()))?;

    // Approving executes the copy; a restricted admin token may only do so
    // for a pair inside its allowlist (GHSA-v5vh-rj82-h9p9).
    crate::api::handlers::promotion::require_token_scope_for_pair(
        &auth,
        approval.source_repo_id,
        approval.target_repo_id,
    )?;

    check_reviewable(&approval.status).map_err(AppError::Conflict)?;

    // Separation of duties (four-eyes). The requester of a promotion must not be
    // the principal who approves it. Without this an admin-capable principal can
    // request AND approve their own promotion, collapsing the control gate (the
    // SoD-bypass finding from the 1.2.2 validation campaign). No self-approve
    // override: the second-pair-of-eyes requirement is the whole point.
    if !approval_separation_of_duties_ok(approval.requested_by, auth.user_id) {
        return Err(AppError::Authorization(
            "Separation of duties: you cannot approve a promotion you requested. \
             A different reviewer must approve this request."
                .to_string(),
        ));
    }

    let repo_service = RepositoryService::new(state.db.clone());

    let source_repo_key: (String,) = sqlx::query_as("SELECT key FROM repositories WHERE id = $1")
        .bind(approval.source_repo_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    let target_repo_key: (String,) = sqlx::query_as("SELECT key FROM repositories WHERE id = $1")
        .bind(approval.target_repo_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let source_repo = repo_service.get_by_key(&source_repo_key.0).await?;
    let target_repo = repo_service.get_by_key(&target_repo_key.0).await?;

    // Tenant-ownership gate (campaign-#4 systemic authz). The admin-capability
    // check above does NOT bind the approver to a tenant; without this an
    // admin-capable corp principal could approve a promotion whose target is a
    // globex repository, laundering an artifact across the tenant boundary via
    // the governance workflow. Reject cross-tenant approval on either repo with 403.
    crate::api::handlers::promotion::require_promotion_tenant_access(
        &repo_service,
        auth.user_id,
        &source_repo,
        &target_repo,
    )
    .await?;

    let artifact: Artifact = sqlx::query_as(
        r#"
        SELECT id, repository_id, path, name, version, size_bytes,
               checksum_sha256, checksum_md5, checksum_sha1,
               content_type, storage_key, is_deleted, uploaded_by,
               quarantine_status, quarantine_until, created_at, updated_at
        FROM artifacts
        WHERE id = $1 AND repository_id = $2 AND is_deleted = false
        "#,
    )
    .bind(approval.artifact_id)
    .bind(source_repo.id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Artifact not found in source repository".to_string()))?;

    // The request is for the bytes it recorded: if the artifact has been
    // overwritten since (same id, new bytes), approving would promote bytes
    // nobody reviewed. Refused before anything is copied; the claim below
    // binds the same bytes, and the source row is read again where the copy
    // is recorded.
    // The reviewer's bytes first: a request restored to its recorded bytes
    // after the review started passes the check below, so the digest the
    // reviewer saw must name the same bytes (rv-3637-a/b/c).
    if let Some(refusal) = reviewed_bytes_refusal(
        req.expected_checksum_sha256.as_deref(),
        approval.artifact_checksum_sha256.as_deref(),
    )? {
        return Err(refusal);
    }
    if let Some(refusal) = approval_bytes_refusal(
        approval.artifact_checksum_sha256.as_deref(),
        &artifact.checksum_sha256,
    ) {
        return Err(refusal);
    }

    // A held or rejected source (or, for a manifest, any alias of its digest)
    // is refused as a download of it would be, before anything is copied.
    let hold_scope = crate::api::handlers::promotion::SourceHoldScope::new(
        artifact.id,
        source_repo.id,
        &artifact.path,
        &artifact.checksum_sha256,
    );
    let audit_hold = |error: AppError| {
        let state = &state;
        let auth = &auth;
        let (source_key, target_key) = (&source_repo_key.0, &target_repo_key.0);
        let path = artifact.path.clone();
        let (artifact_id, skip) = (artifact.id, req.skip_policy_check);
        async move {
            crate::api::handlers::promotion::audit_hold_refusal(
                state,
                auth,
                source_key,
                target_key,
                skip,
                artifact_id,
                &path,
                &error,
            )
            .await;
            error
        }
    };
    if let Err(error) =
        crate::api::handlers::promotion::refuse_held_source(&state.db, &hold_scope).await
    {
        return Err(audit_hold(error).await);
    }

    // Enforce the per-pair promotion_rules (min_staging_hours, require_signature,
    // min_health_score, max_cve_severity, ...) BEFORE copying/inserting. This is
    // the same gate the single and bulk REST promote handlers apply; the approval
    // workflow is just a third promote path, and `promote_artifact` FORCES
    // approval-required repos through it, so without this check governance-ruled
    // repos (exactly the ones likely to carry rules) bypass the gate entirely.
    // Reuses the same evaluator as the advisory /evaluate dry-run so enforcement
    // and dry-run cannot diverge. Honors the `skip_policy_check` admin override.
    //
    // Unlike the REST handlers (which return 200 + promoted:false), the approval
    // execute path returns 403 with the violations: a rule-blocked approval must
    // NOT execute the copy/insert, so it fails like a rejected promotion.
    // The promotion policy gate, run here and again where the copy is
    // recorded (`SourceHoldScope::with_promotion_policy`).
    let promotion_policy = if req.skip_policy_check {
        None
    } else {
        Some(
            crate::services::promotion_policy_service::PromotionGateContext {
                target_repository_id: target_repo.id,
                promoter_may_acknowledge: super::promotion::promoter_may_acknowledge(
                    &state.db,
                    &auth,
                    target_repo.id,
                )
                .await,
            },
        )
    };
    if let Some(gate) = promotion_policy {
        // The severity policy ran when the request was made, and what it read can
        // have changed: an acknowledgement revoked or lapsed since then must not
        // keep passing (#5153). Refused on the condition promotion refuses on, so a
        // violation that only warns there, such as `max_artifact_age_days` passed
        // during review, does not refuse here. Refused with the violations, like a
        // rule, and the reviewer can override with `skip_policy_check`.
        let policy = crate::services::promotion_policy_service::PromotionPolicyService::new(
            state.db.clone(),
        )
        .evaluate_promotion(approval.artifact_id, source_repo.id, Some(gate))
        .await?;
        if !policy.passed && policy.action == crate::models::sbom::PolicyAction::Block {
            let detail = policy
                .violations
                .iter()
                .map(|v| v.message.clone())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(AppError::Authorization(format!(
                "Promotion blocked by policy violations: {}",
                detail
            )));
        }

        let rule_service =
            crate::services::promotion_rule_service::PromotionRuleService::new(state.db.clone());
        let (failing, _) = rule_service
            .evaluate_for_promotion(
                approval.artifact_id,
                source_repo.id,
                target_repo.id,
                gate.promoter_may_acknowledge,
            )
            .await?;
        if !failing.is_empty() {
            let detail = failing
                .iter()
                .flat_map(|e| {
                    e.violations
                        .iter()
                        .map(move |v| format!("{}: {}", e.rule_name, v))
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(AppError::Authorization(format!(
                "Promotion blocked by promotion rule violations: {}",
                detail
            )));
        }
    }

    crate::services::rpm_layout::validate_copy(
        &state.db,
        target_repo.id,
        &artifact.path,
        &artifact.checksum_sha256,
        &artifact.storage_key,
    )
    .await?;

    // Cross-repository write guard (#2511): the approval-execute copy re-uses the
    // SOURCE artifact's flat storage key when writing into the TARGET repo. On a
    // shared-namespace cloud backend that key may already be owned by a third
    // repository, so an approval-grant holder could overwrite/collide another
    // repo's object. This is the same guard the per-format upload handlers apply;
    // it is skipped for repo-isolated (filesystem) backends. The tenant-access
    // gate above governs who may execute the approval — this closes the residual
    // write attribution hole.
    crate::services::artifact_service::guard_foreign_storage_key_for_promotion(
        &state.db,
        target_repo.id,
        source_repo.id,
        &target_repo.storage_backend,
        &artifact.storage_key,
        &artifact.checksum_sha256,
    )
    .await?;

    // GHSA-2f3m-rx6c-qp6f: the copy writes the source's storage key, which
    // can be the trashed target release's own key; refuse a swap before it.
    super::refuse_trashed_release_swap(
        &state.db,
        &target_repo.format,
        target_repo.id,
        &artifact.path,
        artifact.checksum_sha256.trim(),
    )
    .await?;
    // GHSA-2f3m-rx6c-qp6f: and the same release at another path (a Composer
    // sha path, a case variant, a version spelling the client resolves alike).
    super::refuse_copy_of_version_at_other_path(
        &state.db,
        &target_repo.format,
        target_repo.id,
        (&artifact.name, artifact.version.as_deref(), &artifact.path),
    )
    .await?;

    // GHSA-6vhh-x2pp-j3q8: the target must be able to take the copy BEFORE
    // it is written, under the target's publish lock for the object, held
    // until the claim below commits the copy's row in this transaction.
    let reserved = match crate::api::handlers::promotion::reserve_promotion_target(
        &state.db,
        &target_repo,
        &artifact.path,
        &artifact.storage_key,
        &artifact.checksum_sha256,
    )
    .await?
    {
        crate::api::handlers::promotion::TargetReservation::Free(tx) => tx,
        crate::api::handlers::promotion::TargetReservation::Taken(taken) => {
            return Err(taken.conflict(&artifact.path, &artifact.storage_key))
        }
    };

    // Copy storage content
    let source_storage = state.storage_for_repo(&source_repo.storage_location())?;
    let target_storage = state.storage_for_repo(&target_repo.storage_location())?;

    // An approved promotion writes the bytes again: refused at the disk block
    // threshold (#5191), before the source is read.
    if let Some(refusal) = crate::services::quota::disk::refusal(None) {
        return Err(AppError::QuotaRefused(Box::new(refusal)));
    }
    let content = source_storage
        .get(&artifact.storage_key)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to read source artifact: {}", e)))?;
    target_storage
        .put(&artifact.storage_key, content)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write promoted artifact: {}", e)))?;

    // A Docker/OCI manifest also needs its child manifests, blobs and the
    // rows a pull resolves through (#4578). `None` for every other artifact.
    let oci_image = match crate::services::oci_promotion::prepare(
        &state.db,
        &*source_storage,
        &*target_storage,
        &target_repo,
        source_repo.id,
        &artifact.path,
    )
    .await
    {
        Ok(image) => image,
        Err(error) => {
            crate::api::handlers::promotion::journal_unrecorded_copy(
                &state.db,
                &target_repo,
                &artifact.storage_key,
                None,
            )
            .await;
            if crate::api::handlers::promotion::is_hold_refusal(&error) {
                return Err(audit_hold(error).await);
            }
            return Err(error);
        }
    };

    // A deleted row at the target path was purged in the reserved
    // transaction (`reserve_promotion_target`), so a refusal below restores it.

    // Carry the SOURCE artifact's origin onto the copy (#4152). The
    // approval path is a third promote path and must record provenance the
    // same way: left to the `artifacts_origin_fill` trigger the copy would
    // be stamped `{"kind":"hosted"}` for the TARGET repository, erasing the
    // upstream that actually supplied the bytes. An explicitly supplied
    // origin is kept by the trigger.
    let source_origin =
        match crate::services::artifact_origin::recorded_origin(&state.db, artifact.id).await {
            Ok(origin) => origin,
            Err(e) => {
                crate::api::handlers::promotion::journal_unrecorded_copy(
                    &state.db,
                    &target_repo,
                    &artifact.storage_key,
                    oci_image.as_ref(),
                )
                .await;
                return Err(AppError::Database(e.to_string()));
            }
        };

    // Claim the request and record the copy in one transaction, after the
    // policy checks and the copy (the transaction `reserve_promotion_target`
    // opened before the copy, holding the target's publish lock): one guarded
    // statement claims it, so of
    // an approve and a reject (or two approves) racing on the same request
    // exactly one acts and the others answer 409. The row lock the claim
    // takes is held until the promoted row commits: a concurrent claim waits,
    // then finds the request no longer pending. Any refusal or failure in the
    // transaction rolls the claim back and leaves the request pending, and
    // the objects already copied are journalled for storage GC.
    // `consumed_at` is stamped in the same claim so the copy made here spends
    // the request: it cannot then be re-promoted through the /promote routes
    // (which require an APPROVED + unconsumed row).
    let new_artifact_id = Uuid::new_v4();
    let promotion_id = Uuid::new_v4();
    let hold_scope = hold_scope
        .with_image(oci_image.as_ref())
        .with_promotion_policy(promotion_policy);
    // Set when the transaction below is refused by a hold, for the audit.
    let held = std::sync::atomic::AtomicBool::new(false);
    let recorded: Result<()> = async {
        let mut tx = reserved;
        let claimed = sqlx::query(
            r#"
            UPDATE promotion_approvals
            SET status = 'approved', reviewed_by = $1, reviewed_at = $2, review_notes = $3,
                consumed_at = NOW()
            WHERE id = $4 AND status = 'pending'
              AND artifact_checksum_sha256 = $5::bpchar
            "#,
        )
        .bind(auth.user_id)
        .bind(Utc::now())
        .bind(&req.notes)
        .bind(approval_id)
        .bind(artifact.checksum_sha256.trim())
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected();
        if claimed == 0 {
            return Err(lost_review_claim(&state.db, approval_id).await);
        }
        // The source rows again, `FOR SHARE`: a hold placed while the bytes
        // were copied refuses the promotion here, and one placed after this
        // read waits for the commit.
        crate::api::handlers::promotion::refuse_held_source_in_tx(&mut tx, &state.db, &hold_scope)
            .await
            .inspect_err(|_| held.store(true, std::sync::atomic::Ordering::Relaxed))?;
        crate::api::handlers::promotion::guard_promoted_objects(
            &mut tx,
            &*target_storage,
            &target_repo.storage_location(),
            &artifact.storage_key,
            oci_image.as_ref(),
        )
        .await?;

        crate::api::handlers::promotion::admit_promotion(
            &mut tx,
            &state.db,
            target_repo.id,
            &artifact,
            oci_image.as_ref(),
        )
        .await?;

        // NO-SCAN-ON-UPLOAD: an approved promotion copies an artifact whose own
        // scans gated the approval; it is not an upload (#4166 scope). A copy
        // without a carried verdict is scanned in `carry_scan_state_to_promoted`
        sqlx::query(
            r#"
            INSERT INTO artifacts (
                id, repository_id, path, name, version, size_bytes,
                checksum_sha256, checksum_md5, checksum_sha1,
                content_type, storage_key, uploaded_by, origin
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(new_artifact_id)
        .bind(target_repo.id)
        .bind(&artifact.path)
        .bind(&artifact.name)
        .bind(&artifact.version)
        .bind(artifact.size_bytes)
        .bind(&artifact.checksum_sha256)
        .bind(&artifact.checksum_md5)
        .bind(&artifact.checksum_sha1)
        .bind(&artifact.content_type)
        .bind(&artifact.storage_key)
        .bind(auth.user_id)
        .bind(&source_origin)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("duplicate key") {
                AppError::Conflict(format!(
                    "Artifact already exists in target repository: {}",
                    artifact.path
                ))
            } else {
                AppError::Database(e.to_string())
            }
        })?;
        crate::api::handlers::promotion::claim_promoted_pypi_file(
            &mut tx,
            target_repo.id,
            (&artifact.path, &artifact.name, &artifact.checksum_sha256),
        )
        .await?;
        if let Some(image) = &oci_image {
            image
                .register_in_tx(&mut tx, target_repo.id, auth.user_id)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        }
        // Record promotion history, in the same transaction: the claim, the
        // promoted row and its history commit together or not at all.
        sqlx::query(
            r#"
            INSERT INTO promotion_history (
                id, artifact_id, source_repo_id, target_repo_id,
                promoted_by, policy_result, notes
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(promotion_id)
        .bind(approval.artifact_id)
        .bind(source_repo.id)
        .bind(target_repo.id)
        .bind(auth.user_id)
        .bind(build_promotion_history_metadata(&approval_id.to_string()))
        .bind(&req.notes)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }
    .await;
    if let Err(error) = recorded {
        crate::api::handlers::promotion::journal_unrecorded_copy(
            &state.db,
            &target_repo,
            &artifact.storage_key,
            oci_image.as_ref(),
        )
        .await;
        if held.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(audit_hold(error).await);
        }
        return Err(error);
    }

    let scan_state = super::promotion::carry_scan_state_to_promoted(
        &state,
        artifact.id,
        new_artifact_id,
        target_repo.id,
        &auth,
    )
    .await;

    super::promotion::announce_promoted_copy(
        &state,
        new_artifact_id,
        &target_repo,
        &artifact,
        oci_image.as_ref(),
        auth.user_id,
    )
    .await;

    tracing::info!(
        approval_id = %approval_id,
        artifact = %approval.artifact_id,
        source = %source_repo_key.0,
        target = %target_repo_key.0,
        approved_by = %auth.user_id,
        "Promotion approved and executed"
    );

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(
            AuditAction::PromotionApprovalGranted,
            ResourceType::PromotionApproval,
            &auth,
        )
        .resource(approval_id)
        .details(serde_json::json!({
            "approval_id": approval_id,
            "artifact_id": approval.artifact_id,
            "artifact_path": artifact.path,
            "artifact_checksum_sha256": artifact.checksum_sha256.trim(),
            "source_repository": source_repo_key.0,
            "target_repository": target_repo_key.0,
            "requested_by": approval.requested_by,
            "promoted_artifact_id": new_artifact_id,
            "promotion_id": promotion_id,
            "scan_state": scan_state,
            "skip_policy_check": req.skip_policy_check,
            "notes": req.notes,
        })),
    )
    .await;

    // Return the updated approval
    let row: ApprovalRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "{} WHERE pa.id = $1",
        SELECT_APPROVAL
    )))
    .bind(approval_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(Json(row.into_response()))
}

/// Reject a pending promotion request. Admin-only.
#[utoipa::path(
    post,
    path = "/{id}/reject",
    context_path = "/api/v1/approval",
    tag = "approval",
    params(
        ("id" = Uuid, Path, description = "Approval request ID"),
    ),
    request_body = ReviewRequest,
    responses(
        (status = 200, description = "Promotion rejected", body = ApprovalResponse),
        (status = 403, description = "Admin access required, or no role on the source or target repository", body = crate::api::openapi::ErrorResponse),
        (status = 404, description = "Approval request not found", body = crate::api::openapi::ErrorResponse),
        (status = 409, description = "Approval already reviewed", body = crate::api::openapi::ErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn reject_promotion(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Path(approval_id): Path<Uuid>,
    Json(req): Json<ReviewRequest>,
) -> Result<Json<ApprovalResponse>> {
    if !auth.is_admin {
        return Err(AppError::Authorization(
            "Only admins can reject promotions".to_string(),
        ));
    }

    let current: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT source_repo_id, target_repo_id FROM promotion_approvals WHERE id = $1",
    )
    .bind(approval_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    match current {
        None => return Err(AppError::NotFound("Approval request not found".to_string())),
        Some((source_repo_id, target_repo_id)) => {
            // GHSA-v5vh-rj82-h9p9: as on approve, the pair must be inside a
            // restricted token's allowlist.
            crate::api::handlers::promotion::require_token_scope_for_pair(
                &auth,
                source_repo_id,
                target_repo_id,
            )?;
            // Tenant gate, as on approve: a tenant-scoped admin must not
            // reject approvals for another tenant's repositories. It runs
            // before the guarded update below, which is the status check.
            // A caller who can read both repositories can read the request
            // (`get_approval`, the lists), so it gets the 403 of approve
            // (#7714). For anyone else the answer is that of a missing
            // approval, so it reveals neither that the request exists nor
            // whether it is still pending.
            let repo_service = RepositoryService::new(state.db.clone());
            let source_repo = repo_service.get_by_id(source_repo_id).await?;
            let target_repo = repo_service.get_by_id(target_repo_id).await?;
            if let Err(refusal) = crate::api::handlers::promotion::require_promotion_tenant_access(
                &repo_service,
                auth.user_id,
                &source_repo,
                &target_repo,
            )
            .await
            {
                if matches!(refusal, AppError::Authorization(_)) {
                    for repo_id in [source_repo_id, target_repo_id] {
                        require_repo_id_visible(
                            &state.db,
                            &auth,
                            repo_id,
                            "Approval request not found",
                        )
                        .await?;
                    }
                }
                return Err(refusal);
            }
        }
    }

    // One guarded statement, like the approve path's claim: a reject never
    // overwrites a request an approve has claimed or executed, and waits for
    // an approve still in flight to commit or roll back.
    let now = Utc::now();
    let rejected = sqlx::query(
        r#"
        UPDATE promotion_approvals
        SET status = 'rejected', reviewed_by = $1, reviewed_at = $2, review_notes = $3
        WHERE id = $4 AND status = 'pending'
        "#,
    )
    .bind(auth.user_id)
    .bind(now)
    .bind(&req.notes)
    .bind(approval_id)
    .execute(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .rows_affected();
    if rejected == 0 {
        return Err(lost_review_claim(&state.db, approval_id).await);
    }

    tracing::info!(
        approval_id = %approval_id,
        rejected_by = %auth.user_id,
        "Promotion request rejected"
    );

    let row: ApprovalRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "{} WHERE pa.id = $1",
        SELECT_APPROVAL
    )))
    .bind(approval_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let response = row.into_response();

    audit_fire_and_forget(
        state.db.clone(),
        AuditEntry::for_principal(
            AuditAction::PromotionApprovalDenied,
            ResourceType::PromotionApproval,
            &auth,
        )
        .resource(approval_id)
        .details(serde_json::json!({
            "approval_id": approval_id,
            "artifact_id": response.artifact_id,
            "source_repository": response.source_repository,
            "target_repository": response.target_repository,
            "requested_by": response.requested_by,
            "notes": req.notes,
        })),
    )
    .await;

    Ok(Json(response))
}

/// List decided approval requests, optionally filtered by status or source
/// repository. Pending requests are listed only with `status=pending`.
#[utoipa::path(
    get,
    path = "/history",
    context_path = "/api/v1/approval",
    tag = "approval",
    params(
        ("page" = Option<u32>, Query, description = "Page number (1-indexed)"),
        ("per_page" = Option<u32>, Query, description = "Items per page (max 100)"),
        ("status" = Option<String>, Query, description = "Filter by status (pending, approved, rejected). Without it, approved and rejected requests are listed and pending ones are left out."),
        ("source_repository" = Option<String>, Query, description = "Filter by source repository key"),
    ),
    responses(
        (status = 200, description = "Approval history. The key of a target repository the caller cannot read is an empty string.", body = ApprovalListResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_approval_history(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ApprovalHistoryQuery>,
) -> Result<Json<ApprovalListResponse>> {
    // Cross-repo authorization (#2443): the unfiltered history spans every repo,
    // so it is admin-only (mirrors the health dashboard aggregate); the
    // per-source-repo form is gated on that repo's visibility below. A
    // repository-scoped token is refused the unfiltered form (#4273,
    // GHSA-v5vh-rj82-h9p9).
    if query.source_repository.is_none() {
        auth.require_unscoped_admin("approvals across all repositories")?;
    }

    let (page, per_page, offset) = normalize_approval_pagination(query.page, query.per_page);

    if let Some(ref status) = query.status {
        validate_approval_status(status).map_err(AppError::Validation)?;
    }

    let source_repo_id: Option<Uuid> = if let Some(ref source_key) = query.source_repository {
        let repo_service = RepositoryService::new(state.db.clone());
        let repo = repo_service.get_by_key(source_key).await?;
        require_visible(&repo, &Some(auth.clone()), &repo_service).await?;
        Some(repo.id)
    } else {
        None
    };

    let (conditions, bind_idx) =
        build_history_where_clauses(&query.status, source_repo_id.is_some(), 1);
    let where_clause = build_where_clause(&conditions);

    let list_sql = format!(
        "{}{} ORDER BY pa.requested_at DESC LIMIT ${} OFFSET ${}",
        SELECT_APPROVAL,
        where_clause,
        bind_idx,
        bind_idx + 1,
    );

    let count_sql = format!(
        "SELECT COUNT(*)::BIGINT FROM promotion_approvals pa{}",
        where_clause
    );

    let mut list_query = sqlx::query_as::<_, ApprovalRow>(sqlx::AssertSqlSafe(&*list_sql));
    let mut count_query = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(&*count_sql));

    if let Some(ref status) = query.status {
        list_query = list_query.bind(status);
        count_query = count_query.bind(status);
    }
    if let Some(repo_id) = source_repo_id {
        list_query = list_query.bind(repo_id);
        count_query = count_query.bind(repo_id);
    }

    list_query = list_query.bind(per_page as i64).bind(offset);

    let rows = list_query
        .fetch_all(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let (total,) = count_query
        .fetch_one(&state.db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let total_pages = compute_approval_total_pages(total, per_page);

    Ok(Json(ApprovalListResponse {
        items: approval_responses_for(&state, &auth, source_repo_id, rows).await,
        pagination: Pagination {
            page,
            per_page,
            total,
            total_pages,
        },
    }))
}

// ---------------------------------------------------------------------------
// OpenAPI
// ---------------------------------------------------------------------------

#[derive(OpenApi)]
#[openapi(
    paths(
        request_approval,
        list_pending_approvals,
        get_approval,
        approve_promotion,
        reject_promotion,
        list_approval_history,
    ),
    components(schemas(
        ApprovalRequest,
        ApprovalResponse,
        ApprovalListResponse,
        ReviewRequest,
        ApprovalHistoryQuery,
        PendingQuery,
    ))
)]
pub struct ApprovalApiDoc;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Pure helpers (single source of truth; unit tests pin these against
// hardcoded literals so a change here fails the tests — #2657)
// ---------------------------------------------------------------------------

/// Normalize pagination parameters with defaults and bounds.
fn normalize_approval_pagination(page: Option<u32>, per_page: Option<u32>) -> (u32, u32, i64) {
    let (page, per_page, offset) = ak_gates::bounds::page_offset_within(page, per_page, 20, 0, 100);
    (page, per_page, offset)
}

/// Compute total pages from total items and per_page.
fn compute_approval_total_pages(total: i64, per_page: u32) -> u32 {
    ((total as f64) / (per_page as f64)).ceil() as u32
}

/// Validate that a status filter is valid for approval queries.
fn validate_approval_status(status: &str) -> std::result::Result<(), String> {
    if !["pending", "approved", "rejected"].contains(&status) {
        return Err(format!(
            "Invalid status '{}'. Must be one of: pending, approved, rejected",
            status
        ));
    }
    Ok(())
}

/// Check if an approval is in a reviewable state (must be "pending").
fn check_reviewable(current_status: &str) -> std::result::Result<(), String> {
    if current_status != "pending" {
        return Err(format!(
            "Approval request has already been {}",
            current_status
        ));
    }
    Ok(())
}

/// The answer to a review whose guarded claim updated no row: 404 when the
/// request does not exist, else the 409 [`check_reviewable`] gives for the
/// status another review left it in.
async fn lost_review_claim(db: &sqlx::PgPool, approval_id: Uuid) -> AppError {
    let current: Option<(String,)> =
        match sqlx::query_as("SELECT status FROM promotion_approvals WHERE id = $1")
            .bind(approval_id)
            .fetch_optional(db)
            .await
        {
            Ok(row) => row,
            Err(e) => return AppError::Database(e.to_string()),
        };
    match current {
        None => AppError::NotFound("Approval request not found".to_string()),
        Some((status,)) => AppError::Conflict(
            check_reviewable(&status)
                .err()
                .unwrap_or_else(|| "Approval request is being reviewed".to_string()),
        ),
    }
}

/// Build the policy result JSON from an evaluation result.
fn build_policy_result_json<V, C, L>(
    passed: bool,
    action: &str,
    violations: &[V],
    cve_summary: &C,
    license_summary: &L,
) -> serde_json::Value
where
    V: serde::Serialize,
    C: serde::Serialize,
    L: serde::Serialize,
{
    serde_json::json!({
        "passed": passed,
        "action": action,
        "violations": violations,
        "cve_summary": cve_summary,
        "license_summary": license_summary,
    })
}

/// Build the promotion history metadata JSON for an approved promotion.
fn build_promotion_history_metadata(approval_id: &str) -> serde_json::Value {
    serde_json::json!({
        "approved_via": "approval_workflow",
        "approval_id": approval_id,
    })
}

/// Build dynamic WHERE clauses for the approval history query. Without a
/// status, pending requests are left out: they have their own listing.
/// Returns (conditions, bind_index_after).
fn build_history_where_clauses(
    status: &Option<String>,
    has_source_repo: bool,
    start_bind_idx: u32,
) -> (Vec<String>, u32) {
    let mut conditions = Vec::new();
    let mut bind_idx = start_bind_idx;

    if status.is_some() {
        conditions.push(format!("pa.status = ${}", bind_idx));
        bind_idx += 1;
    } else {
        conditions.push("pa.status <> 'pending'".to_string());
    }

    if has_source_repo {
        conditions.push(format!("pa.source_repo_id = ${}", bind_idx));
        bind_idx += 1;
    }

    (conditions, bind_idx)
}

/// Combine conditions into a SQL WHERE clause string.
fn build_where_clause(conditions: &[String]) -> String {
    if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-tenant oracle guard (xtenant-write-authz-systemic). `request_approval`
    /// resolves the source repository by key and probes it for the artifact; it
    /// must call `require_visible` on the source repo BEFORE that probe so a
    /// non-member cannot use the probe as an existence oracle against another
    /// tenant's private repo. String-grep because the handler needs a real DB.
    #[test]
    fn test_request_approval_gates_source_repo_before_probe() {
        let source = include_str!("approval.rs");
        let start = source
            .find("pub async fn request_approval(")
            .expect("request_approval not found");
        let rest = &source[start..];
        let end = rest.find("\npub async fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        // GHSA-cq62-w9h8-9q63: the visibility gate is the action form, which
        // lets `promote:artifacts` stand in for `read:artifacts`.
        let gate = body
            .find("require_visible_for_action(")
            .expect("request_approval must gate the source repo's visibility (xtenant)");
        let probe = body
            .find("SELECT checksum_sha256 FROM artifacts")
            .expect("artifact existence probe not found");
        assert!(
            gate < probe,
            "require_visible must run BEFORE the artifact existence probe (xtenant oracle)"
        );
    }

    // -----------------------------------------------------------------------
    // approval_separation_of_duties_ok (four-eyes SoD decision)
    // -----------------------------------------------------------------------

    #[test]
    fn test_sod_requester_cannot_self_approve() {
        let p = Uuid::new_v4();
        // Same principal as requester and approver -> not allowed.
        assert!(!approval_separation_of_duties_ok(p, p));
    }

    #[test]
    fn test_sod_distinct_approver_allowed() {
        let requester = Uuid::new_v4();
        let approver = Uuid::new_v4();
        assert!(approval_separation_of_duties_ok(requester, approver));
    }

    // -----------------------------------------------------------------------
    // Approval consume gate (promotion-approval-gate-bypass)
    // -----------------------------------------------------------------------

    #[test]
    fn test_classify_approval_consume_ready() {
        // An approved + unconsumed row beats any pending count.
        assert_eq!(
            classify_approval_consume(1, 0, 0),
            ApprovalConsumeOutcome::Ready
        );
        assert_eq!(
            classify_approval_consume(2, 1, 3),
            ApprovalConsumeOutcome::Ready
        );
    }

    #[test]
    fn test_classify_approval_consume_pending() {
        // No approved row, but a pending request -> Pending (actionable message).
        assert_eq!(
            classify_approval_consume(0, 0, 1),
            ApprovalConsumeOutcome::Pending
        );
    }

    #[test]
    fn test_classify_approval_consume_absent() {
        // Neither approved nor pending -> Absent.
        assert_eq!(
            classify_approval_consume(0, 0, 0),
            ApprovalConsumeOutcome::Absent
        );
    }

    #[test]
    fn test_classify_approval_consume_other_bytes() {
        // An approval for other bytes beats a pending request, and loses to
        // one for the current bytes.
        assert_eq!(
            classify_approval_consume(0, 1, 1),
            ApprovalConsumeOutcome::OtherBytes
        );
        assert_eq!(
            classify_approval_consume(1, 1, 0),
            ApprovalConsumeOutcome::Ready
        );
        match approval_required_conflict(&ApprovalConsumeOutcome::OtherBytes) {
            AppError::Conflict(msg) => {
                assert!(msg.contains("bytes it holds now"), "{msg}");
                assert!(msg.contains("/api/v1/approval/request"), "{msg}");
            }
            other => panic!("expected Conflict (409), got {other:?}"),
        }
    }

    #[test]
    fn test_approval_bytes_refusal() {
        let b1 = "a".repeat(64);
        let b2 = "b".repeat(64);
        assert!(approval_bytes_refusal(Some(&b1), &b1).is_none());
        // CHAR(64) padding and stray whitespace do not make a mismatch.
        assert!(approval_bytes_refusal(Some(&format!("{b1} ")), &b1).is_none());
        match approval_bytes_refusal(Some(&b1), &b2) {
            Some(AppError::Conflict(msg)) => {
                assert!(
                    msg.contains(short_digest(&b1)) && msg.contains(short_digest(&b2)),
                    "{msg}"
                );
            }
            other => panic!("other bytes are a 409, got {other:?}"),
        }
        match approval_bytes_refusal(None, &b1) {
            Some(AppError::Conflict(msg)) => assert!(msg.contains("new request"), "{msg}"),
            other => panic!("a request with no recorded bytes is a 409, got {other:?}"),
        }
    }

    /// Every refusal this binding adds fits the web UI's 240-character toast,
    /// and names the digests it compares in short form.
    #[test]
    fn test_byte_refusals_fit_the_ui_toast() {
        let (b1, b2) = (
            "0123456789ab".repeat(5) + "cdef",
            "fedcba987654".repeat(5) + "3210",
        );
        let mut messages = vec![
            approval_bytes_refusal(Some(&b1), &b2),
            approval_bytes_refusal(None, &b1),
            reviewed_bytes_refusal(Some(&b2), Some(&b1)).expect("well-formed"),
            Some(approval_required_conflict(
                &ApprovalConsumeOutcome::OtherBytes,
            )),
        ];
        let scope = crate::api::handlers::promotion::SourceHoldScope::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "pkg/1.0/pkg.tgz",
            &b1,
        );
        messages.push(crate::api::handlers::promotion::source_bytes_refusal_for_test(&scope, &b2));
        for m in messages {
            match m {
                Some(AppError::Conflict(msg)) => {
                    assert!(msg.chars().count() < 240, "{} chars: {msg}", msg.len());
                    assert!(
                        !msg.contains(&b1) && !msg.contains(&b2),
                        "full digest: {msg}"
                    );
                }
                other => panic!("a 409, got {other:?}"),
            }
        }
    }

    /// The reviewer's digest binds the approval to the request's bytes:
    /// absent, it does not apply; equal (either form, any case), it passes;
    /// different, it is a 409 naming both; malformed, a 400.
    #[test]
    fn test_reviewed_bytes_refusal() {
        let (b1, b2) = ("a".repeat(64), "b".repeat(64));
        assert!(matches!(reviewed_bytes_refusal(None, Some(&b1)), Ok(None)));
        assert!(matches!(
            reviewed_bytes_refusal(Some(&b1), Some(&b1)),
            Ok(None)
        ));
        assert!(matches!(
            reviewed_bytes_refusal(Some(&format!("sha256:{}", b1.to_uppercase())), Some(&b1)),
            Ok(None)
        ));
        assert!(matches!(reviewed_bytes_refusal(Some(&b1), None), Ok(None)));
        match reviewed_bytes_refusal(Some(&b2), Some(&b1)) {
            Ok(Some(AppError::Conflict(msg))) => assert!(
                msg.contains(&format!("sha256:{}...", &b1[..12]))
                    && msg.contains(&format!("sha256:{}...", &b2[..12]))
                    && msg.contains("you reviewed"),
                "{msg}"
            ),
            other => panic!("other reviewed bytes are a 409, got {other:?}"),
        }
        for bad in ["", "sha256:", "abc", &"g".repeat(64)] {
            assert!(
                matches!(
                    reviewed_bytes_refusal(Some(bad), Some(&b1)),
                    Err(AppError::Validation(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn test_approval_required_conflict_pending_mentions_pending() {
        // The pending-vs-absent distinction must surface in the 409 wording so a
        // caller knows a request is awaiting review (not that none exists).
        let err = approval_required_conflict(&ApprovalConsumeOutcome::Pending);
        match err {
            AppError::Conflict(msg) => {
                assert!(msg.contains("pending"), "pending message: {msg}");
            }
            other => panic!("expected Conflict (409), got {other:?}"),
        }
    }

    #[test]
    fn test_approval_required_conflict_absent_is_409() {
        let err = approval_required_conflict(&ApprovalConsumeOutcome::Absent);
        assert!(matches!(err, AppError::Conflict(_)));
    }

    #[test]
    fn test_approval_required_conflict_reused_mentions_used() {
        // A lost concurrent claim race surfaces the single-use exhaustion.
        let err = approval_required_conflict(&ApprovalConsumeOutcome::Ready);
        match err {
            AppError::Conflict(msg) => {
                assert!(msg.contains("already been used"), "reuse message: {msg}");
            }
            other => panic!("expected Conflict (409), got {other:?}"),
        }
    }

    /// Structural: the approve path must stamp `consumed_at` in the same UPDATE
    /// that sets `status = 'approved'`, so an approved request's own executed
    /// promotion spends the row and cannot be re-promoted via /promote.
    #[test]
    fn test_approve_path_consumes_row() {
        let source = include_str!("approval.rs");
        let start = source
            .find("pub async fn approve_promotion(")
            .expect("approve_promotion not found");
        let rest = &source[start..];
        let end = rest.find("\npub async fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("status = 'approved'") && body.contains("consumed_at = NOW()"),
            "approve_promotion must set consumed_at = NOW() alongside status = 'approved'"
        );
    }

    /// Structural: the consume claim must guard on `consumed_at IS NULL` so an
    /// already-spent approved row cannot be claimed twice (single-use).
    #[test]
    fn test_consume_claim_guards_unconsumed() {
        let source = include_str!("approval.rs");
        let start = source
            .find("pub(crate) async fn try_consume_approval(")
            .expect("try_consume_approval not found");
        let rest = &source[start..];
        let end = rest.find("\npub(crate) async fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("status = 'approved'")
                && body.contains("consumed_at IS NULL")
                && body.contains("SET consumed_at = NOW()"),
            "try_consume_approval must claim an approved+unconsumed row via SET consumed_at"
        );
    }

    #[test]
    fn test_approval_request_deserialize() {
        let json = serde_json::json!({
            "source_repository": "staging-maven",
            "target_repository": "release-maven",
            "artifact_id": "00000000-0000-0000-0000-000000000001",
            "notes": "Ready for release"
        });
        let req: ApprovalRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.source_repository, "staging-maven");
        assert_eq!(req.target_repository, "release-maven");
        assert!(!req.skip_policy_check);
        assert_eq!(req.notes.as_deref(), Some("Ready for release"));
    }

    #[test]
    fn test_approval_request_skip_policy_default_false() {
        let json = serde_json::json!({
            "source_repository": "staging",
            "target_repository": "release",
            "artifact_id": "00000000-0000-0000-0000-000000000001"
        });
        let req: ApprovalRequest = serde_json::from_value(json).unwrap();
        assert!(!req.skip_policy_check);
    }

    #[test]
    fn test_approval_request_with_skip_policy() {
        let json = serde_json::json!({
            "source_repository": "staging",
            "target_repository": "release",
            "artifact_id": "00000000-0000-0000-0000-000000000001",
            "skip_policy_check": true
        });
        let req: ApprovalRequest = serde_json::from_value(json).unwrap();
        assert!(req.skip_policy_check);
    }

    #[test]
    fn test_review_request_deserialize() {
        let json = serde_json::json!({ "notes": "Looks good" });
        let req: ReviewRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.notes.as_deref(), Some("Looks good"));
    }

    #[test]
    fn test_review_request_empty() {
        let json = serde_json::json!({});
        let req: ReviewRequest = serde_json::from_value(json).unwrap();
        assert!(req.notes.is_none());
    }

    #[test]
    fn test_approval_response_serialize() {
        let resp = ApprovalResponse {
            id: Uuid::nil(),
            artifact_id: Uuid::nil(),
            source_repository: "staging-npm".to_string(),
            target_repository: "release-npm".to_string(),
            status: "pending".to_string(),
            requested_by: Uuid::nil(),
            requested_by_username: Some("ci-promoter".to_string()),
            requested_at: DateTime::from_timestamp(1700000000, 0).unwrap(),
            reviewed_by: None,
            reviewed_by_username: None,
            reviewed_at: None,
            review_notes: None,
            policy_result: None,
            notes: Some("Test".to_string()),
            artifact_checksum_sha256: Some("a".repeat(64)),
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["status"], "pending");
        assert_eq!(json["source_repository"], "staging-npm");
        assert!(json["reviewed_by"].is_null());
    }

    #[test]
    fn test_approval_response_serialize_approved() {
        let reviewer = Uuid::new_v4();
        let resp = ApprovalResponse {
            id: Uuid::nil(),
            artifact_id: Uuid::nil(),
            source_repository: "staging".to_string(),
            target_repository: "release".to_string(),
            status: "approved".to_string(),
            requested_by: Uuid::nil(),
            requested_by_username: Some("ci-promoter".to_string()),
            requested_at: DateTime::from_timestamp(1700000000, 0).unwrap(),
            reviewed_by: Some(reviewer),
            reviewed_by_username: Some("release-captain".to_string()),
            reviewed_at: Some(DateTime::from_timestamp(1700001000, 0).unwrap()),
            review_notes: Some("LGTM".to_string()),
            policy_result: Some(serde_json::json!({"passed": true})),
            notes: None,
            artifact_checksum_sha256: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["status"], "approved");
        assert_eq!(json["reviewed_by"], reviewer.to_string());
        assert_eq!(json["review_notes"], "LGTM");
    }

    #[test]
    fn test_approval_list_response_serialize() {
        let resp = ApprovalListResponse {
            items: vec![],
            pagination: Pagination {
                page: 1,
                per_page: 20,
                total: 0,
                total_pages: 0,
            },
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["items"].as_array().unwrap().len(), 0);
        assert_eq!(json["pagination"]["page"], 1);
    }

    #[test]
    fn test_pending_query_deserialize() {
        let json = serde_json::json!({
            "page": 2,
            "per_page": 50,
            "source_repository": "staging-maven"
        });
        let query: PendingQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.page, Some(2));
        assert_eq!(query.per_page, Some(50));
        assert_eq!(query.source_repository.as_deref(), Some("staging-maven"));
    }

    #[test]
    fn test_pending_query_defaults() {
        let json = serde_json::json!({});
        let query: PendingQuery = serde_json::from_value(json).unwrap();
        assert!(query.page.is_none());
        assert!(query.per_page.is_none());
        assert!(query.source_repository.is_none());
    }

    #[test]
    fn test_history_query_deserialize() {
        let json = serde_json::json!({
            "status": "approved",
            "source_repository": "staging-npm",
            "page": 1,
            "per_page": 10
        });
        let query: ApprovalHistoryQuery = serde_json::from_value(json).unwrap();
        assert_eq!(query.status.as_deref(), Some("approved"));
        assert_eq!(query.source_repository.as_deref(), Some("staging-npm"));
    }

    #[test]
    fn test_approval_row_into_response() {
        let row = ApprovalRow {
            id: Uuid::nil(),
            artifact_id: Uuid::nil(),
            source_repo_id: Uuid::nil(),
            target_repo_id: Uuid::nil(),
            requested_by: Uuid::nil(),
            requested_at: DateTime::from_timestamp(1700000000, 0).unwrap(),
            status: "pending".to_string(),
            reviewed_by: None,
            reviewed_at: None,
            review_notes: None,
            policy_result: None,
            notes: Some("test notes".to_string()),
            artifact_checksum_sha256: Some("c".repeat(64)),
            source_repo_key: Some("staging-maven".to_string()),
            target_repo_key: Some("release-maven".to_string()),
            target_visibility: None,
            requested_by_username: Some("ci-promoter".to_string()),
            reviewed_by_username: None,
        };
        let resp = row.into_response();
        assert_eq!(resp.source_repository, "staging-maven");
        assert_eq!(resp.target_repository, "release-maven");
        assert_eq!(resp.status, "pending");
        assert_eq!(resp.notes.as_deref(), Some("test notes"));
        // #4238: the joined actor names survive the row -> response mapping.
        assert_eq!(resp.requested_by_username.as_deref(), Some("ci-promoter"));
        assert!(resp.reviewed_by_username.is_none());
    }

    #[test]
    fn test_approval_row_into_response_missing_keys() {
        let row = ApprovalRow {
            id: Uuid::nil(),
            artifact_id: Uuid::nil(),
            source_repo_id: Uuid::nil(),
            target_repo_id: Uuid::nil(),
            requested_by: Uuid::nil(),
            requested_at: DateTime::from_timestamp(1700000000, 0).unwrap(),
            status: "rejected".to_string(),
            reviewed_by: Some(Uuid::nil()),
            reviewed_at: Some(DateTime::from_timestamp(1700001000, 0).unwrap()),
            review_notes: Some("Not ready".to_string()),
            policy_result: Some(serde_json::json!({"passed": false})),
            notes: None,
            artifact_checksum_sha256: None,
            source_repo_key: None,
            target_repo_key: None,
            target_visibility: None,
            requested_by_username: None,
            reviewed_by_username: Some("release-captain".to_string()),
        };
        let resp = row.into_response();
        assert_eq!(resp.source_repository, "");
        assert_eq!(resp.target_repository, "");
        assert_eq!(resp.status, "rejected");
        assert_eq!(resp.review_notes.as_deref(), Some("Not ready"));
        // A deleted requester leaves the id but no name; the reviewer is named.
        assert!(resp.requested_by_username.is_none());
        assert_eq!(
            resp.reviewed_by_username.as_deref(),
            Some("release-captain")
        );
    }

    #[test]
    fn test_validate_promotion_repos_staging_to_local() {
        use crate::models::repository::*;
        let source = Repository {
            versioning_enabled: false,
            id: Uuid::nil(),
            key: "staging-maven".to_string(),
            name: "Staging Maven".to_string(),
            description: None,
            format: RepositoryFormat::Maven,
            repo_type: RepositoryType::Staging,
            storage_backend: "filesystem".to_string(),
            storage_path: "/tmp/staging".to_string(),
            upstream_url: None,
            visibility: RepositoryVisibility::Private,
            is_public: false,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::LocalOnly,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let target = Repository {
            versioning_enabled: false,
            id: Uuid::nil(),
            key: "release-maven".to_string(),
            name: "Release Maven".to_string(),
            description: None,
            format: RepositoryFormat::Maven,
            storage_backend: "filesystem".to_string(),
            repo_type: RepositoryType::Local,
            storage_path: "/tmp/release".to_string(),
            upstream_url: None,
            visibility: RepositoryVisibility::Public,
            is_public: true,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::Immediate,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        assert!(validate_promotion_repos(&source, &target).is_ok());
    }

    #[test]
    fn test_validate_promotion_repos_source_not_hosted() {
        // B12 / #1376: the source-shape check now rejects only non-hosted
        // repositories (Remote/Virtual). A Remote source owns no bytes and
        // cannot be promoted from. (A Local source is now allowed, see
        // promotion.rs `test_validate_promotion_repos_source_local_is_allowed`.)
        use crate::models::repository::*;
        let source = Repository {
            versioning_enabled: false,
            id: Uuid::nil(),
            key: "remote-maven".to_string(),
            name: "Remote Maven".to_string(),
            description: None,
            format: RepositoryFormat::Maven,
            storage_backend: "filesystem".to_string(),
            repo_type: RepositoryType::Remote,
            storage_path: "/tmp/remote".to_string(),
            upstream_url: Some("https://repo1.maven.org/maven2".to_string()),
            visibility: RepositoryVisibility::Private,
            is_public: false,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::LocalOnly,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let target = Repository {
            versioning_enabled: false,
            id: Uuid::nil(),
            key: "release-maven".to_string(),
            name: "Release Maven".to_string(),
            description: None,
            format: RepositoryFormat::Maven,
            storage_backend: "filesystem".to_string(),
            repo_type: RepositoryType::Local,
            storage_path: "/tmp/release".to_string(),
            upstream_url: None,
            visibility: RepositoryVisibility::Public,
            is_public: true,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::Immediate,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let result = validate_promotion_repos(&source, &target);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("hosted"), "Error: {}", err_msg);
    }

    #[test]
    fn test_validate_promotion_repos_format_mismatch() {
        use crate::models::repository::*;
        let source = Repository {
            versioning_enabled: false,
            id: Uuid::nil(),
            key: "staging-maven".to_string(),
            name: "Staging Maven".to_string(),
            description: None,
            format: RepositoryFormat::Maven,
            storage_backend: "filesystem".to_string(),
            repo_type: RepositoryType::Staging,
            storage_path: "/tmp/staging".to_string(),
            upstream_url: None,
            visibility: RepositoryVisibility::Private,
            is_public: false,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::LocalOnly,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let target = Repository {
            versioning_enabled: false,
            id: Uuid::nil(),
            key: "release-npm".to_string(),
            name: "Release NPM".to_string(),
            description: None,
            format: RepositoryFormat::Npm,
            storage_backend: "filesystem".to_string(),
            repo_type: RepositoryType::Local,
            storage_path: "/tmp/release".to_string(),
            upstream_url: None,
            visibility: RepositoryVisibility::Public,
            is_public: true,
            quota_bytes: None,
            promotion_only: false,
            replication_priority: ReplicationPriority::Immediate,
            curation_enabled: false,
            curation_source_repo_id: None,
            curation_target_repo_id: None,
            curation_default_action: "allow".to_string(),
            curation_sync_interval_secs: 3600,
            curation_auto_fetch: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            project_id: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let result = validate_promotion_repos(&source, &target);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("mismatch"), "Error: {}", err_msg);
    }

    #[test]
    fn test_pagination_in_list_response() {
        let resp = ApprovalListResponse {
            items: vec![],
            pagination: Pagination {
                page: 3,
                per_page: 25,
                total: 100,
                total_pages: 4,
            },
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["pagination"]["page"], 3);
        assert_eq!(json["pagination"]["per_page"], 25);
        assert_eq!(json["pagination"]["total"], 100);
        assert_eq!(json["pagination"]["total_pages"], 4);
    }

    // -----------------------------------------------------------------------
    // normalize_approval_pagination
    // -----------------------------------------------------------------------

    #[test]
    fn test_normalize_approval_pagination_defaults() {
        let (page, per_page, offset) = normalize_approval_pagination(None, None);
        assert_eq!(page, 1);
        assert_eq!(per_page, 20);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_normalize_approval_pagination_custom() {
        let (page, per_page, offset) = normalize_approval_pagination(Some(3), Some(50));
        assert_eq!(page, 3);
        assert_eq!(per_page, 50);
        assert_eq!(offset, 100);
    }

    #[test]
    fn test_normalize_approval_pagination_zero_page_clamps() {
        let (page, _, offset) = normalize_approval_pagination(Some(0), None);
        assert_eq!(page, 1);
        assert_eq!(offset, 0);
    }

    #[test]
    fn test_normalize_approval_pagination_per_page_capped() {
        let (_, per_page, _) = normalize_approval_pagination(None, Some(200));
        assert_eq!(per_page, 100);
    }

    #[test]
    fn test_normalize_approval_pagination_offset_computation() {
        let (_, _, offset) = normalize_approval_pagination(Some(5), Some(10));
        assert_eq!(offset, 40);
    }

    // -----------------------------------------------------------------------
    // compute_approval_total_pages
    // -----------------------------------------------------------------------

    #[test]
    fn test_compute_approval_total_pages_exact() {
        assert_eq!(compute_approval_total_pages(100, 20), 5);
    }

    #[test]
    fn test_compute_approval_total_pages_remainder() {
        assert_eq!(compute_approval_total_pages(101, 20), 6);
    }

    #[test]
    fn test_compute_approval_total_pages_zero() {
        assert_eq!(compute_approval_total_pages(0, 20), 0);
    }

    #[test]
    fn test_compute_approval_total_pages_one_item() {
        assert_eq!(compute_approval_total_pages(1, 100), 1);
    }

    // -----------------------------------------------------------------------
    // validate_approval_status
    // -----------------------------------------------------------------------

    #[test]
    fn test_validate_approval_status_pending() {
        assert!(validate_approval_status("pending").is_ok());
    }

    #[test]
    fn test_validate_approval_status_approved() {
        assert!(validate_approval_status("approved").is_ok());
    }

    #[test]
    fn test_validate_approval_status_rejected() {
        assert!(validate_approval_status("rejected").is_ok());
    }

    #[test]
    fn test_validate_approval_status_invalid() {
        assert!(validate_approval_status("unknown").is_err());
        assert!(validate_approval_status("").is_err());
        assert!(validate_approval_status("PENDING").is_err());
    }

    #[test]
    fn test_validate_approval_status_error_contains_value() {
        let err = validate_approval_status("bad").unwrap_err();
        assert!(err.contains("bad"));
    }

    // -----------------------------------------------------------------------
    // check_reviewable
    // -----------------------------------------------------------------------

    #[test]
    fn test_check_reviewable_pending() {
        assert!(check_reviewable("pending").is_ok());
    }

    #[test]
    fn test_check_reviewable_approved() {
        let err = check_reviewable("approved").unwrap_err();
        assert!(err.contains("approved"));
    }

    #[test]
    fn test_check_reviewable_rejected() {
        let err = check_reviewable("rejected").unwrap_err();
        assert!(err.contains("rejected"));
    }

    #[test]
    fn test_check_reviewable_unknown_status() {
        assert!(check_reviewable("unknown").is_err());
    }

    // -----------------------------------------------------------------------
    // build_policy_result_json
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_policy_result_json_passed() {
        let json = build_policy_result_json::<String, _, _>(
            true,
            "allow",
            &[],
            &serde_json::json!({}),
            &serde_json::json!({}),
        );
        assert_eq!(json["passed"], true);
        assert_eq!(json["action"], "allow");
        assert!(json["violations"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_build_policy_result_json_failed() {
        let violations = vec!["CVE-2024-1234: critical".to_string()];
        let json = build_policy_result_json(
            false,
            "block",
            &violations,
            &serde_json::json!({"total": 1, "critical": 1}),
            &serde_json::json!({"allowed": ["MIT"]}),
        );
        assert_eq!(json["passed"], false);
        assert_eq!(json["action"], "block");
        assert_eq!(json["violations"].as_array().unwrap().len(), 1);
        assert_eq!(json["cve_summary"]["critical"], 1);
    }

    #[test]
    fn test_build_policy_result_json_all_fields_present() {
        let json = build_policy_result_json::<String, _, _>(
            true,
            "warn",
            &[],
            &serde_json::json!(null),
            &serde_json::json!(null),
        );
        assert!(json.get("passed").is_some());
        assert!(json.get("action").is_some());
        assert!(json.get("violations").is_some());
        assert!(json.get("cve_summary").is_some());
        assert!(json.get("license_summary").is_some());
    }

    // -----------------------------------------------------------------------
    // build_promotion_history_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_promotion_history_metadata() {
        let json = build_promotion_history_metadata("abc-123");
        assert_eq!(json["approved_via"], "approval_workflow");
        assert_eq!(json["approval_id"], "abc-123");
    }

    #[test]
    fn test_build_promotion_history_metadata_uuid() {
        let id = Uuid::new_v4().to_string();
        let json = build_promotion_history_metadata(&id);
        assert_eq!(json["approval_id"].as_str().unwrap(), id);
    }

    #[test]
    fn test_build_promotion_history_metadata_has_both_fields() {
        let json = build_promotion_history_metadata("x");
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 2);
    }

    // -----------------------------------------------------------------------
    // build_history_where_clauses
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_history_where_clauses_none() {
        let (conditions, bind_idx) = build_history_where_clauses(&None, false, 1);
        assert_eq!(conditions, ["pa.status <> 'pending'"]);
        assert_eq!(bind_idx, 1);
    }

    #[test]
    fn test_build_history_where_clauses_status_only() {
        let (conditions, bind_idx) =
            build_history_where_clauses(&Some("approved".to_string()), false, 1);
        assert_eq!(conditions.len(), 1);
        assert_eq!(conditions[0], "pa.status = $1");
        assert_eq!(bind_idx, 2);
    }

    #[test]
    fn test_build_history_where_clauses_repo_only() {
        let (conditions, bind_idx) = build_history_where_clauses(&None, true, 1);
        assert_eq!(
            conditions,
            ["pa.status <> 'pending'", "pa.source_repo_id = $1"]
        );
        assert_eq!(bind_idx, 2);
    }

    #[test]
    fn test_build_history_where_clauses_both() {
        let (conditions, bind_idx) =
            build_history_where_clauses(&Some("pending".to_string()), true, 1);
        assert_eq!(conditions.len(), 2);
        assert_eq!(conditions[0], "pa.status = $1");
        assert_eq!(conditions[1], "pa.source_repo_id = $2");
        assert_eq!(bind_idx, 3);
    }

    #[test]
    fn test_build_history_where_clauses_custom_start_idx() {
        let (conditions, bind_idx) =
            build_history_where_clauses(&Some("rejected".to_string()), true, 5);
        assert_eq!(conditions[0], "pa.status = $5");
        assert_eq!(conditions[1], "pa.source_repo_id = $6");
        assert_eq!(bind_idx, 7);
    }

    // -----------------------------------------------------------------------
    // build_where_clause
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_where_clause_empty() {
        assert_eq!(build_where_clause(&[]), "");
    }

    #[test]
    fn test_build_where_clause_single() {
        let conditions = vec!["pa.status = $1".to_string()];
        assert_eq!(build_where_clause(&conditions), " WHERE pa.status = $1");
    }

    #[test]
    fn test_build_where_clause_multiple() {
        let conditions = vec![
            "pa.status = $1".to_string(),
            "pa.source_repo_id = $2".to_string(),
        ];
        assert_eq!(
            build_where_clause(&conditions),
            " WHERE pa.status = $1 AND pa.source_repo_id = $2"
        );
    }

    #[test]
    fn test_build_where_clause_starts_with_space() {
        let conditions = vec!["x = 1".to_string()];
        let clause = build_where_clause(&conditions);
        assert!(clause.starts_with(" WHERE"));
    }

    // -----------------------------------------------------------------------
    // DB-backed approve_promotion gate tests (PR #1940).
    //
    // The approval-execute path (`approve_promotion`) is the THIRD manual
    // promote path; `promote_artifact` FORCES approval-required repos through
    // it, so governance-ruled repos bypassed the single/bulk gate entirely
    // until #1940 added this gate. These drive the real handler end to end.
    //
    // Runs under `cargo llvm-cov --lib` with a live DATABASE_URL (CI coverage
    // job); runtime-skips when no DATABASE_URL is set (NOT `#[ignore]`, so the
    // coverage instrument sees the gate path). Mirrors the in-`src` DB-test
    // pattern. Relocated from backend/tests/promotion_rules_gate_tests.rs (an
    // integration target that did not count toward `--lib` coverage).
    // -----------------------------------------------------------------------
    mod gate_db {
        use super::*;
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::api::SharedState;
        use sqlx::PgPool;
        use std::sync::Arc;

        async fn make_repo_key(pool: &PgPool, tag: &str, storage_path: &std::path::Path) -> String {
            let id = Uuid::new_v4();
            let key = format!("pr1940-{}-{}", tag, &id.to_string()[..8]);
            std::fs::create_dir_all(storage_path).expect("create storage dir");
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
                 VALUES ($1, $2, $2, $3, 'local', 'generic'::repository_format, false)",
            )
            .bind(id)
            .bind(&key)
            .bind(&*storage_path.to_string_lossy())
            .execute(pool)
            .await
            .expect("insert repo");
            key
        }

        async fn repo_id_for_key(pool: &PgPool, key: &str) -> Uuid {
            let (id,): (Uuid,) = sqlx::query_as("SELECT id FROM repositories WHERE key = $1")
                .bind(key)
                .fetch_one(pool)
                .await
                .expect("repo id");
            id
        }

        async fn make_admin(pool: &PgPool, tag: &str) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
                 VALUES ($1, $2, $3, 'x', 'local', true, true)",
            )
            .bind(id)
            .bind(format!("pr1940-{}-{}", tag, &id.to_string()[..8]))
            .bind(format!("pr1940-{}-{}@test.local", tag, &id.to_string()[..8]))
            .execute(pool)
            .await
            .expect("insert user");
            // Grant a global (NULL-scoped) admin role assignment, mirroring the
            // genuine super-admin seeded by migration 002, so this approver
            // satisfies the promotion tenant-ownership gate for every repo.
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id) \
                 SELECT $1, r.id FROM roles r WHERE r.name = 'admin'",
            )
            .bind(id)
            .execute(pool)
            .await
            .expect("grant global admin role");
            id
        }

        /// A second principal that is the REQUESTER of an approval. Distinct from
        /// the approver so the separation-of-duties gate is satisfied in the
        /// rule-gate tests (which predate SoD). Holds no grants; only needs to
        /// exist as the `requested_by` identity.
        async fn make_requester(pool: &PgPool, tag: &str) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
                 VALUES ($1, $2, $3, 'x', 'local', false, true)",
            )
            .bind(id)
            .bind(format!("pr1940-req-{}-{}", tag, &id.to_string()[..8]))
            .bind(format!("pr1940-req-{}-{}@test.local", tag, &id.to_string()[..8]))
            .execute(pool)
            .await
            .expect("insert requester");
            id
        }

        /// Admin-capable but tenant-scoped principal: `is_admin` is true but it
        /// holds NO global NULL-scoped assignment, only the per-repo grants added
        /// via `grant_repo`. Models a tenant admin (e.g. corp) for the
        /// cross-tenant approval test.
        async fn make_tenant_admin(pool: &PgPool, tag: &str) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
                 VALUES ($1, $2, $3, 'x', 'local', true, true)",
            )
            .bind(id)
            .bind(format!("pr1940-tadm-{}-{}", tag, &id.to_string()[..8]))
            .bind(format!("pr1940-tadm-{}-{}@test.local", tag, &id.to_string()[..8]))
            .execute(pool)
            .await
            .expect("insert tenant admin");
            id
        }

        async fn grant_repo(pool: &PgPool, user: Uuid, repo: Uuid) {
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id, repository_id) \
                 SELECT $1, r.id, $2 FROM roles r WHERE r.name = 'developer' \
                 ON CONFLICT (user_id, role_id, repository_id) DO NOTHING",
            )
            .bind(user)
            .bind(repo)
            .execute(pool)
            .await
            .expect("grant per-repo developer role");
        }

        fn admin_ext(user_id: Uuid) -> AuthExtension {
            AuthExtension {
                user_id,
                username: "pr1940-admin".to_string(),
                email: "pr1940-admin@test.local".to_string(),
                is_admin: true,
                is_api_token: false,
                is_service_account: false,
                scopes: None,
                allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
                iat_ms: None,
            }
        }

        async fn storage_for(
            state: &SharedState,
            pool: &PgPool,
            repo_id: Uuid,
        ) -> Arc<dyn crate::storage::StorageBackend> {
            let repo = RepositoryService::new(pool.clone())
                .get_by_id(repo_id)
                .await
                .expect("get_by_id");
            state
                .storage_for_repo(&repo.storage_location())
                .expect("storage_for_repo")
        }

        async fn make_artifact(
            pool: &PgPool,
            repo_id: Uuid,
            storage: &Arc<dyn crate::storage::StorageBackend>,
            name: &str,
        ) -> Uuid {
            let id = Uuid::new_v4();
            let path = format!("{}/{}", name, id);
            let bytes = bytes::Bytes::from_static(b"pr1940-artifact-content");
            let checksum = {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(&bytes);
                format!("{:x}", h.finalize())
            };
            storage.put(&path, bytes).await.expect("write storage");
            sqlx::query(
                r#"
                INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes,
                                       checksum_sha256, content_type, storage_key, is_deleted)
                VALUES ($1, $2, $3, $4, '1.0.0', 23, $5, 'application/octet-stream', $4, false)
                "#,
            )
            .bind(id)
            .bind(repo_id)
            .bind(name)
            .bind(&path)
            .bind(&checksum)
            .execute(pool)
            .await
            .expect("insert artifact");
            id
        }

        /// Like [`make_artifact`], but stamps an explicit `origin` on the row
        /// — the shape a proxied, mirrored or migrated artifact has once it
        /// sits in a hosted staging repository. The migration-227 fill
        /// trigger keeps a supplied origin and derives only when the column
        /// is NULL. Returns `(artifact_id, path)`.
        async fn make_artifact_with_origin(
            pool: &PgPool,
            repo_id: Uuid,
            storage: &Arc<dyn crate::storage::StorageBackend>,
            name: &str,
            origin: &serde_json::Value,
        ) -> (Uuid, String) {
            let id = Uuid::new_v4();
            let path = format!("{}/{}", name, id);
            let bytes = bytes::Bytes::from_static(b"pr4152-artifact-content");
            let checksum = {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(&bytes);
                format!("{:x}", h.finalize())
            };
            storage.put(&path, bytes).await.expect("write storage");
            sqlx::query(
                r#"
                INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes,
                                       checksum_sha256, content_type, storage_key, is_deleted,
                                       origin)
                VALUES ($1, $2, $3, $4, '1.0.0', 23, $5, 'application/octet-stream', $4, false, $6)
                "#,
            )
            .bind(id)
            .bind(repo_id)
            .bind(name)
            .bind(&path)
            .bind(&checksum)
            .bind(origin)
            .execute(pool)
            .await
            .expect("insert artifact with origin");
            (id, path)
        }

        async fn make_rule(
            pool: &PgPool,
            source: Uuid,
            target: Uuid,
            max_cve_severity: Option<&str>,
            min_staging_hours: Option<i32>,
        ) {
            sqlx::query(
                "INSERT INTO promotion_rules (id, name, source_repo_id, target_repo_id, is_enabled, \
                 max_cve_severity, require_signature, min_staging_hours, auto_promote) \
                 VALUES ($1, $2, $3, $4, true, $5, false, $6, false)",
            )
            .bind(Uuid::new_v4())
            .bind(format!("pr1940-rule-{}", &Uuid::new_v4().to_string()[..8]))
            .bind(source)
            .bind(target)
            .bind(max_cve_severity)
            .bind(min_staging_hours)
            .execute(pool)
            .await
            .expect("insert rule");
        }

        async fn make_pending_approval(
            pool: &PgPool,
            artifact_id: Uuid,
            source: Uuid,
            target: Uuid,
            requested_by: Uuid,
        ) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
                 requested_by, status, skip_policy_check) \
                 VALUES ($1, $2, $3, $4, $5, 'pending', false)",
            )
            .bind(id)
            .bind(artifact_id)
            .bind(source)
            .bind(target)
            .bind(requested_by)
            .execute(pool)
            .await
            .expect("insert approval");
            id
        }

        async fn target_has_artifact(pool: &PgPool, target: Uuid, path_like: &str) -> bool {
            let (n,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path LIKE $2 AND is_deleted = false",
            )
            .bind(target)
            .bind(format!("%{}%", path_like))
            .fetch_one(pool)
            .await
            .expect("count");
            n > 0
        }

        async fn approval_status(pool: &PgPool, id: Uuid) -> String {
            let (s,): (String,) =
                sqlx::query_as("SELECT status FROM promotion_approvals WHERE id = $1")
                    .bind(id)
                    .fetch_one(pool)
                    .await
                    .expect("status");
            s
        }

        async fn cleanup(pool: &PgPool, repos: &[Uuid], user: Uuid) {
            for r in repos {
                let _ = sqlx::query(
                    "DELETE FROM promotion_approvals WHERE source_repo_id = $1 OR target_repo_id = $1",
                )
                .bind(r)
                .execute(pool)
                .await;
                let _ = sqlx::query(
                    "DELETE FROM promotion_history WHERE source_repo_id = $1 OR target_repo_id = $1",
                )
                .bind(r)
                .execute(pool)
                .await;
                let _ = sqlx::query(
                    "DELETE FROM promotion_rules WHERE source_repo_id = $1 OR target_repo_id = $1",
                )
                .bind(r)
                .execute(pool)
                .await;
                let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
                    .bind(r)
                    .execute(pool)
                    .await;
                let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                    .bind(r)
                    .execute(pool)
                    .await;
            }
            let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                .bind(user)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user)
                .execute(pool)
                .await;
        }

        /// Delete an auxiliary user (e.g. the requester) and any role assignments
        /// it holds. Used in addition to `cleanup` when a test creates a distinct
        /// requester or a second tenant principal.
        async fn cleanup_user(pool: &PgPool, user: Uuid) {
            let _ = sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
                .bind(user)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user)
                .execute(pool)
                .await;
        }

        /// #2443: `get_approval` must gate on the approval's source-repo
        /// visibility. A caller who cannot see the source repo gets the SAME
        /// existence-hiding 404 as a missing approval; a member gets 200.
        #[tokio::test]
        async fn test_get_approval_cross_tenant_authz_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr2443-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr2443-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s2443", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t2443", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let requester = make_requester(&pool, "2443").await;
            let member = make_requester(&pool, "2443m").await;
            let outsider = make_requester(&pool, "2443o").await;
            grant_repo(&pool, member, src).await;
            let state = tdh::build_state(pool.clone(), sdir.to_string_lossy().as_ref());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "pkg2443").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let denied = get_approval(
                State(state.clone()),
                Extension(tdh::make_auth(outsider, "o2443")),
                Path(approval),
            )
            .await;
            assert!(
                matches!(denied, Err(AppError::NotFound(_))),
                "non-member of source repo must 404: {denied:?}"
            );

            let seen = get_approval(
                State(state),
                Extension(tdh::make_auth(member, "m2443")),
                Path(approval),
            )
            .await;
            assert!(
                seen.is_ok(),
                "member of source repo must see approval: {seen:?}"
            );

            cleanup(&pool, &[src, tgt], requester).await;
            cleanup_user(&pool, member).await;
            cleanup_user(&pool, outsider).await;
        }

        /// #3812: `internal` is a READ tier and never satisfies a mutation.
        /// Filing an approval request writes a `promotion_approvals` row, so a
        /// signed-in caller with NO grant on an internal source gets the same
        /// existence-hiding 404 as for a private one -- and nothing is written --
        /// while a `reader` member of the source can file it.
        #[tokio::test]
        async fn test_request_approval_internal_source_requires_grant_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr3812-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr3812-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s3812", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t3812", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            sqlx::query("UPDATE repositories SET visibility = 'internal' WHERE id = $1")
                .bind(src)
                .execute(&pool)
                .await
                .expect("make source internal");
            // GHSA-gj2p-hv3v-g2cr: a requester must be able to see the target
            // too. An internal target is seen by both callers, so the source
            // rule alone tells them apart.
            sqlx::query("UPDATE repositories SET visibility = 'internal' WHERE id = $1")
                .bind(tgt)
                .execute(&pool)
                .await
                .expect("make target internal");
            let outsider = make_requester(&pool, "3812o").await;
            let reader = make_requester(&pool, "3812r").await;
            sqlx::query(
                "INSERT INTO role_assignments (user_id, role_id, repository_id) \
                 SELECT $1, r.id, $2 FROM roles r WHERE r.name = 'reader'",
            )
            .bind(reader)
            .bind(src)
            .execute(&pool)
            .await
            .expect("grant per-repo reader role");
            let state = tdh::build_state(pool.clone(), sdir.to_string_lossy().as_ref());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "pkg3812").await;
            let req = || ApprovalRequest {
                source_repository: src_key.clone(),
                target_repository: tgt_key.clone(),
                artifact_id: artifact,
                skip_policy_check: false,
                notes: Some("pr3812".to_string()),
            };
            async fn pending(pool: &PgPool, src: Uuid) -> i64 {
                let (n,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1",
                )
                .bind(src)
                .fetch_one(pool)
                .await
                .expect("count approvals");
                n
            }

            // The internal read baseline admits the outsider to READ the
            // source, but not to file a request against it.
            let denied = request_approval(
                State(state.clone()),
                Extension(tdh::make_auth(outsider, "o3812")),
                Json(req()),
            )
            .await;
            let after_denied = pending(&pool, src).await;

            let filed = request_approval(
                State(state),
                Extension(tdh::make_auth(reader, "r3812")),
                Json(req()),
            )
            .await;
            let after_filed = pending(&pool, src).await;

            // Clean up before asserting so a failure does not leak rows.
            cleanup(&pool, &[src, tgt], outsider).await;
            cleanup_user(&pool, reader).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(
                matches!(denied, Err(AppError::NotFound(_))),
                "no-grant caller on an internal source must 404: {denied:?}"
            );
            assert_eq!(after_denied, 0, "a refused request wrote a row");
            match filed {
                Ok((status, _)) => assert_eq!(status, axum::http::StatusCode::CREATED),
                Err(e) => panic!("reader member of the internal source must file: {e:?}"),
            }
            assert_eq!(after_filed, 1);
        }

        /// #3812 (N2): a PUBLIC source keeps its long-standing behaviour -- any
        /// signed-in caller that passes the visibility gate may file a request,
        /// with no grant. Pins the `allows_anonymous_read` early return in
        /// `require_source_grant_for_request`.
        #[tokio::test]
        async fn test_request_approval_public_source_needs_no_grant_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr3812p-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr3812p-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s3812p", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t3812p", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            sqlx::query("UPDATE repositories SET visibility = 'public' WHERE id = $1")
                .bind(src)
                .execute(&pool)
                .await
                .expect("make source public");
            // GHSA-gj2p-hv3v-g2cr: a requester must be able to see the target
            // too; an internal one is seen by any signed-in caller, with no
            // grant.
            sqlx::query("UPDATE repositories SET visibility = 'internal' WHERE id = $1")
                .bind(tgt)
                .execute(&pool)
                .await
                .expect("make target internal");
            let outsider = make_requester(&pool, "3812po").await;
            let state = tdh::build_state(pool.clone(), sdir.to_string_lossy().as_ref());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "pkg3812p").await;

            let filed = request_approval(
                State(state),
                Extension(tdh::make_auth(outsider, "po3812")),
                Json(ApprovalRequest {
                    source_repository: src_key.clone(),
                    target_repository: tgt_key.clone(),
                    artifact_id: artifact,
                    skip_policy_check: false,
                    notes: Some("pr3812p".to_string()),
                }),
            )
            .await;
            let (n,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM promotion_approvals WHERE source_repo_id = $1",
            )
            .bind(src)
            .fetch_one(&pool)
            .await
            .expect("count approvals");

            cleanup(&pool, &[src, tgt], outsider).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(
                matches!(filed, Ok((status, _)) if status == axum::http::StatusCode::CREATED),
                "public source, no grant: the request must be filed: {filed:?}"
            );
            assert_eq!(n, 1);
        }

        /// #4238: WHO requested and reviewed an approval is shown only to an
        /// administrator of its source repository. A member who can read the
        /// approval still gets the ids, as before, but not the usernames — on
        /// a public source repository that member is any signed-in user.
        #[tokio::test]
        async fn test_approval_actor_names_need_source_repo_admin_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4238-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4238-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s4238", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t4238", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let requester = make_requester(&pool, "4238").await;
            let member = make_requester(&pool, "4238m").await;
            let owner = make_requester(&pool, "4238a").await;
            grant_repo(&pool, member, src).await;
            grant_repo(&pool, owner, src).await;
            tdh::grant_repo_admin(&pool, src, owner).await;
            let state = tdh::build_state(pool.clone(), sdir.to_string_lossy().as_ref());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "pkg4238").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let as_member = get_approval(
                State(state.clone()),
                Extension(tdh::make_auth(member, "m4238")),
                Path(approval),
            )
            .await
            .expect("a member of the source repo may read the approval")
            .0;
            assert_eq!(as_member.requested_by, requester, "the id is still shown");
            assert!(
                as_member.requested_by_username.is_none(),
                "a non-admin member must not be shown usernames"
            );

            let as_owner = get_approval(
                State(state.clone()),
                Extension(tdh::make_auth(owner, "a4238")),
                Path(approval),
            )
            .await
            .expect("a source repo admin may read the approval")
            .0;
            assert!(
                as_owner.requested_by_username.is_some(),
                "a source repo admin is shown who requested it"
            );

            // The filtered listing applies the same rule.
            let listed = list_pending_approvals(
                State(state),
                Extension(tdh::make_auth(member, "m4238")),
                Query(PendingQuery {
                    page: None,
                    per_page: None,
                    source_repository: Some(src_key.clone()),
                }),
            )
            .await
            .expect("a member may list the source repo's pending approvals")
            .0;
            assert!(listed
                .items
                .iter()
                .all(|a| a.requested_by_username.is_none()));

            cleanup(&pool, &[src, tgt], requester).await;
            cleanup_user(&pool, member).await;
            cleanup_user(&pool, owner).await;
        }

        /// A reader of the source repository who cannot read the target gets
        /// the approval without the target's key and without the policy result
        /// evaluated for it, on all three read routes. A member of both
        /// repositories and an administrator still get them.
        #[tokio::test]
        async fn test_approval_reads_mask_unreadable_target_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("apmask-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("apmask-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s-apmask", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t-apmask", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let requester = make_requester(&pool, "apmask").await;
            let source_reader = make_requester(&pool, "apmasks").await;
            let both_reader = make_requester(&pool, "apmaskb").await;
            grant_repo(&pool, source_reader, src).await;
            grant_repo(&pool, both_reader, src).await;
            grant_repo(&pool, both_reader, tgt).await;
            let state = tdh::build_state(pool.clone(), sdir.to_string_lossy().as_ref());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "apmask").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            sqlx::query("UPDATE promotion_approvals SET policy_result = $1 WHERE id = $2")
                .bind(serde_json::json!({ "passed": true }))
                .bind(approval)
                .execute(&pool)
                .await
                .expect("store policy result");

            let mut seen = Vec::new();
            for (caller, auth, reads_target) in [
                (
                    "source reader",
                    tdh::make_auth(source_reader, "apmasks"),
                    false,
                ),
                (
                    "reader of both",
                    tdh::make_auth(both_reader, "apmaskb"),
                    true,
                ),
                ("admin", tdh::admin_auth(requester, "apmask"), true),
            ] {
                let one = get_approval(
                    State(state.clone()),
                    Extension(auth.clone()),
                    Path(approval),
                )
                .await
                .map(|r| vec![r.0]);
                let pending = list_pending_approvals(
                    State(state.clone()),
                    Extension(auth.clone()),
                    Query(PendingQuery {
                        page: None,
                        per_page: None,
                        source_repository: Some(src_key.clone()),
                    }),
                )
                .await
                .map(|r| r.0.items);
                let history = list_approval_history(
                    State(state.clone()),
                    Extension(auth),
                    Query(ApprovalHistoryQuery {
                        page: None,
                        per_page: None,
                        status: Some("pending".to_string()),
                        source_repository: Some(src_key.clone()),
                    }),
                )
                .await
                .map(|r| r.0.items);
                for (route, result) in [("get", one), ("pending", pending), ("history", history)] {
                    seen.push((caller, route, reads_target, result));
                }
            }
            cleanup(&pool, &[src, tgt], requester).await;
            cleanup_user(&pool, source_reader).await;
            cleanup_user(&pool, both_reader).await;

            for (caller, route, reads_target, result) in seen {
                let items = result.unwrap_or_else(|e| panic!("{caller}, {route}: {e:?}"));
                assert_eq!(items.len(), 1, "{caller}, {route}");
                let item = &items[0];
                assert_eq!(item.id, approval, "{caller}, {route}");
                assert_eq!(item.source_repository, src_key, "{caller}, {route}");
                let expected = if reads_target { tgt_key.as_str() } else { "" };
                assert_eq!(item.target_repository, expected, "{caller}, {route}");
                assert_eq!(
                    item.policy_result.is_some(),
                    reads_target,
                    "{caller}, {route}: policy result"
                );
            }
        }

        /// The history without a status lists decided requests only, in the
        /// items and in the total; `status=pending` still lists pending ones.
        #[tokio::test]
        async fn test_history_without_status_leaves_out_pending_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("aphist-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("aphist-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s-aphist", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t-aphist", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let requester = make_requester(&pool, "aphist").await;
            let state = tdh::build_state(pool.clone(), sdir.to_string_lossy().as_ref());
            let storage = storage_for(&state, &pool, src).await;
            let mut ids = Vec::new();
            for status in ["pending", "approved", "rejected"] {
                let name = format!("aphist-{status}");
                let artifact = make_artifact(&pool, src, &storage, &name).await;
                let id = make_pending_approval(&pool, artifact, src, tgt, requester).await;
                sqlx::query("UPDATE promotion_approvals SET status = $1 WHERE id = $2")
                    .bind(status)
                    .bind(id)
                    .execute(&pool)
                    .await
                    .expect("set approval status");
                ids.push(id);
            }

            let mut seen = Vec::new();
            for status in [None, Some("pending")] {
                let history = list_approval_history(
                    State(state.clone()),
                    Extension(tdh::admin_auth(requester, "aphist")),
                    Query(ApprovalHistoryQuery {
                        page: None,
                        per_page: None,
                        status: status.map(String::from),
                        source_repository: Some(src_key.clone()),
                    }),
                )
                .await
                .map(|r| {
                    let mut found: Vec<Uuid> = r.0.items.iter().map(|i| i.id).collect();
                    found.sort();
                    (found, r.0.pagination.total)
                });
                seen.push(history);
            }
            cleanup(&pool, &[src, tgt], requester).await;

            let mut decided = vec![ids[1], ids[2]];
            decided.sort();
            let pending = seen.pop().unwrap().expect("status=pending");
            let all = seen.pop().unwrap().expect("no status");
            assert_eq!(all, (decided, 2));
            assert_eq!(pending, (vec![ids[0]], 1));
        }

        /// #2443: the unfiltered pending-approvals aggregate is admin-only; a
        /// non-admin gets 403 while an admin gets 200.
        #[tokio::test]
        async fn test_list_pending_unfiltered_admin_only_db() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let user = make_requester(&pool, "2443lp").await;
            let state = tdh::build_state(pool.clone(), "/tmp");
            let denied = list_pending_approvals(
                State(state.clone()),
                Extension(tdh::make_auth(user, "lp2443")),
                Query(PendingQuery {
                    page: None,
                    per_page: None,
                    source_repository: None,
                }),
            )
            .await;
            assert!(
                matches!(denied, Err(AppError::Authorization(_))),
                "unfiltered pending list must be admin-only: {denied:?}"
            );
            let admin_ok = list_pending_approvals(
                State(state),
                Extension(tdh::admin_auth(user, "lp2443")),
                Query(PendingQuery {
                    page: None,
                    per_page: None,
                    source_repository: None,
                }),
            )
            .await;
            assert!(admin_ok.is_ok(), "admin sees the aggregate: {admin_ok:?}");
            cleanup_user(&pool, user).await;
        }

        /// The gap PR #1940 closed: approving a rule-UNMET promotion must be
        /// BLOCKED (403 Authorization), must NOT copy the artifact, and must
        /// leave the approval pending.
        #[tokio::test]
        async fn test_approval_path_blocks_rule_unmet() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-arej-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-arej-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "arej-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "arej-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "arej").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "arej").await;
            make_rule(&pool, src, tgt, None, Some(720)).await;
            // Distinct requester so the SoD gate (requester != approver) passes
            // and the rule gate is the one under test.
            let requester = make_requester(&pool, "arej").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            match res {
                Err(AppError::Authorization(msg)) => assert!(
                    msg.contains("promotion rule"),
                    "block message should cite the rule; got: {msg}"
                ),
                other => panic!(
                    "expected Authorization (403) block, got ok={:?}",
                    other.is_ok()
                ),
            }
            assert!(
                !target_has_artifact(&pool, tgt, "arej").await,
                "a rule-blocked approval must NOT copy the artifact"
            );
            assert_eq!(
                approval_status(&pool, approval).await,
                "pending",
                "a blocked approval must remain pending"
            );

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;
        }

        /// A rule-MET approval still executes: the artifact lands in the target
        /// and the approval is marked approved.
        #[tokio::test]
        async fn test_approval_path_allows_rule_met() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-aok-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-aok-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "aok-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "aok-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            sqlx::query("UPDATE repositories SET format = 'npm' WHERE id IN ($1, $2)")
                .bind(src)
                .bind(tgt)
                .execute(&pool)
                .await
                .expect("use npm repositories for the catalog check");
            let user = make_admin(&pool, "aok").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "aok").await;
            sqlx::query(
                r#"INSERT INTO packages (repository_id, name, version, size_bytes, description, metadata)
                   SELECT repository_id, name, version, size_bytes, 'approved package', '{"format":"npm"}'
                   FROM artifacts WHERE id = $1"#,
            )
            .bind(artifact)
            .execute(&pool)
            .await
            .expect("seed source catalog");
            make_rule(&pool, src, tgt, None, Some(0)).await;
            let requester = make_requester(&pool, "aok").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: Some("ok".to_string()),
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(res.is_ok(), "a rule-met approval must execute");
            assert!(
                target_has_artifact(&pool, tgt, "aok").await,
                "a rule-met approval must copy the artifact"
            );
            assert_eq!(approval_status(&pool, approval).await, "approved");

            let catalog: (String, String, String) = sqlx::query_as(
                "SELECT pv.version, p.description, p.metadata->>'format' \
                 FROM packages p JOIN package_versions pv ON pv.package_id = p.id \
                 WHERE p.repository_id = $1 AND p.name = 'aok'",
            )
            .bind(tgt)
            .fetch_one(&pool)
            .await
            .expect("approved copy must appear in the target catalog");
            assert_eq!(
                catalog,
                ("1.0.0".into(), "approved package".into(), "npm".into())
            );

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;
        }

        /// #4152: the approval-execute copy is a third promote path and must
        /// carry the SOURCE artifact's origin verbatim. Without it the
        /// migration-227 fill trigger derives `{"kind":"hosted"}` for the
        /// TARGET repository, so approving a proxied/mirrored artifact into a
        /// release repo launders it into a hosted upload and the upstream that
        /// supplied the bytes disappears from the catalogue.
        #[tokio::test]
        async fn test_approval_execute_carries_source_proxy_origin_4152() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4152-as-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4152-at-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "ao4152-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "ao4152-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "ao4152").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;

            let proxy_origin = tdh::mint_proxy_origin(&pool).await;
            assert_eq!(
                proxy_origin["kind"], "proxy",
                "fixture must supply a non-hosted origin: {proxy_origin}"
            );
            let (artifact, path) =
                make_artifact_with_origin(&pool, src, &storage, "ao4152", &proxy_origin).await;
            let requester = make_requester(&pool, "ao4152").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            // #5153: the third promote path hands over the verdict too.
            let source_scan: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                                           completed_at, checksum_sha256) \
                 SELECT $1, $2, 'dependency', 'completed', NOW(), checksum_sha256 \
                 FROM artifacts WHERE id = $1 RETURNING id",
            )
            .bind(artifact)
            .bind(src)
            .fetch_one(&pool)
            .await
            .expect("source scan");

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(
                res.is_ok(),
                "an approval with no blocking rule must execute"
            );
            assert_eq!(approval_status(&pool, approval).await, "approved");

            assert_eq!(
                tdh::origin_at(&pool, tgt, &path).await,
                proxy_origin,
                "the approval copy must record the SOURCE artifact's origin \
                 byte-for-byte, not a fresh derivation for the target repo"
            );
            let carried: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM scan_results WHERE repository_id = $1 AND source_scan_id = $2",
            )
            .bind(tgt)
            .bind(source_scan)
            .fetch_one(&pool)
            .await
            .expect("carried scan");
            assert_eq!(
                carried, 1,
                "the approval copy must carry the source's verdict"
            );

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
        }

        /// #5153: the severity policy ran when the request was made. What it read may
        /// have changed by approval: an acknowledgement revoked in between does not
        /// keep passing, unless the reviewer overrides.
        #[tokio::test]
        async fn test_approval_rereads_the_policy_5153() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153p-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153p-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "p5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "p5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "p5153").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let (artifact, _path) = make_artifact_with_origin(
                &pool,
                src,
                &storage,
                "p5153",
                &tdh::mint_proxy_origin(&pool).await,
            )
            .await;
            let scan: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                     findings_count, critical_count, completed_at, checksum_sha256) \
                 SELECT $1, $2, 'dependency', 'completed', 1, 1, NOW(), checksum_sha256 \
                 FROM artifacts WHERE id = $1 RETURNING id",
            )
            .bind(artifact)
            .bind(src)
            .fetch_one(&pool)
            .await
            .expect("scan");
            sqlx::query(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id) \
                 VALUES ($1, $2, 'critical', 't', 'CVE-2031-5155')",
            )
            .bind(scan)
            .bind(artifact)
            .execute(&pool)
            .await
            .expect("finding");
            let requester = make_requester(&pool, "p5153").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let refused = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(
                matches!(refused, Err(AppError::Authorization(_))),
                "an open critical must not pass at approval"
            );
            let approved = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(approved.is_ok(), "the reviewer can override");

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;
        }

        /// #5153: approval refuses what promotion refuses, and no more. A violation
        /// graded below `high` warns at promotion, and an artifact that aged past
        /// `max_artifact_age_days` during review is one of those.
        #[tokio::test]
        async fn test_approval_allows_what_promotion_only_warns_about_5153() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr5153w-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr5153w-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "w5153-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "w5153-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "w5153").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let (artifact, _path) = make_artifact_with_origin(
                &pool,
                src,
                &storage,
                "w5153",
                &tdh::mint_proxy_origin(&pool).await,
            )
            .await;
            sqlx::query(
                "INSERT INTO scan_policies (name, repository_id, max_severity, is_enabled, \
                                            max_artifact_age_days) \
                 VALUES ($1, $2, 'medium', true, 1)",
            )
            .bind(format!("w5153-{src}"))
            .bind(src)
            .execute(&pool)
            .await
            .expect("policy");
            sqlx::query(
                "UPDATE artifacts SET created_at = NOW() - INTERVAL '3 days' WHERE id = $1",
            )
            .bind(artifact)
            .execute(&pool)
            .await
            .expect("age");
            let scan: Uuid = sqlx::query_scalar(
                "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, \
                     findings_count, medium_count, completed_at, checksum_sha256) \
                 SELECT $1, $2, 'dependency', 'completed', 1, 1, NOW(), checksum_sha256 \
                 FROM artifacts WHERE id = $1 RETURNING id",
            )
            .bind(artifact)
            .bind(src)
            .fetch_one(&pool)
            .await
            .expect("scan");
            sqlx::query(
                "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id) \
                 VALUES ($1, $2, 'medium', 't', 'CVE-2031-5157')",
            )
            .bind(scan)
            .bind(artifact)
            .execute(&pool)
            .await
            .expect("finding");
            let eval = PromotionPolicyService::new(pool.clone())
                .evaluate_artifact(artifact, src)
                .await
                .expect("evaluate");
            assert!(!eval.passed, "the rig must produce violations");
            assert_eq!(eval.action, crate::models::sbom::PolicyAction::Warn);
            assert!(eval.violations.iter().any(|v| v.rule == "max-artifact-age"));

            let requester = make_requester(&pool, "w5153").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(res.is_ok(), "a warning does not refuse an approval");

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;
        }

        /// GHSA-2f3m-rx6c-qp6f: approving a promotion of other bytes over a
        /// trashed target release is refused before the copy, so the trashed
        /// object (under the very key the copy writes) keeps its bytes and
        /// its row stays restorable.
        #[tokio::test]
        async fn approval_over_trashed_target_release_keeps_it_immutable() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("trashap-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("trashap-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "trashap-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "trashap-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "trashap").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let target_storage = storage_for(&state, &pool, tgt).await;
            let artifact = make_artifact(&pool, src, &storage, "trashap").await;
            const TRASHED: &[u8] = b"trashed-release-original-bytes";
            let key = tdh::seed_trashed_twin(&pool, tgt, &target_storage, artifact, TRASHED).await;
            let requester = make_requester(&pool, "trashap").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            let stored = tdh::stored_bytes(&target_storage, &key).await;
            let tombstones: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND is_deleted",
            )
            .bind(tgt)
            .fetch_one(&pool)
            .await
            .expect("count");

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;

            assert!(
                matches!(res, Err(AppError::Conflict(_))),
                "approval over a trashed release must be refused: {:?}",
                res.map(|_| ())
            );
            assert_eq!(&stored[..], TRASHED, "the trashed object is untouched");
            assert_eq!(tombstones, 1, "the tombstone stays restorable");
        }

        /// GHSA-wprr-wrrq-4m66: approving a promotion of other bytes for a
        /// release file the target PyPI repository holds under another version
        /// directory is refused, and the request stays pending.
        #[tokio::test]
        async fn approval_refuses_another_copy_of_a_stored_pypi_file_7406() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("wprr-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("wprr-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "wprr-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "wprr-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            sqlx::query("UPDATE repositories SET format = 'pypi' WHERE id = ANY($1)")
                .bind(vec![src, tgt])
                .execute(&pool)
                .await
                .expect("pypi repositories");
            let user = make_admin(&pool, "wprr").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let target_storage = storage_for(&state, &pool, tgt).await;
            let staged = make_artifact(&pool, src, &storage, "proj").await;
            let released = make_artifact(&pool, tgt, &target_storage, "proj").await;
            for (id, path, checksum) in [
                (staged, "proj/6.0.0/proj-6.0.tar.gz", None),
                (released, "proj/6.0/proj-6.0.tar.gz", Some("a".repeat(64))),
            ] {
                sqlx::query(
                    "UPDATE artifacts SET path = $2, \
                            checksum_sha256 = COALESCE($3, checksum_sha256) WHERE id = $1",
                )
                .bind(id)
                .bind(path)
                .bind(checksum)
                .execute(&pool)
                .await
                .expect("name the release file");
            }
            let requester = make_requester(&pool, "wprr").await;
            let approval = make_pending_approval(&pool, staged, src, tgt, requester).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            let rows: i64 =
                sqlx::query_scalar("SELECT count(*) FROM artifacts WHERE repository_id = $1")
                    .bind(tgt)
                    .fetch_one(&pool)
                    .await
                    .expect("count");
            let status: String =
                sqlx::query_scalar("SELECT status FROM promotion_approvals WHERE id = $1")
                    .bind(approval)
                    .fetch_one(&pool)
                    .await
                    .expect("status");

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;

            assert!(
                matches!(res, Err(AppError::Conflict(_))),
                "other bytes for a stored release file: {:?}",
                res.map(|_| ())
            );
            assert_eq!((rows, status.as_str()), (1, "pending"));
        }

        /// An approval whose source artifact is held is refused with the
        /// download gate's 409, and one whose source was rejected with its
        /// 403, even with `skip_policy_check`; nothing is copied, and the
        /// request stays pending for a later review.
        #[tokio::test]
        async fn test_approve_refuses_a_held_source() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-aheld-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-aheld-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "aheld-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "aheld-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "aheld").await;
            let requester = make_requester(&pool, "aheld").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let mut failures = Vec::new();
            for (name, status, expect_403) in
                [("aheld", "quarantined", false), ("arej", "rejected", true)]
            {
                let artifact = make_artifact(&pool, src, &storage, name).await;
                sqlx::query(
                    "UPDATE artifacts SET quarantine_status = $2, \
                     quarantine_until = NOW() + INTERVAL '1 day' WHERE id = $1",
                )
                .bind(artifact)
                .bind(status)
                .execute(&pool)
                .await
                .expect("hold the artifact");
                let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

                let res = approve_promotion(
                    State(state.clone()),
                    Extension(admin_ext(reviewer)),
                    Path(approval),
                    Json(ReviewRequest {
                        notes: None,
                        skip_policy_check: true,
                        expected_checksum_sha256: None,
                    }),
                )
                .await;
                let promoted = target_has_artifact(&pool, tgt, name).await;
                let review = approval_status(&pool, approval).await;
                let refused = if expect_403 {
                    matches!(res, Err(AppError::Authorization(_)))
                } else {
                    matches!(res, Err(AppError::Conflict(_)))
                };
                if !refused {
                    failures.push(format!(
                        "a {status} source answers the download gate's {}, got {:?}",
                        if expect_403 { 403 } else { 409 },
                        res.map(|r| r.0.status)
                    ));
                }
                if promoted {
                    failures.push(format!("a {status} source reached the target"));
                }
                if review != "pending" {
                    failures.push(format!(
                        "a refused approve leaves the request pending, a {status} one left {review:?}"
                    ));
                }
                let mut audited = false;
                for _ in 0..100 {
                    if tdh::audit_row(&pool, artifact, "PROMOTION_REFUSED")
                        .await
                        .is_some()
                    {
                        audited = true;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                if !audited {
                    failures.push(format!("a {status} source's refusal is not audited"));
                }
            }

            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// Write `content` over `artifact`'s object and row in place, as a
        /// re-upload to the same path does: the row keeps its id and gets new
        /// bytes. Returns the new sha256.
        async fn overwrite_artifact_bytes(
            pool: &PgPool,
            storage: &Arc<dyn crate::storage::StorageBackend>,
            artifact: Uuid,
            content: &'static [u8],
        ) -> String {
            let checksum = {
                use sha2::{Digest, Sha256};
                format!("{:x}", Sha256::digest(content))
            };
            let (key,): (String,) =
                sqlx::query_as("SELECT storage_key FROM artifacts WHERE id = $1")
                    .bind(artifact)
                    .fetch_one(pool)
                    .await
                    .expect("storage key");
            storage
                .put(&key, bytes::Bytes::from_static(content))
                .await
                .expect("overwrite object");
            sqlx::query(
                "UPDATE artifacts SET checksum_sha256 = $2, size_bytes = $3, updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(artifact)
            .bind(&checksum)
            .bind(content.len() as i64)
            .execute(pool)
            .await
            .expect("overwrite row");
            checksum
        }

        /// The sha256 of every live row in `repo`.
        async fn checksums_in(pool: &PgPool, repo: Uuid) -> Vec<String> {
            sqlx::query_scalar(
                "SELECT checksum_sha256 FROM artifacts WHERE repository_id = $1 \
                 AND is_deleted = false ORDER BY path",
            )
            .bind(repo)
            .fetch_all(pool)
            .await
            .expect("target checksums")
        }

        /// A request is for the bytes it was filed for. Bytes written over the
        /// artifact afterwards (same id, same path) are not what the reviewer
        /// approves: the approve answers 409, nothing reaches the target, and
        /// the request stays pending.
        #[tokio::test]
        async fn test_approve_refuses_bytes_written_after_the_request() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-aswap-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-aswap-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "aswap-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "aswap-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "aswap").await;
            let requester = make_requester(&pool, "aswap").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "aswap").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            let written =
                overwrite_artifact_bytes(&pool, &storage, artifact, b"bytes written after review")
                    .await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            let promoted = checksums_in(&pool, tgt).await;
            let review = approval_status(&pool, approval).await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            match &res {
                Err(AppError::Conflict(msg)) if msg.contains(short_digest(&written)) => {}
                other => failures.push(format!(
                    "approving a request whose artifact was overwritten answers 409 naming \
                     the current bytes, got {:?}",
                    other
                        .as_ref()
                        .map(|r| r.0.status.clone())
                        .map_err(|e| e.to_string())
                )),
            }
            if !promoted.is_empty() {
                failures.push(format!(
                    "nothing may reach the target, found {promoted:?} (overwritten: {written})"
                ));
            }
            if review != "pending" {
                failures.push(format!("the request stays pending, it is {review:?}"));
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// The approval is bound to the bytes the reviewer inspected, not only
        /// to the ones the request recorded. The pending listing returns the
        /// request's checksum; an approve that names other bytes than the
        /// request is for answers 409 and leaves it pending (bytes restored
        /// after the review started are not approved in place of the ones
        /// reviewed), and an approve naming the listed checksum promotes.
        #[tokio::test]
        async fn test_approve_binds_the_reviewed_checksum() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-arev-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-arev-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "arev-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "arev-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "arev").await;
            let requester = make_requester(&pool, "arev").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "arev").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            let current: String =
                sqlx::query_scalar("SELECT checksum_sha256 FROM artifacts WHERE id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("source checksum");

            let listing = list_pending_approvals(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Query(PendingQuery {
                    page: None,
                    per_page: Some(100),
                    source_repository: Some(src_key.clone()),
                }),
            )
            .await
            .map(|r| {
                r.0.items
                    .into_iter()
                    .find(|i| i.id == approval)
                    .and_then(|i| i.artifact_checksum_sha256)
            });
            let other = "f".repeat(64);
            let approve = |expected: String| {
                approve_promotion(
                    State(state.clone()),
                    Extension(admin_ext(reviewer)),
                    Path(approval),
                    Json(ReviewRequest {
                        notes: None,
                        skip_policy_check: true,
                        expected_checksum_sha256: Some(expected),
                    }),
                )
            };
            let refused = approve(other.clone()).await;
            let after_refusal = approval_status(&pool, approval).await;
            let listed = listing.as_ref().ok().cloned().flatten();
            let approved = approve(format!(
                "sha256:{}",
                listed.clone().unwrap_or_default().trim()
            ))
            .await;
            let promoted = checksums_in(&pool, tgt).await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if listed.as_deref().map(str::trim) != Some(current.trim()) {
                failures.push(format!(
                    "the pending listing returns the request's checksum {current}, got {listing:?}"
                ));
            }
            match &refused {
                Err(AppError::Conflict(msg))
                    if msg.contains("you reviewed") && msg.contains(&other[..12]) => {}
                other => failures.push(format!(
                    "an approve naming other bytes answers 409, got {:?}",
                    other
                        .as_ref()
                        .map(|r| r.0.status.clone())
                        .map_err(|e| e.to_string())
                )),
            }
            if after_refusal != "pending" {
                failures.push(format!(
                    "the refused request stays pending, it is {after_refusal:?}"
                ));
            }
            if approved.as_ref().map(|r| r.0.status.as_str()).ok() != Some("approved") {
                failures.push(format!(
                    "an approve naming the listed checksum promotes, got {:?}",
                    approved.map(|r| r.0.status).map_err(|e| e.to_string())
                ));
            }
            if promoted.iter().map(|c| c.trim()).collect::<Vec<_>>() != vec![current.trim()] {
                failures.push(format!(
                    "the reviewed bytes reach the target, found {promoted:?}"
                ));
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// The approve path re-reads the source where the copy is recorded: a
        /// source trashed after the copy and before the commit (here, by a
        /// trigger on this request's claim, inside the approve's transaction)
        /// answers 409, the request stays pending and unconsumed, the target
        /// gets no row, and the copied object is journalled for collection.
        #[tokio::test]
        async fn test_approve_refuses_a_source_trashed_during_the_copy() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-atrash-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-atrash-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "atrash-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "atrash-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "atrash").await;
            let requester = make_requester(&pool, "atrash").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let target_storage = storage_for(&state, &pool, tgt).await;
            let artifact = make_artifact(&pool, src, &storage, "atrash").await;
            let path: String = sqlx::query_scalar("SELECT path FROM artifacts WHERE id = $1")
                .bind(artifact)
                .fetch_one(&pool)
                .await
                .expect("source path");
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            let tag = approval.simple();
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE FUNCTION ak_test_trash_{tag}() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN UPDATE artifacts SET is_deleted = true WHERE id = '{artifact}'; \
                 RETURN NEW; END $$"
            )))
            .execute(&pool)
            .await
            .expect("trigger function");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TRIGGER ak_test_trash_{tag} AFTER UPDATE ON promotion_approvals \
                 FOR EACH ROW WHEN (NEW.id = '{approval}' AND NEW.consumed_at IS NOT NULL) \
                 EXECUTE FUNCTION ak_test_trash_{tag}()"
            )))
            .execute(&pool)
            .await
            .expect("trigger");

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP TRIGGER IF EXISTS ak_test_trash_{tag} ON promotion_approvals"
            )))
            .execute(&pool)
            .await;
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP FUNCTION IF EXISTS ak_test_trash_{tag}()"
            )))
            .execute(&pool)
            .await;
            let (review, unspent): (String, bool) = sqlx::query_as(
                "SELECT status, consumed_at IS NULL FROM promotion_approvals WHERE id = $1",
            )
            .bind(approval)
            .fetch_one(&pool)
            .await
            .expect("approval row");
            let promoted = checksums_in(&pool, tgt).await;
            let object_left = target_storage.exists(&path).await.unwrap_or(false);
            let (journalled,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM oci_gc_candidates \
                 WHERE storage_key = $1 AND source_repository_id = $2",
            )
            .bind(&path)
            .bind(tgt)
            .fetch_one(&pool)
            .await
            .expect("gc candidates");
            let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
                .bind(tgt)
                .execute(&pool)
                .await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            match &res {
                Err(AppError::Conflict(msg)) if msg.contains("deleted") => {}
                other => failures.push(format!(
                    "a source trashed during the copy answers 409, got {:?}",
                    other
                        .as_ref()
                        .map(|r| r.0.status.clone())
                        .map_err(|e| e.to_string())
                )),
            }
            if review != "pending" || !unspent {
                failures.push(format!(
                    "the request stays pending and unconsumed, it is {review:?} (unspent {unspent})"
                ));
            }
            if !promoted.is_empty() {
                failures.push(format!("nothing may reach the target, found {promoted:?}"));
            }
            if object_left && journalled == 0 {
                failures.push("the copied object is orphaned in the target storage".into());
            }
            if !object_left && journalled == 0 {
                failures
                    .push("the copy did not happen, so the test did not reach the commit".into());
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// A request filed before requests recorded their bytes (no checksum)
        /// cannot be approved: nothing says which bytes its reviewer saw.
        #[tokio::test]
        async fn test_approve_refuses_a_request_with_no_recorded_bytes() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-anull-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-anull-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "anull-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "anull-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "anull").await;
            let requester = make_requester(&pool, "anull").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "anull").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            sqlx::query(
                "UPDATE promotion_approvals SET artifact_checksum_sha256 = NULL WHERE id = $1",
            )
            .bind(approval)
            .execute(&pool)
            .await
            .expect("a request from before the column");

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            let promoted = checksums_in(&pool, tgt).await;
            let review = approval_status(&pool, approval).await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(
                matches!(res, Err(AppError::Conflict(_))),
                "a request with no recorded bytes answers 409"
            );
            assert!(
                promoted.is_empty(),
                "nothing reaches the target: {promoted:?}"
            );
            assert_eq!(review, "pending");
        }

        /// The whole review cycle across an overwrite: a request filed for B1,
        /// B2 written over the artifact, a second request filed for B2 (the
        /// pending one for B1 does not stand in its way). The B1 request
        /// cannot be approved; the B2 one can, and promotes B2.
        #[tokio::test]
        async fn test_a_new_request_covers_bytes_written_after_the_first() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-arereq-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-arereq-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "arereq-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "arereq-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "arereq").await;
            let requester = make_admin(&pool, "arereq-r").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "arereq").await;
            let file = |state: SharedState| {
                request_approval(
                    State(state),
                    Extension(admin_ext(requester)),
                    Json(ApprovalRequest {
                        source_repository: src_key.clone(),
                        target_repository: tgt_key.clone(),
                        artifact_id: artifact,
                        skip_policy_check: true,
                        notes: None,
                    }),
                )
            };
            let approve = |state: SharedState, id: Uuid| {
                approve_promotion(
                    State(state),
                    Extension(admin_ext(reviewer)),
                    Path(id),
                    Json(ReviewRequest {
                        notes: None,
                        skip_policy_check: true,
                        expected_checksum_sha256: None,
                    }),
                )
            };

            let first = file(state.clone()).await.map(|(_, r)| r.0.id);
            let written =
                overwrite_artifact_bytes(&pool, &storage, artifact, b"bytes of the second request")
                    .await;
            let second = file(state.clone()).await.map(|(_, r)| r.0.id);
            let stale = match &first {
                Ok(id) => Some(approve(state.clone(), *id).await),
                Err(_) => None,
            };
            let current = match &second {
                Ok(id) => Some(approve(state.clone(), *id).await),
                Err(_) => None,
            };
            let promoted = checksums_in(&pool, tgt).await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if let Err(e) = &first {
                failures.push(format!("the first request is filed, got {e}"));
            }
            if let Err(e) = &second {
                failures.push(format!(
                    "a request for the overwritten bytes is filed despite the pending one \
                     for the old bytes, got {e}"
                ));
            }
            if !matches!(stale, None | Some(Err(AppError::Conflict(_)))) {
                failures.push("the request for the old bytes cannot be approved".to_string());
            }
            if !matches!(current, None | Some(Ok(_))) {
                failures.push(format!(
                    "the request for the current bytes is approved, got {:?}",
                    current.map(|r| r.map(|r| r.0.status).map_err(|e| e.to_string()))
                ));
            }
            if second.is_ok() && promoted != vec![written.clone()] {
                failures.push(format!(
                    "the target holds the reviewed current bytes {written}, found {promoted:?}"
                ));
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// An approve that fails after it copied the bytes (here its target
        /// INSERT hits a live row at the same path) leaves no trace: the
        /// request stays pending, no promotion is recorded, and the object it
        /// wrote into the target storage is journalled for storage GC (or
        /// gone), never left orphaned.
        #[tokio::test]
        async fn test_approve_failing_after_the_copy_leaves_nothing_behind() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-afail-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-afail-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "afail-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "afail-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "afail").await;
            let requester = make_requester(&pool, "afail").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let target_storage = storage_for(&state, &pool, tgt).await;
            let artifact = make_artifact(&pool, src, &storage, "afail").await;
            let (path, checksum): (String, String) =
                sqlx::query_as("SELECT path, checksum_sha256 FROM artifacts WHERE id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("source path");
            // A live row at the target path whose object is elsewhere: the
            // approve's INSERT fails only after its copy.
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES ($1, $2, 'afail', $3, '1.0.0', 23, $4, 'application/octet-stream', $5, false)",
            )
            .bind(Uuid::new_v4())
            .bind(tgt)
            .bind(&path)
            .bind(&checksum)
            .bind(format!("elsewhere/{}", Uuid::new_v4()))
            .execute(&pool)
            .await
            .expect("conflicting row");
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            let review = approval_status(&pool, approval).await;
            let (history,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM promotion_history WHERE artifact_id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("history");
            let object_left = target_storage.exists(&path).await.unwrap_or(false);
            let (journalled,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM oci_gc_candidates \
                 WHERE storage_key = $1 AND source_repository_id = $2",
            )
            .bind(&path)
            .bind(tgt)
            .fetch_one(&pool)
            .await
            .expect("gc candidates");
            let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
                .bind(tgt)
                .execute(&pool)
                .await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if !matches!(res, Err(AppError::Conflict(_))) {
                failures.push(format!(
                    "the failed insert answers 409, got {:?}",
                    res.map(|r| r.0.status)
                ));
            }
            if review != "pending" {
                failures.push(format!("the request stays pending, it is {review:?}"));
            }
            if history != 0 {
                failures.push(format!("no promotion is recorded, found {history}"));
            }
            if object_left && journalled == 0 {
                failures.push("the copied object is orphaned in the target storage".into());
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// Poll until a backend is waiting on a lock `holder_pid` holds
        /// (`Some(its pid)`), or `finished()` says the task under test
        /// answered without waiting (`None`). Panics after 30 s, so a slow
        /// runner cannot make a race test pass by timing.
        async fn wait_for_lock_waiter(
            pool: &PgPool,
            holder_pid: i32,
            finished: impl Fn() -> bool,
        ) -> Option<i32> {
            for _ in 0..1500 {
                let waiter: Option<(i32,)> = sqlx::query_as(
                    "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) \
                     LIMIT 1",
                )
                .bind(holder_pid)
                .fetch_optional(pool)
                .await
                .expect("lock waiters");
                if let Some((pid,)) = waiter {
                    return Some(pid);
                }
                if finished() {
                    return None;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            panic!("neither a lock waiter on {holder_pid} nor an answer within 30 s");
        }

        /// A source trashed while an approve copies its bytes refuses the
        /// approval, which stays pending: the row can no longer say whether it
        /// was rejected before it went. The approve is held after its copy on
        /// the request's own row, which it claims before it reads the source again.
        #[tokio::test]
        async fn an_approve_refuses_a_source_trashed_during_the_copy() {
            let Some(pool) = crate::testing::try_pool_with(6).await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-gone-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-gone-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "gone-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "gone-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "gone").await;
            let requester = make_requester(&pool, "gone").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "gone").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let mut pause = pool.begin().await.expect("begin");
            let (pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut *pause)
                .await
                .expect("pid");
            sqlx::query("SELECT id FROM promotion_approvals WHERE id = $1 FOR UPDATE")
                .bind(approval)
                .execute(&mut *pause)
                .await
                .expect("lock the request");
            let approve = tokio::spawn(approve_promotion(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            ));
            let paused = wait_for_lock_waiter(&pool, pid, || approve.is_finished()).await;
            sqlx::query(
                "UPDATE artifacts SET quarantine_status = 'rejected', is_deleted = true \
                 WHERE id = $1",
            )
            .bind(artifact)
            .execute(&pool)
            .await
            .expect("reject and trash the source");
            pause.rollback().await.expect("release");
            let res = tokio::time::timeout(std::time::Duration::from_secs(30), approve)
                .await
                .expect("the approve finishes")
                .expect("approve task");
            let review = approval_status(&pool, approval).await;
            let copied = target_has_artifact(&pool, tgt, "gone").await;
            let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
                .bind(tgt)
                .execute(&pool)
                .await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(
                paused.is_some(),
                "precondition: the approve waited after its copy"
            );
            assert!(
                matches!(res, Err(AppError::Conflict(_))),
                "{:?}",
                res.map(|r| r.0.status)
            );
            assert_eq!(review, "pending");
            assert!(!copied, "no copy of a deleted source is recorded");
        }

        /// While storage GC holds a delete lease on the key in the target
        /// storage, neither an approve nor a promote records its copy: both
        /// answer 503 and the request stays pending. The refusals leave the
        /// lease as it was, so its owner can still drop it. Control: the same
        /// approve succeeds once that happened.
        #[tokio::test]
        async fn a_copy_is_not_recorded_while_storage_gc_deletes_its_object() {
            use crate::api::handlers::promotion::{promote_artifact, PromoteArtifactRequest};
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-lease-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-lease-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "lease-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "lease-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "lease").await;
            let requester = make_requester(&pool, "lease").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "lease").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            type Lease = (i64, Option<chrono::DateTime<chrono::Utc>>);
            let lease: Lease = sqlx::query_as(
                "INSERT INTO oci_gc_candidates \
                     (storage_key, storage_backend, storage_path, source_repository_id, leased_at) \
                 SELECT a.storage_key, r.storage_backend, r.storage_path, r.id, NOW() \
                 FROM artifacts a, repositories r WHERE a.id = $1 AND r.id = $2 \
                 RETURNING id, leased_at",
            )
            .bind(artifact)
            .bind(tgt)
            .fetch_one(&pool)
            .await
            .expect("delete lease");
            let approve = || {
                approve_promotion(
                    State(state.clone()),
                    Extension(admin_ext(reviewer)),
                    Path(approval),
                    Json(ReviewRequest {
                        notes: None,
                        skip_policy_check: true,
                        expected_checksum_sha256: None,
                    }),
                )
            };

            let approved = approve().await;
            let promoted = promote_artifact(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path((src_key.clone(), artifact)),
                Json(PromoteArtifactRequest {
                    target_repository: Some(tgt_key.clone()),
                    skip_policy_check: true,
                    notes: None,
                }),
            )
            .await;
            let review = approval_status(&pool, approval).await;
            let copied = target_has_artifact(&pool, tgt, "lease").await;
            let after: Lease =
                sqlx::query_as("SELECT id, leased_at FROM oci_gc_candidates WHERE id = $1")
                    .bind(lease.0)
                    .fetch_one(&pool)
                    .await
                    .expect("lease row");
            // As storage GC drops the row after its delete.
            sqlx::query(
                "DELETE FROM oci_gc_candidates \
                 WHERE id = $1 AND leased_at IS NOT DISTINCT FROM $2",
            )
            .bind(lease.0)
            .bind(lease.1)
            .execute(&pool)
            .await
            .expect("drop the lease");
            let later = approve().await;
            let copied_later = target_has_artifact(&pool, tgt, "lease").await;
            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(
                matches!(approved, Err(AppError::ServiceUnavailable(_))),
                "{:?}",
                approved.map(|r| r.0.status)
            );
            assert!(
                matches!(promoted, Err(AppError::ServiceUnavailable(_))),
                "{:?}",
                promoted.map(|r| r.0.promoted)
            );
            assert_eq!(review, "pending");
            assert!(!copied, "nothing is recorded under a delete lease");
            assert!(lease.1.is_some());
            assert_eq!(after, lease, "a refused promotion leaves the lease alone");
            assert!(later.is_ok(), "control: {:?}", later.err());
            assert!(copied_later, "control: the copy is recorded");
        }

        /// A promotion refused after its copy journals the copied object for
        /// storage GC. That entry is no delete lease, so promoting to a taken
        /// path answers 409 every time and never turns into a 503.
        #[tokio::test]
        async fn a_repeated_promotion_to_a_taken_path_stays_a_conflict() {
            use crate::api::handlers::promotion::{promote_artifact, PromoteArtifactRequest};
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-taken-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-taken-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "taken-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "taken-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let admin = make_admin(&pool, "taken").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "taken").await;
            let mut answers = Vec::new();
            for _ in 0..4 {
                answers.push(
                    promote_artifact(
                        State(state.clone()),
                        Extension(admin_ext(admin)),
                        Path((src_key.clone(), artifact)),
                        Json(PromoteArtifactRequest {
                            target_repository: Some(tgt_key.clone()),
                            skip_policy_check: true,
                            notes: None,
                        }),
                    )
                    .await
                    .map(|r| r.0.promoted),
                );
            }
            let leased: Vec<bool> = sqlx::query_scalar(
                "SELECT leased_at IS NOT NULL FROM oci_gc_candidates \
                 WHERE source_repository_id = $1",
            )
            .bind(tgt)
            .fetch_all(&pool)
            .await
            .expect("journal");
            let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
                .bind(tgt)
                .execute(&pool)
                .await;
            cleanup(&pool, &[src, tgt], admin).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(matches!(answers[0], Ok(true)), "{:?}", answers[0]);
            for answer in &answers[1..] {
                assert!(matches!(answer, Err(AppError::Conflict(_))), "{answer:?}");
            }
            assert!(!leased.contains(&true), "a taken path never leases");
        }

        /// Two approves of one request racing: the first is held up inside its
        /// transaction (its target INSERT waits on a conflicting uncommitted
        /// row) after it claimed the request; the second must not promote it
        /// again. Exactly one answers 200, the other 409, and one copy and
        /// one history row exist. Formal model
        /// `formal/ArtifactKeeper/Approval/ConsumeOnce.lean`, `fixed_safe`.
        /// A guard, not a regression test: before the claim the target
        /// path's unique index already refused the second row (the model's
        /// `original_double_approve` is the second copy of the bytes).
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn test_two_approves_racing_promote_once_formal() {
            let Some(pool) = crate::testing::try_pool_with(6).await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-race2-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-race2-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "race2-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "race2-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let first = make_admin(&pool, "race2-a").await;
            let second = make_admin(&pool, "race2-b").await;
            let requester = make_requester(&pool, "race2").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "race2").await;
            let (path, checksum): (String, String) =
                sqlx::query_as("SELECT path, checksum_sha256 FROM artifacts WHERE id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("source path");
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let mut blocker = pool.begin().await.expect("begin blocker");
            let (blocker_pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut *blocker)
                .await
                .expect("blocker pid");
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES ($1, $2, 'race2', $3, '1.0.0', 23, $4, 'application/octet-stream', $3, false)",
            )
            .bind(Uuid::new_v4())
            .bind(tgt)
            .bind(&path)
            .bind(&checksum)
            .execute(&mut *blocker)
            .await
            .expect("blocking row");

            let approve = |who: Uuid| {
                tokio::spawn(approve_promotion(
                    State(state.clone()),
                    Extension(admin_ext(who)),
                    Path(approval),
                    Json(ReviewRequest {
                        notes: None,
                        skip_policy_check: true,
                        expected_checksum_sha256: None,
                    }),
                ))
            };
            let a = approve(first);
            let a_pid = wait_for_lock_waiter(&pool, blocker_pid, || a.is_finished())
                .await
                .expect("the first approve never reached its target INSERT");
            let b = approve(second);
            // The second waits on the first's claim, or on the blocker, or
            // answers.
            for _ in 0..1500 {
                let (waiting,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM pg_stat_activity \
                     WHERE pid <> $1 AND ($1 = ANY(pg_blocking_pids(pid)) \
                       OR $2 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(a_pid)
                .bind(blocker_pid)
                .fetch_one(&pool)
                .await
                .expect("lock waiters");
                if waiting > 0 || b.is_finished() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            blocker.rollback().await.expect("release the blocker");

            let a = tokio::time::timeout(std::time::Duration::from_secs(30), a)
                .await
                .expect("first approve finishes")
                .expect("first approve task");
            let b = tokio::time::timeout(std::time::Duration::from_secs(30), b)
                .await
                .expect("second approve finishes")
                .expect("second approve task");
            let (copies,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 AND path = $2 \
                 AND is_deleted = false",
            )
            .bind(tgt)
            .bind(&path)
            .fetch_one(&pool)
            .await
            .expect("copies");
            let (history,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM promotion_history WHERE artifact_id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("history");
            let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
                .bind(tgt)
                .execute(&pool)
                .await;
            cleanup(&pool, &[src, tgt], first).await;
            cleanup_user(&pool, second).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let mut failures = Vec::new();
            if !a.is_ok() {
                failures.push(format!("the first approve claimed first: {:?}", a.err()));
            }
            if !matches!(b, Err(AppError::Conflict(_))) {
                failures.push(format!(
                    "the second approve answers 409, got {:?}",
                    b.map(|r| r.0.status)
                ));
            }
            if (copies, history) != (1, 1) {
                failures.push(format!(
                    "one copy and one history row, found {copies} and {history}"
                ));
            }
            assert!(failures.is_empty(), "{failures:#?}");
        }

        /// The approve/reject race: an approve that has passed its status
        /// check is held up inside its copy (here, its target INSERT waits on
        /// a conflicting uncommitted row), and a reject arrives meanwhile.
        /// The reject must not answer 200 for a request the approve then
        /// promotes anyway: the approve has claimed the request before its
        /// copy, so the reject answers 409 and the record says `approved`.
        /// Formal model `formal/ArtifactKeeper/Approval/ConsumeOnce.lean`,
        /// `original_reject_then_promote` and `fixed_safe`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn test_reject_racing_an_approve_in_flight_is_refused_formal() {
            let Some(pool) = crate::testing::try_pool_with(6).await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-race-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-race-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "race-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "race-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let approver = make_admin(&pool, "race-a").await;
            let rejecter = make_admin(&pool, "race-r").await;
            let requester = make_requester(&pool, "race").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "race").await;
            let (path, checksum): (String, String) =
                sqlx::query_as("SELECT path, checksum_sha256 FROM artifacts WHERE id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("source path");
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            // An uncommitted row at the same target path: the approve's own
            // INSERT waits on it, after the approve has checked the request.
            let mut blocker = pool.begin().await.expect("begin blocker");
            let (blocker_pid,): (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut *blocker)
                .await
                .expect("blocker pid");
            sqlx::query(
                "INSERT INTO artifacts (id, repository_id, name, path, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES ($1, $2, 'race', $3, '1.0.0', 23, $4, 'application/octet-stream', $3, false)",
            )
            .bind(Uuid::new_v4())
            .bind(tgt)
            .bind(&path)
            .bind(&checksum)
            .execute(&mut *blocker)
            .await
            .expect("blocking row");

            let review = || {
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                })
            };
            let approve = tokio::spawn(approve_promotion(
                State(state.clone()),
                Extension(admin_ext(approver)),
                Path(approval),
                review(),
            ));
            let approve_pid = wait_for_lock_waiter(&pool, blocker_pid, || approve.is_finished())
                .await
                .expect("the approve never reached its target INSERT");

            let reject = tokio::spawn(reject_promotion(
                State(state.clone()),
                Extension(admin_ext(rejecter)),
                Path(approval),
                review(),
            ));
            // The reject either answers without waiting on the approve, or
            // waits on the approve's claim; only then is the blocker released.
            let _ = wait_for_lock_waiter(&pool, approve_pid, || reject.is_finished()).await;
            blocker.rollback().await.expect("release the blocker");

            let approved = tokio::time::timeout(std::time::Duration::from_secs(30), approve)
                .await
                .expect("approve finishes")
                .expect("approve task");
            let rejected = tokio::time::timeout(std::time::Duration::from_secs(30), reject)
                .await
                .expect("reject finishes")
                .expect("reject task");
            let promoted = target_has_artifact(&pool, tgt, "race").await;
            let status = approval_status(&pool, approval).await;

            cleanup(&pool, &[src, tgt], approver).await;
            cleanup_user(&pool, rejecter).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(
                !(rejected.is_ok() && promoted),
                "the reject answered 200 and the promotion it rejected went through \
                 (record says {status:?})"
            );
            assert!(
                approved.is_ok(),
                "the approve claimed first: {:?}",
                approved.err()
            );
            assert!(
                matches!(rejected, Err(AppError::Conflict(_))),
                "the reject lost the claim and answers 409, got {:?}",
                rejected.map(|r| r.0.status)
            );
            assert!(promoted);
            assert_eq!(status, "approved");
        }

        /// #4710: approving and rejecting a request each write one audit row
        /// naming the reviewer, the request, its artifact and both repositories.
        #[tokio::test]
        async fn test_approve_and_reject_are_audited() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr4710-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr4710-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s4710", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t4710", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let reviewer = make_admin(&pool, "4710").await;
            let requester = make_requester(&pool, "4710").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let approved_artifact = make_artifact(&pool, src, &storage, "pkg4710a").await;
            let denied_artifact = make_artifact(&pool, src, &storage, "pkg4710d").await;
            let to_approve =
                make_pending_approval(&pool, approved_artifact, src, tgt, requester).await;
            let to_deny = make_pending_approval(&pool, denied_artifact, src, tgt, requester).await;
            let review = |notes: &str| {
                Json(ReviewRequest {
                    notes: Some(notes.to_string()),
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                })
            };

            let approved = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path(to_approve),
                review("ship it"),
            )
            .await;
            let denied = reject_promotion(
                State(state.clone()),
                Extension(admin_ext(reviewer)),
                Path(to_deny),
                review("not yet"),
            )
            .await;
            let granted_row =
                tdh::audit_row_eventually(&pool, to_approve, "PROMOTION_APPROVAL_GRANTED").await;
            let denied_row =
                tdh::audit_row_eventually(&pool, to_deny, "PROMOTION_APPROVAL_DENIED").await;

            cleanup(&pool, &[src, tgt], reviewer).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            assert!(approved.is_ok(), "approve must succeed: {approved:?}");
            assert!(denied.is_ok(), "reject must succeed: {denied:?}");
            assert_eq!(granted_row.user_id, Some(reviewer));
            assert_eq!(granted_row.resource_type, "promotion_approval");
            assert_eq!(
                granted_row.details["artifact_id"],
                approved_artifact.to_string()
            );
            assert_eq!(granted_row.details["source_repository"], src_key.as_str());
            assert_eq!(granted_row.details["target_repository"], tgt_key.as_str());
            assert_eq!(granted_row.details["requested_by"], requester.to_string());
            assert!(granted_row.details["promoted_artifact_id"].is_string());
            assert_eq!(denied_row.user_id, Some(reviewer));
            assert_eq!(
                denied_row.details["artifact_id"],
                denied_artifact.to_string()
            );
            assert_eq!(denied_row.details["notes"], "not yet");
        }

        /// skip_policy_check admin break-glass still works on the approval path:
        /// a rule-unmet promotion executes when the reviewer overrides.
        #[tokio::test]
        async fn test_approval_path_skip_policy_check_override() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr1940-askip-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr1940-askip-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "askip-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "askip-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "askip").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "askip").await;
            make_rule(&pool, src, tgt, None, Some(720)).await;
            let requester = make_requester(&pool, "askip").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: true,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(res.is_ok(), "skip_policy_check must bypass the rule gate");
            assert!(
                target_has_artifact(&pool, tgt, "askip").await,
                "break-glass approval must execute the promotion"
            );
            assert_eq!(approval_status(&pool, approval).await, "approved");

            cleanup(&pool, &[src, tgt], user).await;
            cleanup_user(&pool, requester).await;
        }

        // ---- separation of duties (four-eyes) on approve_promotion -----------

        /// SoD: the requester of a promotion must NOT be able to approve it.
        /// Self-approval -> 403 Authorization, no copy, approval stays pending.
        #[tokio::test]
        async fn test_approval_self_approval_blocked() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-sod-self-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-sod-self-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sod-self-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sod-self-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, "sod-self").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "sodself").await;
            // No rule, so only the SoD gate can block. Same principal requests
            // AND approves.
            let approval = make_pending_approval(&pool, artifact, src, tgt, user).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(user)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            match res {
                Err(AppError::Authorization(msg)) => assert!(
                    msg.contains("Separation of duties"),
                    "self-approval must be denied with an SoD message; got: {msg}"
                ),
                other => panic!(
                    "expected SoD Authorization (403) block, got ok={:?}",
                    other.is_ok()
                ),
            }
            assert!(
                !target_has_artifact(&pool, tgt, "sodself").await,
                "a self-approved promotion must NOT copy the artifact"
            );
            assert_eq!(
                approval_status(&pool, approval).await,
                "pending",
                "a self-approval-blocked request must remain pending"
            );

            cleanup(&pool, &[src, tgt], user).await;
        }

        /// SoD: a DISTINCT approver (different principal from the requester) may
        /// approve, and the promotion executes.
        #[tokio::test]
        async fn test_approval_distinct_approver_allowed() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-sod-ok-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-sod-ok-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "sod-ok-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "sod-ok-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let approver = make_admin(&pool, "sod-ok").await;
            let requester = make_requester(&pool, "sod-ok").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "sodok").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let mut events = state.event_bus.subscribe();
            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(approver)),
                Path(approval),
                Json(ReviewRequest {
                    notes: Some("second pair of eyes".to_string()),
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            assert!(
                res.is_ok(),
                "a distinct approver must be able to approve the promotion"
            );
            assert!(
                target_has_artifact(&pool, tgt, "sodok").await,
                "a distinct-approver promotion must copy the artifact"
            );
            assert_eq!(approval_status(&pool, approval).await, "approved");

            // #3939: the approved copy fires its one artifact.uploaded on the
            // target repository.
            let (copy_id,): (Uuid,) = sqlx::query_as(
                "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
            )
            .bind(tgt)
            .fetch_one(&pool)
            .await
            .expect("the approved copy");
            tdh::assert_one_artifact_uploaded_event(&mut events, tgt, copy_id);

            cleanup(&pool, &[src, tgt], approver).await;
            cleanup_user(&pool, requester).await;
        }

        // ---- tenant-ownership gate on approve_promotion (xtenant) ------------

        /// Cross-tenant approval: an admin-capable principal authorized only for
        /// the corp source repo approves a promotion whose target is a globex
        /// repo it does not own -> 403, no copy, approval stays pending.
        #[tokio::test]
        async fn test_approval_cross_tenant_target_blocked() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr-xta-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr-xta-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "xta-corp-s", &sdir).await;
            let tgt_key = make_repo_key(&pool, "xta-globex-t", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            // Tenant admin owns only the corp source, not the globex target.
            let corp_admin = make_tenant_admin(&pool, "xta-corp").await;
            grant_repo(&pool, corp_admin, src).await;
            // Distinct requester so SoD is not what trips first; the tenant gate is.
            let requester = make_requester(&pool, "xta").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "xta").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;

            let res = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(corp_admin)),
                Path(approval),
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                }),
            )
            .await;
            match res {
                Err(AppError::Authorization(msg)) => assert!(
                    msg.contains("tenant"),
                    "cross-tenant approval must be denied with a tenant message; got: {msg}"
                ),
                other => panic!(
                    "expected tenant Authorization (403) block, got ok={:?}",
                    other.is_ok()
                ),
            }
            assert!(
                !target_has_artifact(&pool, tgt, "xta").await,
                "a cross-tenant approval must NOT copy the artifact"
            );
            assert_eq!(
                approval_status(&pool, approval).await,
                "pending",
                "a tenant-blocked approval must remain pending"
            );

            cleanup(&pool, &[src, tgt], corp_admin).await;
            cleanup_user(&pool, requester).await;
        }

        /// #7714: an administrator without a role on the repositories sees the
        /// request in the queue, so reject answers the 403 of approve and not
        /// "not found". Nothing is decided, and a role on both lifts it.
        #[tokio::test]
        async fn test_reject_of_a_listed_request_answers_like_approve_7714() {
            let Some(pool) = tdh::try_pool().await else {
                return;
            };
            let sdir = std::env::temp_dir().join(format!("pr7714-s-{}", Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr7714-t-{}", Uuid::new_v4()));
            let src_key = make_repo_key(&pool, "s7714", &sdir).await;
            let tgt_key = make_repo_key(&pool, "t7714", &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let admin = make_tenant_admin(&pool, "7714").await;
            let requester = make_requester(&pool, "7714").await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, "pkg7714").await;
            let approval = make_pending_approval(&pool, artifact, src, tgt, requester).await;
            let review = || {
                Json(ReviewRequest {
                    notes: None,
                    skip_policy_check: false,
                    expected_checksum_sha256: None,
                })
            };
            let reject = || {
                reject_promotion(
                    State(state.clone()),
                    Extension(admin_ext(admin)),
                    Path(approval),
                    review(),
                )
            };

            let listed = list_pending_approvals(
                State(state.clone()),
                Extension(admin_ext(admin)),
                Query(PendingQuery {
                    page: None,
                    per_page: None,
                    source_repository: Some(src_key.clone()),
                }),
            )
            .await;
            let approve = approve_promotion(
                State(state.clone()),
                Extension(admin_ext(admin)),
                Path(approval),
                review(),
            )
            .await;
            let no_role = reject().await;
            grant_repo(&pool, admin, src).await;
            let source_role = reject().await;
            let status = approval_status(&pool, approval).await;
            grant_repo(&pool, admin, tgt).await;
            let both_roles = reject().await;

            cleanup(&pool, &[src, tgt], admin).await;
            cleanup_user(&pool, requester).await;
            let _ = std::fs::remove_dir_all(&sdir);
            let _ = std::fs::remove_dir_all(&tdir);

            let refusal = |what: &str, answer: Result<Json<ApprovalResponse>>| match answer {
                Err(AppError::Authorization(msg)) => msg,
                other => panic!("{what}: expected a 403, got {other:?}"),
            };
            let listed = listed.expect("the queue").0.items;
            assert!(listed.iter().any(|a| a.id == approval), "listed");
            let approve = refusal("approve", approve);
            assert!(approve.contains(&src_key), "{approve}");
            assert_eq!(refusal("reject", no_role), approve);
            let source_role = refusal("reject with a role on the source", source_role);
            assert!(source_role.contains(&tgt_key), "{source_role}");
            assert_eq!(status, "pending", "a refused reject decides nothing");
            assert!(both_roles.is_ok(), "{both_roles:?}");
        }

        // -------------------------------------------------------------------
        // require_and_consume_approval / try_consume_approval /
        // approval_counts (promotion-approval-gate-bypass).
        //
        // These exercise the new DB-backed consume gate directly: the
        // single-row `SET consumed_at` claim, its `consumed_at IS NULL` guard,
        // and the pending-vs-absent classification that builds the 409. Each
        // test runs the real SQL against Postgres; they runtime-skip without
        // DATABASE_URL (NOT `#[ignore]`, so the coverage instrument sees the
        // consume path). Shared per-test scaffolding lives in `consume_setup`
        // so the body of each test is one setup call followed by assertions.
        // -------------------------------------------------------------------

        /// Insert an `approved` + unconsumed approval row for the exact pair.
        /// Mirrors what the approve path leaves behind for a request whose
        /// promotion has NOT yet been executed via /promote.
        async fn make_approved_approval(
            pool: &PgPool,
            artifact_id: Uuid,
            source: Uuid,
            target: Uuid,
            requested_by: Uuid,
        ) -> Uuid {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO promotion_approvals (id, artifact_id, source_repo_id, target_repo_id, \
                 requested_by, status, skip_policy_check, reviewed_at, consumed_at) \
                 VALUES ($1, $2, $3, $4, $5, 'approved', false, NOW(), NULL)",
            )
            .bind(id)
            .bind(artifact_id)
            .bind(source)
            .bind(target)
            .bind(requested_by)
            .execute(pool)
            .await
            .expect("insert approved approval");
            id
        }

        /// Whether `id`'s approval row has been consumed (`consumed_at` set).
        async fn is_consumed(pool: &PgPool, id: Uuid) -> bool {
            let (consumed,): (Option<DateTime<Utc>>,) =
                sqlx::query_as("SELECT consumed_at FROM promotion_approvals WHERE id = $1")
                    .bind(id)
                    .fetch_one(pool)
                    .await
                    .expect("read consumed_at");
            consumed.is_some()
        }

        /// Per-test scaffolding for the consume-gate tests: a source + target
        /// repo, an admin principal, and a seeded artifact in the source. Keeps
        /// each test body to a single setup call plus assertions (dup-low).
        struct ConsumeSetup {
            pool: PgPool,
            src: Uuid,
            tgt: Uuid,
            user: Uuid,
            requester: Uuid,
            artifact: Uuid,
            /// The artifact's current sha256, the bytes a promotion copies.
            checksum: String,
        }

        async fn consume_setup(tag: &str) -> Option<ConsumeSetup> {
            let pool = tdh::try_pool().await?;
            let sdir = std::env::temp_dir().join(format!("pr2006-{}-s-{}", tag, Uuid::new_v4()));
            let tdir = std::env::temp_dir().join(format!("pr2006-{}-t-{}", tag, Uuid::new_v4()));
            let src_key = make_repo_key(&pool, &format!("{}-s", tag), &sdir).await;
            let tgt_key = make_repo_key(&pool, &format!("{}-t", tag), &tdir).await;
            let src = repo_id_for_key(&pool, &src_key).await;
            let tgt = repo_id_for_key(&pool, &tgt_key).await;
            let user = make_admin(&pool, tag).await;
            let requester = make_requester(&pool, tag).await;
            let state = tdh::build_state(pool.clone(), sdir.to_str().unwrap());
            let storage = storage_for(&state, &pool, src).await;
            let artifact = make_artifact(&pool, src, &storage, tag).await;
            let checksum: String =
                sqlx::query_scalar("SELECT checksum_sha256 FROM artifacts WHERE id = $1")
                    .bind(artifact)
                    .fetch_one(&pool)
                    .await
                    .expect("artifact checksum");
            Some(ConsumeSetup {
                pool,
                src,
                tgt,
                user,
                requester,
                artifact,
                checksum,
            })
        }

        async fn consume_teardown(s: &ConsumeSetup) {
            cleanup(&s.pool, &[s.src, s.tgt], s.user).await;
            cleanup_user(&s.pool, s.requester).await;
        }

        /// Allow path: an APPROVED + unconsumed row -> consume succeeds once and
        /// the row is marked consumed.
        #[tokio::test]
        async fn test_consume_allows_approved_then_marks_consumed() {
            let Some(s) = consume_setup("allow").await else {
                return;
            };
            let approval =
                make_approved_approval(&s.pool, s.artifact, s.src, s.tgt, s.requester).await;
            assert!(!is_consumed(&s.pool, approval).await, "starts unconsumed");

            let res = require_and_consume_approval(
                &mut s.pool.acquire().await.expect("conn"),
                s.artifact,
                s.src,
                s.tgt,
                &s.checksum,
            )
            .await;
            assert!(res.is_ok(), "an approved+unconsumed row must be consumable");
            assert!(
                is_consumed(&s.pool, approval).await,
                "a consumed approval must have consumed_at stamped"
            );

            consume_teardown(&s).await;
        }

        /// Reuse path: a second consume of the same (already-spent) approval is
        /// denied with a 409 — single-use enforcement.
        #[tokio::test]
        async fn test_consume_second_use_denied() {
            let Some(s) = consume_setup("reuse").await else {
                return;
            };
            let _approval =
                make_approved_approval(&s.pool, s.artifact, s.src, s.tgt, s.requester).await;

            let first = require_and_consume_approval(
                &mut s.pool.acquire().await.expect("conn"),
                s.artifact,
                s.src,
                s.tgt,
                &s.checksum,
            )
            .await;
            assert!(first.is_ok(), "first consume must succeed");

            let second = require_and_consume_approval(
                &mut s.pool.acquire().await.expect("conn"),
                s.artifact,
                s.src,
                s.tgt,
                &s.checksum,
            )
            .await;
            match second {
                Err(AppError::Conflict(msg)) => assert!(
                    msg.contains("already been used"),
                    "a spent approval is reported as used, got {msg:?}"
                ),
                other => panic!(
                    "replay of a spent approval must be a 409 Conflict, got ok={:?}",
                    other.is_ok()
                ),
            }

            consume_teardown(&s).await;
        }

        /// Pending-only path: no approved row but a pending request exists ->
        /// denied with a 409 whose message says the request is still pending.
        #[tokio::test]
        async fn test_consume_pending_only_denied_with_pending_message() {
            let Some(s) = consume_setup("pending").await else {
                return;
            };
            let _pending =
                make_pending_approval(&s.pool, s.artifact, s.src, s.tgt, s.requester).await;
            assert_eq!(
                approval_counts(&s.pool, s.artifact, s.src, s.tgt, &s.checksum)
                    .await
                    .expect("count pending")
                    .pending,
                1,
                "the seeded pending request must be counted"
            );

            let res = require_and_consume_approval(
                &mut s.pool.acquire().await.expect("conn"),
                s.artifact,
                s.src,
                s.tgt,
                &s.checksum,
            )
            .await;
            match res {
                Err(AppError::Conflict(msg)) => assert!(
                    msg.contains("pending"),
                    "a pending-only deny must mention pending; got: {msg}"
                ),
                other => panic!(
                    "a pending-only promotion must be a 409 Conflict, got ok={:?}",
                    other.is_ok()
                ),
            }

            consume_teardown(&s).await;
        }

        /// Absent path: neither approved nor pending row for the pair -> denied
        /// with a 409.
        #[tokio::test]
        async fn test_consume_absent_denied() {
            let Some(s) = consume_setup("absent").await else {
                return;
            };
            assert_eq!(
                approval_counts(&s.pool, s.artifact, s.src, s.tgt, &s.checksum)
                    .await
                    .expect("count pending")
                    .pending,
                0,
                "no approval exists for this pair"
            );

            let res = require_and_consume_approval(
                &mut s.pool.acquire().await.expect("conn"),
                s.artifact,
                s.src,
                s.tgt,
                &s.checksum,
            )
            .await;
            assert!(
                matches!(res, Err(AppError::Conflict(_))),
                "an absent approval must be a 409 Conflict"
            );

            consume_teardown(&s).await;
        }

        /// Other-bytes path: an approved row for the pair whose recorded bytes
        /// are not the ones being promoted (the artifact was overwritten after
        /// the request, or the request predates recording them) is neither
        /// consumable nor consumed, and the 409 says why.
        #[tokio::test]
        async fn test_consume_refuses_an_approval_for_other_bytes() {
            let Some(s) = consume_setup("otherbytes").await else {
                return;
            };
            let approval =
                make_approved_approval(&s.pool, s.artifact, s.src, s.tgt, s.requester).await;
            let other = "0".repeat(64);
            let mut outcomes = Vec::new();
            for recorded in [Some(s.checksum.as_str()), None] {
                sqlx::query(
                    "UPDATE promotion_approvals SET artifact_checksum_sha256 = $2 WHERE id = $1",
                )
                .bind(approval)
                .bind(recorded)
                .execute(&s.pool)
                .await
                .expect("set recorded bytes");
                let promoting = if recorded.is_some() {
                    other.as_str()
                } else {
                    s.checksum.as_str()
                };
                let precheck =
                    require_consumable_approval(&s.pool, s.artifact, s.src, s.tgt, promoting).await;
                let consume = require_and_consume_approval(
                    &mut s.pool.acquire().await.expect("conn"),
                    s.artifact,
                    s.src,
                    s.tgt,
                    promoting,
                )
                .await;
                outcomes.push((recorded.is_some(), precheck, consume));
            }
            let spent = is_consumed(&s.pool, approval).await;
            consume_teardown(&s).await;

            for (recorded, precheck, consume) in outcomes {
                for res in [precheck, consume] {
                    match res {
                        Err(AppError::Conflict(msg)) => assert!(
                            msg.contains("bytes it holds now"),
                            "recorded={recorded}: {msg}"
                        ),
                        other => panic!(
                            "recorded={recorded}: an approval for other bytes is a 409, \
                             got ok={:?}",
                            other.is_ok()
                        ),
                    }
                }
            }
            assert!(!spent, "an approval for other bytes is not spent");
        }

        /// Wrong-target path: an approved row exists for (artifact, src, OTHER
        /// target), so a consume for a DIFFERENT target finds nothing and is
        /// denied. Proves the claim is bound to the exact pair.
        #[tokio::test]
        async fn test_consume_wrong_target_denied() {
            let Some(s) = consume_setup("wrongtgt").await else {
                return;
            };
            // Approve the artifact for `src` -> `src` (a target that is not the
            // `tgt` we will attempt to promote into). The exact-pair filter must
            // therefore find no consumable row for (artifact, src, tgt).
            let other_target = s.src;
            let _approval =
                make_approved_approval(&s.pool, s.artifact, s.src, other_target, s.requester).await;

            let res = require_and_consume_approval(
                &mut s.pool.acquire().await.expect("conn"),
                s.artifact,
                s.src,
                s.tgt,
                &s.checksum,
            )
            .await;
            assert!(
                matches!(res, Err(AppError::Conflict(_))),
                "an approval for a different target must NOT authorize this pair"
            );

            consume_teardown(&s).await;
        }
    }
}
